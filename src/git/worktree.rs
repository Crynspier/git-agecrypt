#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::str::FromStr;

use anyhow::{Context, Result, anyhow};

use super::GitRepo;
use super::attrs::validate_ring_name;
use super::fs_security::set_permissions_writable;
use crate::crypto::{AGE_HEADER_MAGIC, is_age_ciphertext};

/// Helper to construct a Git `Command` with the current executable's directory prepended to PATH.
/// This ensures Git filter drivers (clean, smudge, merge) can locate `git-agecrypt` when Git is spawned internally.
/// Also injects `-c color.ui=false` globally to prevent ANSI escape sequences from corrupting output parsing.
pub fn git_cmd_with_path<P: AsRef<Path>>(cwd: P) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(cwd);
    cmd.args(["-c", "color.ui=false"]);
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let mut paths = vec![dir.to_path_buf()];
        if let Some(parent) = dir.parent() {
            paths.push(parent.to_path_buf());
        }
        if let Some(current) = std::env::var_os("PATH") {
            paths.extend(std::env::split_paths(&current));
        }
        if let Ok(joined) = std::env::join_paths(paths) {
            cmd.env("PATH", joined);
        }
    }
    cmd
}

/// Helper to peel any Git reference or annotated tag object to its underlying commit hash.
pub fn peel_to_commit(root: &Path, oid: &str) -> Option<String> {
    let out = git_cmd_with_path(root)
        .args(["rev-parse", "--verify", &format!("{oid}^{{commit}}")])
        .output();
    if let Ok(o) = out
        && o.status.success()
    {
        let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
        if !s.is_empty() {
            return Some(s);
        }
    }
    None
}

/// Helper to execute a Git command with retry upon index.lock contention.
pub fn run_git_cmd_with_index_retry(
    root: &Path,
    args: &[&str],
    max_retries: usize,
) -> io::Result<std::process::Output> {
    let mut attempts = 0;
    loop {
        let output = git_cmd_with_path(root).args(args).output()?;
        if output.status.success() {
            return Ok(output);
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("index.lock") && attempts < max_retries {
            attempts += 1;
            std::thread::sleep(std::time::Duration::from_millis(50 * attempts as u64));
            continue;
        }
        return Ok(output);
    }
}

impl GitRepo {
    /// Returns any registered linked worktrees whose directory or .git reference is unreachable/detached.
    pub fn get_unreachable_worktrees(&self) -> Result<Vec<PathBuf>> {
        let worktrees = self.list_all_registered_worktrees()?;
        let mut unreachable = Vec::new();
        for wt in worktrees {
            if !wt.exists() || !wt.join(".git").exists() {
                unreachable.push(wt);
            }
        }
        Ok(unreachable)
    }

    /// Verifies that all tracked secret files across all active worktrees can be replaced during checkout.
    /// Fails fast before any files are modified if an application or background process holds an exclusive sharing lock.
    /// Read-only secrets (e.g. 0400 or attrib +r) are supported without permanent permission mutations.
    pub fn preflight_check_writable(&self) -> Result<()> {
        let worktrees = self.list_worktrees()?;
        for wt in worktrees {
            if !wt.join(".git").exists() {
                continue;
            }
            let repo_for_wt = GitRepo {
                root: wt.clone(),
                git_dir: self.git_dir.clone(),
                common_dir: self.common_dir.clone(),
            };
            let ls_out = git_cmd_with_path(&wt).args(["ls-files", "-z"]).output();

            if let Ok(out) = ls_out {
                let all_paths: Vec<String> = out
                    .stdout
                    .split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).to_string())
                    .collect();
                for rel_path in repo_for_wt.filter_tracked_paths(&all_paths) {
                    let full_path = wt.join(&rel_path);
                    if full_path.exists() {
                        let meta = fs::metadata(&full_path).ok();
                        let is_readonly = meta
                            .as_ref()
                            .map(|m| m.permissions().readonly())
                            .unwrap_or(false);

                        #[cfg(windows)]
                        {
                            if is_readonly {
                                if let Some(m) = meta {
                                    let orig = m.permissions();
                                    let mut temp = orig.clone();
                                    set_permissions_writable(&mut temp);
                                    if fs::set_permissions(&full_path, temp).is_ok() {
                                        let _ = fs::set_permissions(&full_path, orig);
                                    } else {
                                        return Err(anyhow!(
                                            "Tracked secret file '{}' in worktree '{}' has read-only permissions that cannot be toggled.",
                                            rel_path,
                                            wt.display()
                                        ));
                                    }
                                }
                            } else {
                                match fs::OpenOptions::new().write(true).open(&full_path) {
                                    Ok(_) => {}
                                    Err(err) => {
                                        if err.raw_os_error() == Some(32) {
                                            return Err(anyhow!(
                                                "Tracked secret file '{}' in worktree '{}' is locked by another process (sharing violation). \
                                                 Please close any application holding this file open before locking.",
                                                rel_path,
                                                wt.display()
                                            ));
                                        }
                                    }
                                }
                            }
                        }

                        #[cfg(not(windows))]
                        {
                            if is_readonly {
                                if let Some(parent) = full_path.parent()
                                    && let Ok(parent_meta) = fs::metadata(parent)
                                    && parent_meta.permissions().readonly()
                                {
                                    return Err(anyhow!(
                                        "Parent directory of read-only secret file '{}' in worktree '{}' is not writable.",
                                        rel_path,
                                        wt.display()
                                    ));
                                }
                            } else {
                                match fs::OpenOptions::new().write(true).open(&full_path) {
                                    Ok(_) => {}
                                    Err(err) => {
                                        return Err(anyhow!(
                                            "Tracked secret file '{}' in worktree '{}' cannot be written to ({}). \
                                             Please close any application or process holding this file open before locking.",
                                            rel_path,
                                            wt.display(),
                                            err
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Detects if an active Git operation (rebase, merge, cherry-pick, revert, bisect) is in progress
    /// in this repository or any linked worktree.
    pub fn check_active_git_operations(&self) -> Result<Option<String>> {
        let worktrees = self.list_worktrees()?;
        for wt in worktrees {
            let wt_git_dir = if wt.join(".git").is_dir() {
                wt.join(".git")
            } else if wt.join(".git").is_file() {
                if let Ok(content) = fs::read_to_string(wt.join(".git")) {
                    if let Some(gitdir_str) = content.trim().strip_prefix("gitdir:") {
                        let gd_path = PathBuf::from(gitdir_str.trim());
                        if gd_path.is_absolute() {
                            gd_path
                        } else {
                            wt.join(gd_path)
                        }
                    } else {
                        self.git_dir.clone()
                    }
                } else {
                    self.git_dir.clone()
                }
            } else {
                self.git_dir.clone()
            };

            let dirs_to_check = [&wt_git_dir, &self.git_dir, &self.common_dir];
            for d in dirs_to_check {
                if d.join("rebase-merge").exists() {
                    return Ok(Some(
                        "interactive rebase in progress (rebase-merge)".to_string(),
                    ));
                }
                if d.join("rebase-apply").exists() {
                    return Ok(Some(
                        "rebase / apply in progress (rebase-apply)".to_string(),
                    ));
                }
                if d.join("MERGE_HEAD").exists() {
                    return Ok(Some("merge in progress (MERGE_HEAD)".to_string()));
                }
                if d.join("CHERRY_PICK_HEAD").exists() {
                    return Ok(Some(
                        "cherry-pick in progress (CHERRY_PICK_HEAD)".to_string(),
                    ));
                }
                if d.join("REVERT_HEAD").exists() {
                    return Ok(Some("revert in progress (REVERT_HEAD)".to_string()));
                }
                if d.join("BISECT_LOG").exists() {
                    return Ok(Some("bisect in progress (BISECT_LOG)".to_string()));
                }
            }
        }
        Ok(None)
    }

    /// Configures the git filter, diff, and merge drivers for a specific ring in local `.git/config`.
    pub fn configure_git_filters_for_ring(&self, ring: Option<&str>) -> Result<()> {
        let is_default = matches!(ring, None | Some("default") | Some(""));
        let (driver_name, ring_arg) = if is_default {
            ("agecrypt".to_string(), "".to_string())
        } else {
            let r = ring.unwrap();
            validate_ring_name(r)?;
            (format!("agecrypt-{r}"), format!(" --ring \"{r}\""))
        };

        let clean_cmd = format!("git-agecrypt clean \"%f\"{ring_arg}");
        let smudge_cmd = format!("git-agecrypt smudge \"%f\"{ring_arg}");
        let textconv_cmd = format!("git-agecrypt textconv{ring_arg}");
        let merge_cmd = format!("git-agecrypt merge \"%O\" \"%A\" \"%B\" %L \"%P\"{ring_arg}");

        let configs = [
            (format!("filter.{driver_name}.clean"), clean_cmd),
            (format!("filter.{driver_name}.smudge"), smudge_cmd),
            (format!("filter.{driver_name}.required"), "true".to_string()),
            (format!("diff.{driver_name}.textconv"), textconv_cmd),
            (format!("merge.{driver_name}.driver"), merge_cmd),
            (
                format!("merge.{driver_name}.name"),
                format!("git-agecrypt 3-way merge driver ({driver_name})"),
            ),
        ];

        for (key, val) in configs {
            let status = git_cmd_with_path(&self.root)
                .args(["config", "--local", &key, &val])
                .status()
                .with_context(|| format!("Failed to set git config '{key}'"))?;

            if !status.success() {
                return Err(anyhow!("Failed to set git config: {key} = {val}"));
            }
        }
        Ok(())
    }

    /// Resolves the Git hooks directory, respecting `core.hooksPath` configuration.
    pub fn hooks_dir(&self) -> PathBuf {
        let out = git_cmd_with_path(&self.root)
            .args(["config", "--get", "core.hooksPath"])
            .output();
        if let Ok(o) = out
            && o.status.success()
        {
            let path_str = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if !path_str.is_empty() {
                let p = PathBuf::from(path_str);
                if p.is_absolute() {
                    return p;
                } else {
                    return self.root.join(p);
                }
            }
        }
        self.common_dir.join("hooks")
    }

    /// Installs safeguard hooks (pre-commit, pre-merge-commit, pre-push), respecting `core.hooksPath`
    /// and preserving any existing user hook scripts.
    pub fn install_pre_commit_hook(&self) -> Result<()> {
        let hooks_dir = self.hooks_dir();
        fs::create_dir_all(&hooks_dir)?;

        let current_exe = std::env::current_exe()
            .ok()
            .and_then(|p| p.canonicalize().ok())
            .map(|p| {
                let s = p.to_string_lossy();
                let clean = s.strip_prefix(r"\\?\").unwrap_or(&s);
                clean.replace('\\', "/")
            })
            .unwrap_or_default();

        let hook_configs = [
            ("pre-commit", "check"),
            ("pre-merge-commit", "check"),
            ("pre-push", "check --pre-push"),
        ];

        for (name, args) in &hook_configs {
            let hook_path = hooks_dir.join(name);
            let snippet = format!(
                "# git-agecrypt automated {name} safeguard: git-agecrypt {args}\n\
                 if command -v git-agecrypt >/dev/null 2>&1; then\n\
                     EXEC=\"git-agecrypt\"\n\
                 elif [ -n \"{current_exe}\" ] && [ -x \"{current_exe}\" ]; then\n\
                     EXEC=\"{current_exe}\"\n\
                 elif [ -f \"$HOME/.cargo/bin/git-agecrypt\" ]; then\n\
                     EXEC=\"$HOME/.cargo/bin/git-agecrypt\"\n\
                 else\n\
                     EXEC=\"git-agecrypt\"\n\
                 fi\n\
                 \"$EXEC\" {args} || exit 1\n"
            );

            if hook_path.exists() {
                let existing_content = fs::read_to_string(&hook_path).unwrap_or_default();
                if !existing_content.contains("git-agecrypt") {
                    let shebang_end = if existing_content.starts_with("#!") {
                        existing_content.find('\n').map(|i| i + 1).unwrap_or(0)
                    } else {
                        0
                    };
                    let mut updated = String::new();
                    updated.push_str(&existing_content[..shebang_end]);
                    if shebang_end > 0 && !updated.ends_with('\n') {
                        updated.push('\n');
                    }
                    updated.push_str(&snippet);
                    if !snippet.ends_with('\n') {
                        updated.push('\n');
                    }
                    updated.push_str(&existing_content[shebang_end..]);
                    fs::write(&hook_path, updated)?;
                }
            } else {
                let full_script = format!("#!/bin/sh\n{snippet}");
                fs::write(&hook_path, full_script)?;
            }

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let perms = fs::Permissions::from_mode(0o755);
                let _ = fs::set_permissions(&hook_path, perms);
            }
        }

        Ok(())
    }

    /// Returns a list of tracked secret files for a ring that currently have unstaged/uncommitted changes.
    pub fn get_dirty_tracked_files_for_ring(&self, ring: Option<&str>) -> Result<Vec<String>> {
        // Check git status --porcelain -z to handle spaces and renames robustly
        let status_out = git_cmd_with_path(&self.root)
            .args(["status", "--porcelain", "-z"])
            .output()
            .context("Failed to check git status")?;

        let mut candidate_paths = Vec::new();
        let bytes = &status_out.stdout;
        let mut idx = 0;
        while idx < bytes.len() {
            let next_null = bytes[idx..].iter().position(|&b| b == 0);
            let end = match next_null {
                Some(pos) => idx + pos,
                None => bytes.len(),
            };
            let entry_slice = &bytes[idx..end];
            idx = end + 1;

            if entry_slice.len() > 3 {
                let is_rename = entry_slice.starts_with(b"R") || entry_slice.starts_with(b"C");
                let path_bytes = &entry_slice[3..];
                let file_path = String::from_utf8_lossy(path_bytes).to_string();

                if is_rename {
                    // In git status --porcelain -z, rename entries are:
                    // R  <new_path>\0<old_path>\0
                    // Read the second token: old_path
                    let orig_null = bytes[idx..].iter().position(|&b| b == 0);
                    let orig_end = match orig_null {
                        Some(pos) => idx + pos,
                        None => bytes.len(),
                    };
                    let orig_path = String::from_utf8_lossy(&bytes[idx..orig_end]).to_string();
                    idx = orig_end + 1;

                    candidate_paths.push(file_path);
                    candidate_paths.push(orig_path);
                } else {
                    candidate_paths.push(file_path);
                }
            }
        }
        Ok(self.filter_tracked_paths_for_ring(&candidate_paths, ring))
    }

    /// Returns a list of tracked NON-SECRET files that currently have unstaged/uncommitted changes.
    /// Used by `cmd_rekey` to prevent accidentally staging and committing developer WIP code.
    pub fn get_dirty_non_secret_files(&self) -> Result<Vec<String>> {
        let status_out = git_cmd_with_path(&self.root)
            .args(["status", "--porcelain", "-z"])
            .output()
            .context("Failed to check git status")?;

        let is_agecrypt_meta = |p: &str| {
            let norm = p.replace('\\', "/");
            norm == ".gitattributes"
                || norm.ends_with("/.gitattributes")
                || norm == ".gitignore"
                || norm.ends_with("/.gitignore")
                || norm == ".git-agecrypt"
                || norm.starts_with(".git-agecrypt/")
                || norm.starts_with(".git/")
        };

        let mut candidate_paths = Vec::new();
        let bytes = &status_out.stdout;
        let mut idx = 0;
        while idx < bytes.len() {
            let next_null = bytes[idx..].iter().position(|&b| b == 0);
            let end = match next_null {
                Some(pos) => idx + pos,
                None => bytes.len(),
            };
            let entry_slice = &bytes[idx..end];
            idx = end + 1;

            if entry_slice.len() > 3 {
                let status_code = &entry_slice[0..2];
                // Skip untracked (??) and ignored (!!) files
                if status_code == b"??" || status_code == b"!!" {
                    continue;
                }

                let is_rename = status_code.starts_with(b"R") || status_code.starts_with(b"C");
                let path_bytes = &entry_slice[3..];
                let file_path = String::from_utf8_lossy(path_bytes).to_string();

                if is_rename {
                    let orig_null = bytes[idx..].iter().position(|&b| b == 0);
                    let orig_end = match orig_null {
                        Some(pos) => idx + pos,
                        None => bytes.len(),
                    };
                    let orig_path = String::from_utf8_lossy(&bytes[idx..orig_end]).to_string();
                    idx = orig_end + 1;

                    if !is_agecrypt_meta(&file_path) {
                        candidate_paths.push(file_path);
                    }
                    if !is_agecrypt_meta(&orig_path) {
                        candidate_paths.push(orig_path);
                    }
                } else if !is_agecrypt_meta(&file_path) {
                    candidate_paths.push(file_path);
                }
            }
        }
        let tracked_set: std::collections::HashSet<String> = self
            .filter_tracked_paths(&candidate_paths)
            .into_iter()
            .collect();
        Ok(candidate_paths
            .into_iter()
            .filter(|p| !tracked_set.contains(p))
            .collect())
    }

    /// Refreshes the working tree non-destructively by default for a specific ring (or all rings if None).
    /// Checks for unstaged changes before touching files.
    pub fn refresh_working_tree_for_ring(&self, force: bool, ring: Option<&str>) -> Result<()> {
        let dirty_secrets = self.get_dirty_tracked_files_for_ring(ring)?;

        if !dirty_secrets.is_empty() && !force {
            eprintln!(
                "git-agecrypt [WARNING]: Uncommitted (staged or unstaged) changes detected in tracked secret file(s):"
            );
            for f in &dirty_secrets {
                eprintln!("  - {f}");
            }
            eprintln!(
                "Skipping automatic checkout to protect your uncommitted edits.\n\
                 Run command with '--force' (-f) if you explicitly wish to overwrite working tree modifications."
            );
            return Ok(());
        }

        // List all tracked files with index status flags (-t) to detect SKIP_WORKTREE (sparse checkouts)
        let ls_out = git_cmd_with_path(&self.root)
            .args(["ls-files", "-t", "-z"])
            .output();

        let mut readonly_paths = Vec::new();
        let mut files_to_checkout = Vec::new();
        let mut files_to_renormalize = Vec::new();
        let active_master_id = if let Ok(Some(k)) = self.read_local_master_key_for_ring(ring) {
            age::x25519::Identity::from_str(&k).ok()
        } else {
            None
        };

        if let Ok(out) = ls_out {
            let mut non_sparse_paths = Vec::new();
            for path_slice in out.stdout.split(|&b| b == 0) {
                if !path_slice.is_empty() {
                    let entry_str = String::from_utf8_lossy(path_slice);
                    let (flag, rel_path) = if let Some(space_idx) = entry_str.find(' ') {
                        let f = entry_str[..space_idx].chars().next().unwrap_or(' ');
                        (f, &entry_str[space_idx + 1..])
                    } else {
                        (' ', entry_str.as_ref())
                    };

                    // Skip sparse-checkout files that have SKIP_WORKTREE set ('S' or 's')
                    if flag == 'S' || flag == 's' {
                        continue;
                    }
                    non_sparse_paths.push(rel_path.to_string());
                }
            }

            // Batch-filter paths belonging to the target ring via one `git check-attr --stdin -z` call
            for rel_path in self.filter_tracked_paths_for_ring(&non_sparse_paths, ring) {
                let full_path = self.root.join(&rel_path);
                if let Some(ref active_id) = active_master_id
                    && full_path.is_file()
                    && let Ok(disk_bytes) = fs::read(&full_path)
                {
                    let disk_prefix_len = std::cmp::min(disk_bytes.len(), AGE_HEADER_MAGIC.len());
                    let disk_is_cipher = is_age_ciphertext(&disk_bytes[..disk_prefix_len]);
                    let clean_rel = rel_path.replace('\\', "/");
                    let blob_ref = format!(":0:{}", clean_rel.trim_start_matches('/'));
                    if !disk_is_cipher
                        && let Some(idx_header) = self.read_blob_header(&blob_ref, 64 * 1024)
                        && let Ok(decryptor) = age::Decryptor::new(&idx_header[..])
                        && let Err(age::DecryptError::NoMatchingKeys) =
                            decryptor.decrypt(std::iter::once(active_id as &dyn age::Identity))
                    {
                        // Working-tree file is already decrypted plaintext, while the index blob
                        // is still encrypted under a pre-rotation key (e.g. after an interrupted rekey).
                        // Preserve the working-tree plaintext and renormalize the index under the active key.
                        files_to_renormalize.push(rel_path);
                        continue;
                    }
                }

                if full_path.exists() {
                    if let Ok(meta) = fs::metadata(&full_path)
                        && meta.permissions().readonly()
                    {
                        readonly_paths.push(full_path.clone());
                        let mut perms = meta.permissions();
                        set_permissions_writable(&mut perms);
                        let _ = fs::set_permissions(&full_path, perms);
                    }
                    let _ = fs::remove_file(&full_path);
                }
                files_to_checkout.push(rel_path);
            }
        }

        if !files_to_renormalize.is_empty() {
            for chunk in files_to_renormalize.chunks(50) {
                let mut args = vec!["add", "--renormalize", "--"];
                for f in chunk {
                    args.push(f.as_str());
                }
                let _ = run_git_cmd_with_index_retry(&self.root, &args, 3);
            }
        }

        if !files_to_checkout.is_empty() {
            // Run git checkout-index using --stdin -z to force smudge through filter without touching sparse files
            let mut checkout_cmd = git_cmd_with_path(&self.root);
            checkout_cmd.args(["checkout-index", "-f", "-u", "-z", "--stdin"]);
            checkout_cmd.stdin(Stdio::piped());
            let mut child = checkout_cmd
                .spawn()
                .context("Failed to spawn git checkout-index")?;

            if let Some(mut stdin) = child.stdin.take() {
                for f in &files_to_checkout {
                    let _ = stdin.write_all(f.as_bytes());
                    let _ = stdin.write_all(&[0]);
                }
            }

            let status = child
                .wait()
                .context("Failed to refresh working tree with git checkout-index")?;

            if !status.success() {
                // Fallback: checkout strictly the target secret files (never '.'!) to protect unrelated files
                for chunk in files_to_checkout.chunks(50) {
                    let mut fallback_cmd = git_cmd_with_path(&self.root);
                    fallback_cmd.arg("checkout").arg("HEAD").arg("--");
                    for f in chunk {
                        fallback_cmd.arg(f);
                    }
                    let _ = fallback_cmd.status();
                }
            }

            // Synchronize Git's internal stat cache so that checkout timestamp updates do not falsely appear dirty
            let _ = git_cmd_with_path(&self.root)
                .args(["update-index", "-q", "--refresh"])
                .status();
        }

        // Re-apply read-only permissions for files that were originally marked read-only
        for full_path in readonly_paths {
            if full_path.exists()
                && let Ok(meta) = fs::metadata(&full_path)
            {
                let mut perms = meta.permissions();
                perms.set_readonly(true);
                let _ = fs::set_permissions(&full_path, perms);
            }
        }

        Ok(())
    }

    /// Discovers all registered worktrees linked to this repository using `git worktree list --porcelain`.
    pub fn list_all_registered_worktrees(&self) -> Result<Vec<PathBuf>> {
        let output = git_cmd_with_path(&self.root)
            .args(["worktree", "list", "--porcelain"])
            .output()
            .context("Failed to list git worktrees")?;

        if !output.status.success() {
            return Ok(vec![self.root.clone()]);
        }

        let mut worktrees = Vec::new();
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            if let Some(path_str) = line.strip_prefix("worktree ") {
                let trimmed = path_str.trim();
                if !trimmed.is_empty() {
                    worktrees.push(PathBuf::from(trimmed));
                }
            }
        }

        if worktrees.is_empty() {
            worktrees.push(self.root.clone());
        }

        Ok(worktrees)
    }

    /// Discovers all active worktrees linked to this repository.
    /// Filters out stale or unreachable worktree records whose directories or .git references no longer exist on disk.
    pub fn list_worktrees(&self) -> Result<Vec<PathBuf>> {
        let registered = self.list_all_registered_worktrees()?;
        let active: Vec<PathBuf> = registered
            .into_iter()
            .filter(|p| p.join(".git").exists())
            .collect();

        if active.is_empty() {
            Ok(vec![self.root.clone()])
        } else {
            Ok(active)
        }
    }

    /// Checks all worktrees for dirty tracked secret files belonging to a specific ring (or all rings if None).
    pub fn get_dirty_files_across_worktrees_for_ring(
        &self,
        ring: Option<&str>,
    ) -> Result<Vec<(PathBuf, Vec<String>)>> {
        let worktrees = self.list_worktrees()?;
        let mut results = Vec::new();

        for wt in worktrees {
            if !wt.join(".git").exists() {
                continue;
            }
            let repo_for_wt = GitRepo {
                root: wt.clone(),
                git_dir: self.git_dir.clone(),
                common_dir: self.common_dir.clone(),
            };
            let dirty = repo_for_wt.get_dirty_tracked_files_for_ring(ring)?;
            if !dirty.is_empty() {
                results.push((wt, dirty));
            }
        }

        Ok(results)
    }

    /// Refreshes the working tree across all linked worktrees for a specific ring (or all rings if None).
    pub fn refresh_all_worktrees_for_ring(&self, force: bool, ring: Option<&str>) -> Result<()> {
        let dirty_across = self.get_dirty_files_across_worktrees_for_ring(ring)?;
        if !dirty_across.is_empty() && !force {
            eprintln!(
                "git-agecrypt [WARNING]: Uncommitted (staged or unstaged) changes detected in tracked secret file(s):"
            );
            for (wt, files) in &dirty_across {
                eprintln!("  In worktree {}:", wt.display());
                for f in files {
                    eprintln!("    - {f}");
                }
            }
            eprintln!(
                "Skipping automatic checkout across worktrees to protect your uncommitted edits.\n\
                 Run command with '--force' (-f) if you explicitly wish to overwrite working tree modifications."
            );
            return Ok(());
        }

        let worktrees = self.list_worktrees()?;
        for wt in worktrees {
            if !wt.join(".git").exists() {
                continue;
            }
            let repo_for_wt = GitRepo {
                root: wt,
                git_dir: self.git_dir.clone(),
                common_dir: self.common_dir.clone(),
            };
            repo_for_wt.refresh_working_tree_for_ring(force, ring)?;
        }

        Ok(())
    }
}
