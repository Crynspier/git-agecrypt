#![forbid(unsafe_code)]

use crate::crypto::MasterIdentity;
use std::io::{self, BufRead, IsTerminal, Read};
use std::process::Stdio;
use std::str::FromStr;

use anyhow::{Context, Result, anyhow};

use super::GitRepo;
use super::attrs::{is_shell_safe_repo_path, validate_ring_name};
use super::worktree::{git_cmd_with_path, peel_to_commit};
use crate::crypto::{AGE_HEADER_MAGIC, is_age_ciphertext};

impl GitRepo {
    /// Checks whether the staged blob in Git index for `rel_path` has non-zero length.
    pub fn is_staged_blob_non_empty(&self, rel_path: &str) -> bool {
        let output = git_cmd_with_path(&self.root)
            .args(["cat-file", "-s", &format!(":{rel_path}")])
            .output();
        if let Ok(out) = output
            && out.status.success()
        {
            let size_str = String::from_utf8_lossy(&out.stdout);
            if let Ok(size) = size_str.trim().parse::<u64>() {
                return size > 0;
            }
        }
        false
    }

    /// Fetches the raw staged blob from the Git index for `rel_path` (:0:<clean_path>) if present.
    ///
    /// M4: the blob is streamed with a hard 512 MiB cap instead of being buffered unbounded
    /// into memory via `.output()`, so a maliciously huge staged blob cannot OOM the
    /// pre-commit / merge hooks.
    pub fn get_staged_blob(&self, rel_path: &str) -> Option<Vec<u8>> {
        const MAX_STAGED_BLOB_BYTES: u64 = 512 * 1024 * 1024;
        let clean_path = rel_path
            .trim_matches('"')
            .trim_matches('\'')
            .trim_start_matches('/')
            .trim_start_matches('\\');
        let mut child = git_cmd_with_path(&self.root)
            .args(["cat-file", "blob", &format!(":0:{clean_path}")])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;

        let mut buf = Vec::new();
        if let Some(mut stdout) = child.stdout.take() {
            let _ = (&mut stdout)
                .take(MAX_STAGED_BLOB_BYTES + 1)
                .read_to_end(&mut buf);
        }
        let _ = child.kill();
        let _ = child.wait();

        if !buf.is_empty() && (buf.len() as u64) <= MAX_STAGED_BLOB_BYTES {
            Some(buf)
        } else {
            None
        }
    }

    /// Reads up to `max_bytes` of a blob from Git object database or staging index without buffering the whole file.
    pub fn read_blob_header(&self, target: &str, max_bytes: usize) -> Option<Vec<u8>> {
        let clean_target = if let Some(stripped) = target.strip_prefix(":0:") {
            let path = stripped.trim_start_matches('/').trim_start_matches('\\');
            format!(":0:{path}")
        } else {
            target.to_string()
        };

        let mut child = git_cmd_with_path(&self.root)
            .args(["cat-file", "blob", &clean_target])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;

        let mut buf = Vec::with_capacity(max_bytes.min(65536));
        if let Some(mut stdout) = child.stdout.take() {
            let mut limited = (&mut stdout).take(max_bytes as u64);
            let _ = limited.read_to_end(&mut buf);
        }
        let _ = child.kill();
        let _ = child.wait();

        if !buf.is_empty() { Some(buf) } else { None }
    }

    /// Checks if a staged file is a symlink (mode 120000) or submodule/gitlink (mode 160000) in Git index.
    fn is_staged_special_entry(&self, path_str: &str) -> bool {
        let norm_path = path_str.replace('\\', "/");
        let output = git_cmd_with_path(&self.root)
            .args(["ls-files", "--stage", "--", &norm_path])
            .output();

        if let Ok(out) = output
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(mode) = text.split_whitespace().next() {
                return mode == "120000" || mode == "160000";
            }
        }
        false
    }

    /// Heuristic check to determine if a filename suggests it contains sensitive secrets.
    pub fn is_candidate_secret_filename(path_str: &str) -> bool {
        let norm = path_str.replace('\\', "/");
        let lower = norm.to_lowercase();
        let file_name = match lower.rsplit('/').next() {
            Some(name) => name,
            None => &lower,
        };

        // Whitelisted safe non-secret files and templates
        if file_name.ends_with(".pub")
            || file_name.ends_with(".example")
            || file_name.ends_with(".sample")
            || file_name.ends_with(".template")
            || file_name.ends_with(".dist")
            || file_name.ends_with(".test")
            || file_name.ends_with(".ci")
            || file_name.ends_with(".md")
            || file_name.ends_with(".lock")
            || file_name.ends_with(".toml")
            || file_name.ends_with(".rs")
            || file_name.ends_with(".go")
            || file_name.ends_with(".py")
            || file_name.ends_with(".js")
            || file_name.ends_with(".ts")
        {
            return false;
        }

        // Common secret patterns
        if file_name == ".env"
            || file_name.starts_with(".env.")
            || file_name.ends_with(".env")
            || file_name.contains(".secret.")
            || file_name.ends_with(".secret")
            || file_name.contains("credential")
            || file_name.ends_with(".pem")
            || file_name.ends_with(".key")
            || file_name.ends_with(".pfx")
            || file_name.ends_with(".p12")
            || file_name.ends_with(".keystore")
            || file_name.ends_with(".jks")
            || norm.starts_with("secrets/")
            || norm.contains("/secrets/")
        {
            return true;
        }

        false
    }

    /// Content-based heuristics for detecting plaintext private keys or tokens in staged content.
    pub fn contains_secret_content_markers(bytes: &[u8]) -> bool {
        let pem_markers: &[&[u8]] = &[
            b"-----BEGIN RSA PRIVATE KEY-----",
            b"-----BEGIN OPENSSH PRIVATE KEY-----",
            b"-----BEGIN EC PRIVATE KEY-----",
            b"-----BEGIN PRIVATE KEY-----",
            b"-----BEGIN DSA PRIVATE KEY-----",
            b"-----BEGIN ENCRYPTED PRIVATE KEY-----",
        ];
        for marker in pem_markers {
            if bytes.windows(marker.len()).any(|w| w == *marker) {
                return true;
            }
        }

        if let Some(pos) = bytes.windows(4).position(|w| w == b"AKIA")
            && bytes.len() >= pos + 20
        {
            let tail = &bytes[pos + 4..pos + 20];
            if tail
                .iter()
                .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                return true;
            }
        }

        false
    }

    /// Inspects staged blobs to ensure no unencrypted secrets are committed.
    /// Used by `git-agecrypt check` and the pre-commit hook.
    pub fn check_staged_files(&self, allow_untracked_secrets: bool) -> Result<()> {
        let _patterns = self.get_tracked_patterns().unwrap_or_default();

        let mut diff_cmd = git_cmd_with_path(&self.root);
        diff_cmd.args(["diff", "--cached", "--name-status", "-z"]);
        let output = match diff_cmd.output() {
            Ok(out) if out.status.success() => out,
            _ => {
                // Universal fallback for unborn HEAD or older Git versions: diff against empty tree hash
                let mut fallback_cmd = git_cmd_with_path(&self.root);
                fallback_cmd.args([
                    "diff-index",
                    "--cached",
                    "--name-status",
                    "-z",
                    "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
                ]);
                fallback_cmd
                    .output()
                    .context("Failed to list staged files")?
            }
        };

        let raw_slices: Vec<&[u8]> = output
            .stdout
            .split(|&b| b == 0)
            .filter(|slice| !slice.is_empty())
            .collect();

        let mut paths_to_check = Vec::new();
        let mut unprotected_renames = Vec::new();

        let mut i = 0;
        while i < raw_slices.len() {
            let status = String::from_utf8_lossy(raw_slices[i]);
            if status.starts_with('R') || status.starts_with('C') {
                if i + 2 < raw_slices.len() {
                    let old_path = String::from_utf8_lossy(raw_slices[i + 1]).to_string();
                    let new_path = String::from_utf8_lossy(raw_slices[i + 2]).to_string();

                    // Security check: if the source path was an encrypted secret, the destination
                    // MUST ALSO have encryption rules configured in .gitattributes!
                    if self.is_file_tracked(&old_path) && !self.is_file_tracked(&new_path) {
                        unprotected_renames.push((old_path, new_path.clone()));
                    }

                    paths_to_check.push(new_path);
                    i += 3;
                    continue;
                }
            } else if status.starts_with('D') {
                i += 2;
                continue;
            } else if i + 1 < raw_slices.len() {
                let path = String::from_utf8_lossy(raw_slices[i + 1]).to_string();
                paths_to_check.push(path);
                i += 2;
                continue;
            }
            i += 1;
        }

        if !unprotected_renames.is_empty() {
            eprintln!();
            eprintln!(
                "================================================================================"
            );
            eprintln!("  CRITICAL SECURITY ALERT: SECRET RENAMED TO UNENCRYPTED DESTINATION!");
            eprintln!(
                "================================================================================"
            );
            eprintln!("The following tracked secret(s) were renamed to path(s) that are NOT");
            eprintln!("configured for encryption in .gitattributes:");
            for (old_p, new_p) in &unprotected_renames {
                eprintln!("  - '{old_p}' -> '{new_p}'");
            }
            eprintln!();
            eprintln!(
                "Git will not invoke the encryption filter for untracked paths, causing future"
            );
            eprintln!("edits to be staged and committed as unencrypted plaintext!");
            eprintln!();
            eprintln!("To fix:");
            eprintln!("  1. Add an encryption rule for the destination in .gitattributes, e.g.:");
            for (_, new_p) in &unprotected_renames {
                eprintln!(
                    "     echo \"{new_p} filter=agecrypt diff=agecrypt merge=agecrypt -text\" >> .gitattributes"
                );
            }
            eprintln!("     git add .gitattributes");
            eprintln!("  2. Re-stage the files to trigger encryption:");
            for (_, new_p) in &unprotected_renames {
                eprintln!("     git reset HEAD \"{new_p}\" && git add \"{new_p}\"");
            }
            eprintln!(
                "================================================================================"
            );
            return Err(anyhow!(
                "Commit aborted: secret renamed to unencrypted destination"
            ));
        }

        // C2: filenames end up UNQUOTED in shell-expanded Git filter/merge driver commands
        // (%f / %O / %A / %B / %P). Reject shell-active names outright so a committed
        // filename cannot inject shell commands on every clone of the repository.
        for path in &paths_to_check {
            if !is_shell_safe_repo_path(path) {
                eprintln!();
                eprintln!(
                    "================================================================================"
                );
                eprintln!("  SECURITY ALERT: FILENAME UNSAFE FOR SHELL-EXPANDED DRIVER COMMANDS!");
                eprintln!(
                    "================================================================================"
                );
                eprintln!("  - '{path}'");
                eprintln!();
                eprintln!(
                    "Git expands %f/%O/%A/%B/%P in filter and merge driver commands through the"
                );
                eprintln!(
                    "shell without quoting. Filenames containing double quotes, backticks, '$',"
                );
                eprintln!(
                    "backslashes, or control characters would enable shell command injection."
                );
                eprintln!("Rename the file to a safe name before committing.");
                return Err(anyhow!(
                    "Commit aborted: staged filename '{path}' is unsafe for Git driver shell expansion"
                ));
            }
        }

        let mut leaked_files = Vec::new();
        let mut foreign_key_files = Vec::new();
        let mut corrupted_files = Vec::new();
        let mut untracked_secret_files = Vec::new();

        // Batch-query filter attributes for all staged paths in a single subprocess.
        let filters_map = self.get_file_filters_batch(&paths_to_check);
        let fallback_patterns = self.get_tracked_patterns().unwrap_or_default();

        for path_str in paths_to_check {
            let norm_key = path_str
                .trim_matches('"')
                .trim_matches('\'')
                .replace('\\', "/");
            let filter_name = filters_map.get(&norm_key).cloned();
            let is_tracked = if let Some(ref f) = filter_name {
                f == "agecrypt"
                    || f.strip_prefix("agecrypt-")
                        .is_some_and(|r| !r.is_empty() && validate_ring_name(r).is_ok())
            } else {
                self.matches_tracked_pattern(&norm_key, &fallback_patterns)
            };
            if is_tracked {
                // Symlink / gitlink guard: Symlinks (mode 120000) contain target path string,
                // and submodules (mode 160000) contain commit hashes, not secret payloads
                if self.is_staged_special_entry(&path_str) {
                    continue;
                }

                // Fetch the staged blob header from git object index without full file buffering
                let norm_path = path_str.replace('\\', "/");
                let clean_path = norm_path.trim_start_matches('/');
                let blob_ref = format!(":0:{clean_path}");
                if let Some(header) = self.read_blob_header(&blob_ref, 64 * 1024) {
                    let prefix_len = std::cmp::min(header.len(), AGE_HEADER_MAGIC.len());
                    let prefix = &header[..prefix_len];
                    if !is_age_ciphertext(prefix) {
                        leaked_files.push(path_str);
                    } else {
                        // Forward-secrecy & integrity verification: verify staged ciphertext is valid and matches active master key for its ring!
                        let file_ring = filter_name
                            .as_ref()
                            .and_then(|f| f.strip_prefix("agecrypt-").map(|r| r.to_string()));
                        let file_master_id = if let Ok(Some(k)) =
                            self.read_local_master_key_for_ring(file_ring.as_deref())
                        {
                            MasterIdentity::from_str(&k).ok()
                        } else {
                            None
                        };

                        match age::Decryptor::new(&header[..]) {
                            Ok(decryptor) => {
                                if let Some(ref id) = file_master_id
                                    && let Err(age::DecryptError::NoMatchingKeys) =
                                        decryptor.decrypt(std::iter::once(id as &dyn age::Identity))
                                {
                                    foreign_key_files.push(path_str);
                                }
                            }
                            Err(err) => {
                                corrupted_files.push((path_str, err.to_string()));
                            }
                        }
                    }
                }
            } else if !allow_untracked_secrets {
                if self.is_staged_special_entry(&path_str) {
                    continue;
                }

                let norm_path = path_str.replace('\\', "/");
                let clean_path = norm_path.trim_start_matches('/');
                let blob_ref = format!(":0:{clean_path}");

                let is_secret_name = Self::is_candidate_secret_filename(&path_str);
                if let Some(header) = self.read_blob_header(&blob_ref, 64 * 1024) {
                    let prefix_len = std::cmp::min(header.len(), AGE_HEADER_MAGIC.len());
                    let prefix = &header[..prefix_len];

                    // Only alert if the staged content is plaintext (not age ciphertext)
                    if !is_age_ciphertext(prefix) {
                        if is_secret_name {
                            untracked_secret_files
                                .push((path_str.clone(), "file name matches known secret pattern"));
                        } else if Self::contains_secret_content_markers(&header) {
                            untracked_secret_files.push((
                                path_str.clone(),
                                "file content contains private key or credential marker",
                            ));
                        }
                    }
                }
            }
        }

        if !leaked_files.is_empty() {
            eprintln!();
            eprintln!(
                "================================================================================"
            );
            eprintln!("  CRITICAL SECURITY ALERT: UNENCRYPTED SECRETS STAGED FOR COMMIT!");
            eprintln!(
                "================================================================================"
            );
            eprintln!("The following tracked secret file(s) are staged as plaintext in Git:");
            for f in &leaked_files {
                eprintln!("  - {f}");
            }
            eprintln!();
            eprintln!("Possible reasons:");
            eprintln!(
                "  1. 'filter.agecrypt.clean' is not installed or configured in .git/config."
            );
            eprintln!("  2. Files were staged before git-agecrypt was initialized.");
            eprintln!(
                "  3. 'git add -p' (interactive patch staging) was used. Git's internal 'apply --cached' bypasses clean filters."
            );
            eprintln!();
            eprintln!("To fix:");
            eprintln!("  git-agecrypt init");
            eprintln!("  git reset HEAD <files> && git add <files>");
            eprintln!(
                "================================================================================"
            );
            return Err(anyhow!("Commit aborted: unencrypted secrets detected"));
        }

        if !untracked_secret_files.is_empty() {
            eprintln!();
            eprintln!(
                "================================================================================"
            );
            eprintln!("  CRITICAL SECURITY WARNING: UNTRACKED PLAINTEXT SECRET STAGED FOR COMMIT!");
            eprintln!(
                "================================================================================"
            );
            eprintln!(
                "The following staged file(s) appear to contain unencrypted secrets but are NOT"
            );
            eprintln!("configured for encryption in .gitattributes:");
            for (f, reason) in &untracked_secret_files {
                eprintln!("  - '{f}' ({reason})");
            }
            eprintln!();
            eprintln!("If committed, these files will be stored as plaintext in Git history!");
            eprintln!();
            eprintln!("To protect these files with git-agecrypt:");
            eprintln!("  1. Add an encryption rule to .gitattributes, for example:");
            for (f, _) in &untracked_secret_files {
                eprintln!(
                    "     echo \"{f} filter=agecrypt diff=agecrypt merge=agecrypt -text\" >> .gitattributes"
                );
            }
            eprintln!("     git add .gitattributes");
            eprintln!("  2. Re-stage the files to trigger the encryption filter:");
            for (f, _) in &untracked_secret_files {
                eprintln!("     git reset HEAD \"{f}\" && git add \"{f}\"");
            }
            eprintln!();
            eprintln!("If these files are intentional non-secrets, bypass this check with:");
            eprintln!(
                "  git commit --no-verify  (or pass --allow-untracked-secrets to git-agecrypt check)"
            );
            eprintln!(
                "================================================================================"
            );
            return Err(anyhow!(
                "Commit aborted: untracked plaintext secret detected"
            ));
        }

        if !foreign_key_files.is_empty() {
            eprintln!();
            eprintln!(
                "================================================================================"
            );
            eprintln!(
                "  CRITICAL SECURITY ALERT: STAGED SECRET ENCRYPTED WITH REVOKED/FOREIGN KEY!"
            );
            eprintln!(
                "================================================================================"
            );
            eprintln!(
                "The following staged secret(s) are encrypted under a revoked or unknown key"
            );
            eprintln!("that does not match the repository's active master key:");
            for f in &foreign_key_files {
                eprintln!("  - {f}");
            }
            eprintln!();
            eprintln!("This typically happens when cherry-picking, merging an un-rekeyed branch,");
            eprintln!("or copying ciphertext blobs created prior to a key rotation (rekey).");
            eprintln!(
                "Committing these blobs would allow former collaborators who possess the revoked"
            );
            eprintln!("key to decrypt newly committed repository history!");
            eprintln!();
            eprintln!("To fix:");
            eprintln!("  1. Re-encrypt the historical secret under your active master key:");
            for f in &foreign_key_files {
                eprintln!("     git-agecrypt rewrap \"{f}\"");
            }
            eprintln!("  2. Or if you have the cleartext, overwrite the file and re-stage:");
            for f in &foreign_key_files {
                eprintln!("     git add \"{f}\"");
            }
            eprintln!(
                "================================================================================"
            );
            return Err(anyhow!(
                "Commit aborted: staged blob encrypted with revoked/foreign key"
            ));
        }

        if !corrupted_files.is_empty() {
            eprintln!();
            eprintln!(
                "================================================================================"
            );
            eprintln!("  CRITICAL SECURITY ALERT: CORRUPTED AGE CIPHERTEXT STAGED IN GIT INDEX!");
            eprintln!(
                "================================================================================"
            );
            eprintln!("The following staged secret(s) contain corrupted or malformed age headers:");
            for (f, err) in &corrupted_files {
                eprintln!("  - {f}: {err}");
            }
            eprintln!();
            eprintln!(
                "This typically occurs if 'git add -p' was used, or if binary ciphertext was patched."
            );
            eprintln!("To fix:");
            eprintln!("  git reset HEAD <files> && git add <files>");
            eprintln!(
                "================================================================================"
            );
            return Err(anyhow!(
                "Commit aborted: corrupted age ciphertext in git index"
            ));
        }

        Ok(())
    }

    /// Inspects commits being pushed during a `pre-push` hook invocation.
    /// Reads `<local_ref> <local_oid> <remote_ref> <remote_oid>` from stdin.
    pub fn check_pushed_commits(&self) -> Result<()> {
        if io::stdin().is_terminal() {
            eprintln!(
                "git-agecrypt: 'check --pre-push' is intended to be called by Git's pre-push hook via stdin."
            );
            eprintln!("No push refs received (interactive terminal detected).");
            return Ok(());
        }

        let stdin = io::stdin();
        let mut lines = Vec::new();
        for line in stdin.lock().lines() {
            let l = line?;
            let trimmed = l.trim().to_string();
            if !trimmed.is_empty() {
                lines.push(trimmed);
            }
        }

        if lines.is_empty() {
            return Ok(());
        }

        let zero_sha = "0000000000000000000000000000000000000000";
        let mut inspected_blobs = std::collections::HashSet::new();

        for line in &lines {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 4 {
                continue;
            }
            let _local_ref = parts[0];
            let local_oid = parts[1];
            let _remote_ref = parts[2];
            let remote_oid = parts[3];

            // Branch deletion: no commits being pushed
            if local_oid.starts_with(zero_sha) || local_oid.chars().all(|c| c == '0') {
                continue;
            }

            // Peel any annotated tag to its underlying commit
            let local_commit =
                peel_to_commit(&self.root, local_oid).unwrap_or_else(|| local_oid.to_string());
            let remote_commit =
                peel_to_commit(&self.root, remote_oid).unwrap_or_else(|| remote_oid.to_string());

            // Determine commit list
            let commits =
                if remote_commit.starts_with(zero_sha) || remote_commit.chars().all(|c| c == '0') {
                    // New remote ref: find commits in local_commit not in any remotes
                    let out = git_cmd_with_path(&self.root)
                        .args(["rev-list", &local_commit, "--not", "--remotes"])
                        .output();
                    match out {
                        Ok(o) if o.status.success() && !o.stdout.is_empty() => {
                            String::from_utf8_lossy(&o.stdout)
                                .lines()
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .collect::<Vec<_>>()
                        }
                        _ => {
                            // Fallback: list all commits reachable from local_commit (no arbitrary -n 100 cap)
                            let out2 = git_cmd_with_path(&self.root)
                                .args(["rev-list", &local_commit])
                                .output();
                            if let Ok(o2) = out2 {
                                String::from_utf8_lossy(&o2.stdout)
                                    .lines()
                                    .map(|s| s.trim().to_string())
                                    .filter(|s| !s.is_empty())
                                    .collect::<Vec<_>>()
                            } else {
                                vec![local_commit.clone()]
                            }
                        }
                    }
                } else {
                    // Updating existing remote ref: commits between remote_commit and local_commit
                    let range = format!("{remote_commit}..{local_commit}");
                    let out = git_cmd_with_path(&self.root)
                        .args(["rev-list", &range])
                        .output();
                    if let Ok(o) = out {
                        String::from_utf8_lossy(&o.stdout)
                            .lines()
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect::<Vec<_>>()
                    } else {
                        vec![local_commit.clone()]
                    }
                };

            for commit in &commits {
                let mut rule_violations = Vec::new();
                let commit_rules = self.load_commit_rules(commit, "pre-push", &mut rule_violations);
                if let Some(first_err) = rule_violations.first() {
                    return Err(anyhow!("Push rejected: {first_err}"));
                }

                // List files touched in this commit with raw modes, SHAs, and rename detection (-M)
                let diff_out = git_cmd_with_path(&self.root)
                    .args([
                        "diff-tree",
                        "--root",
                        "--no-commit-id",
                        "-r",
                        "-M",
                        "--raw",
                        "-z",
                        commit,
                    ])
                    .output();

                if let Ok(out) = diff_out
                    && out.status.success()
                {
                    let slices: Vec<&[u8]> = out
                        .stdout
                        .split(|&b| b == 0)
                        .filter(|s| !s.is_empty())
                        .collect();
                    let mut idx = 0;
                    while idx < slices.len() {
                        let meta_str = String::from_utf8_lossy(slices[idx]);
                        if !meta_str.starts_with(':') {
                            idx += 1;
                            continue;
                        }

                        let meta_parts: Vec<&str> = meta_str.split_whitespace().collect();
                        if meta_parts.len() < 5 {
                            idx += 1;
                            continue;
                        }

                        let new_mode = meta_parts[1];
                        let new_sha = meta_parts[3];
                        let status = meta_parts[4];

                        let is_rename = status.starts_with('R') || status.starts_with('C');
                        let (old_path_opt, path_str) = if is_rename {
                            if idx + 2 < slices.len() {
                                let old_p = String::from_utf8_lossy(slices[idx + 1]).to_string();
                                let new_p = String::from_utf8_lossy(slices[idx + 2]).to_string();
                                idx += 3;
                                (Some(old_p), new_p)
                            } else {
                                idx += 1;
                                continue;
                            }
                        } else if idx + 1 < slices.len() {
                            let p = String::from_utf8_lossy(slices[idx + 1]).to_string();
                            idx += 2;
                            (None, p)
                        } else {
                            idx += 1;
                            continue;
                        };

                        // Skip deletions
                        if status.starts_with('D')
                            || new_mode == "000000"
                            || new_sha.starts_with(zero_sha)
                            || new_sha.chars().all(|c| c == '0')
                        {
                            continue;
                        }
                        // Ignore symlinks (120000) and gitlinks/submodules (160000)
                        if new_mode == "120000" || new_mode == "160000" {
                            continue;
                        }

                        let norm_path = path_str.replace('\\', "/");
                        if !is_shell_safe_repo_path(&norm_path) {
                            return Err(anyhow!(
                                "Push rejected: unsafe filename '{norm_path}' for Git driver shell expansion in commit '{commit}'"
                            ));
                        }

                        let is_path_tracked = |p: &str| -> bool {
                            if !commit_rules.is_empty() {
                                crate::format::match_path_to_ring(p, &commit_rules).is_some()
                            } else {
                                self.is_file_tracked(p)
                            }
                        };

                        if let Some(old_p) = old_path_opt {
                            let norm_old = old_p.replace('\\', "/");
                            if is_path_tracked(&norm_old) && !is_path_tracked(&norm_path) {
                                eprintln!();
                                eprintln!(
                                    "================================================================================"
                                );
                                eprintln!(
                                    "  CRITICAL SECURITY ALERT: SECRET RENAMED TO UNENCRYPTED PATH IN PUSHED COMMIT!"
                                );
                                eprintln!(
                                    "================================================================================"
                                );
                                eprintln!(
                                    "Commit '{commit}' renames protected secret '{norm_old}' to unprotected path '{norm_path}'"
                                );
                                eprintln!(
                                    "================================================================================"
                                );
                                return Err(anyhow!(
                                    "Push rejected: protected secret '{norm_old}' renamed to unprotected path '{norm_path}' in commit '{commit}'"
                                ));
                            }
                        }

                        if !is_path_tracked(&norm_path) {
                            continue;
                        }

                        if inspected_blobs.contains(new_sha) {
                            continue;
                        }

                        // Fetch blob header directly by SHA to verify it is valid age ciphertext
                        if let Some(header) = self.read_blob_header(new_sha, 64 * 1024) {
                            let prefix_len = std::cmp::min(header.len(), AGE_HEADER_MAGIC.len());
                            let prefix = &header[..prefix_len];
                            if !is_age_ciphertext(prefix) {
                                eprintln!();
                                eprintln!(
                                    "================================================================================"
                                );
                                eprintln!(
                                    "  CRITICAL SECURITY ALERT: UNENCRYPTED SECRET IN PUSHED COMMIT!"
                                );
                                eprintln!(
                                    "================================================================================"
                                );
                                eprintln!(
                                    "Commit '{commit}' contains unencrypted secret: '{norm_path}'"
                                );
                                eprintln!(
                                    "Refusing to push plaintext secret to remote repository!"
                                );
                                eprintln!(
                                    "================================================================================"
                                );
                                return Err(anyhow!(
                                    "Push rejected: unencrypted secret in commit '{commit}': '{norm_path}'"
                                ));
                            }
                            if let Err(err) = age::Decryptor::new(&header[..]) {
                                eprintln!();
                                eprintln!(
                                    "================================================================================"
                                );
                                eprintln!(
                                    "  CRITICAL SECURITY ALERT: CORRUPTED AGE CIPHERTEXT IN PUSHED COMMIT!"
                                );
                                eprintln!(
                                    "================================================================================"
                                );
                                eprintln!(
                                    "Commit '{commit}' contains malformed age header in '{norm_path}': {err}"
                                );
                                eprintln!(
                                    "================================================================================"
                                );
                                return Err(anyhow!(
                                    "Push rejected: corrupted age ciphertext in commit '{commit}': '{norm_path}' ({err})"
                                ));
                            }
                            inspected_blobs.insert(new_sha.to_string());
                        }
                    }
                }
            }

            // Verify that all tracked secrets present in the target tip commit can be decrypted with active master key
            let mut tip_rule_violations = Vec::new();
            let tip_rules =
                self.load_commit_rules(&local_commit, "pre-push", &mut tip_rule_violations);
            let tree_out = git_cmd_with_path(&self.root)
                .args(["ls-tree", "-r", "-z", &local_commit])
                .output();
            if let Ok(to) = tree_out
                && to.status.success()
            {
                let mut tip_blobs: Vec<(String, String)> = Vec::new();
                for slice in to.stdout.split(|&b| b == 0) {
                    if slice.is_empty() {
                        continue;
                    }
                    let line_str = String::from_utf8_lossy(slice);
                    if let Some((meta, path)) = line_str.split_once('\t') {
                        let parts: Vec<&str> = meta.split_whitespace().collect();
                        if parts.len() >= 3 && parts[1] == "blob" && parts[0] != "120000" {
                            tip_blobs.push((parts[2].to_string(), path.replace('\\', "/")));
                        }
                    }
                }
                let tip_paths: Vec<String> = tip_blobs.iter().map(|(_, p)| p.clone()).collect();
                let tip_filters = if tip_rules.is_empty() {
                    self.get_file_filters_batch(&tip_paths)
                } else {
                    std::collections::HashMap::new()
                };
                let fallback_patterns = if tip_rules.is_empty() {
                    self.get_tracked_patterns().unwrap_or_default()
                } else {
                    Vec::new()
                };

                for (sha, norm_path) in tip_blobs {
                    let (is_tracked, file_ring): (bool, Option<String>) = if !tip_rules.is_empty() {
                        match crate::format::match_path_to_ring(&norm_path, &tip_rules) {
                            Some(r) if r == "default" => (true, None),
                            Some(r) => (true, Some(r)),
                            None => (false, None),
                        }
                    } else if let Some(f) = tip_filters.get(&norm_path) {
                        if f == "agecrypt" {
                            (true, None)
                        } else if let Some(r) = f.strip_prefix("agecrypt-") {
                            (true, Some(r.to_string()))
                        } else {
                            (false, None)
                        }
                    } else {
                        (
                            self.matches_tracked_pattern(&norm_path, &fallback_patterns),
                            None,
                        )
                    };

                    if is_tracked {
                        let file_master_id = if let Ok(Some(k)) =
                            self.read_local_master_key_for_ring(file_ring.as_deref())
                        {
                            MasterIdentity::from_str(&k).ok()
                        } else {
                            None
                        };

                        if let Some(ref id) = file_master_id
                            && let Some(header) = self.read_blob_header(&sha, 64 * 1024)
                            && let Ok(decryptor) = age::Decryptor::new(&header[..])
                            && let Err(age::DecryptError::NoMatchingKeys) =
                                decryptor.decrypt(std::iter::once(id as &dyn age::Identity))
                        {
                            eprintln!();
                            eprintln!(
                                "================================================================================"
                            );
                            eprintln!(
                                "  CRITICAL SECURITY ALERT: SECRET ENCRYPTED WITH REVOKED/HISTORICAL KEY!"
                            );
                            eprintln!(
                                "================================================================================"
                            );
                            eprintln!(
                                "Target branch tip '{local_commit}' contains a secret encrypted under a revoked or historical key: '{norm_path}'"
                            );
                            eprintln!(
                                "Run 'git-agecrypt rewrap {norm_path}' to re-encrypt under the active master key before pushing."
                            );
                            eprintln!(
                                "================================================================================"
                            );
                            return Err(anyhow!(
                                "Push rejected: secret in tip commit '{local_commit}' encrypted under revoked key: '{norm_path}'"
                            ));
                        }
                    }
                }
            }
        }

        Ok(())
    }
}
