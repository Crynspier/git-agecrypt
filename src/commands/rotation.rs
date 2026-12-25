#![forbid(unsafe_code)]

use git_agecrypt::crypto::MasterIdentity;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::str::FromStr;

use age::secrecy::ExposeSecret;
use anyhow::{Context, Result, anyhow};
use git_agecrypt::{crypto, format, git};
use zeroize::Zeroizing;

use super::validate_ring_arg;
use git::GitRepo;

pub(crate) fn cmd_rekey(force: bool, ring_opt: Option<&str>) -> Result<()> {
    let ring_opt = validate_ring_arg(ring_opt)?;
    let repo = GitRepo::discover()?;
    let _transaction_guard = repo.acquire_recovery_lock()?;
    format::ensure_supported_repository_format(&repo, ring_opt)?;
    if !repo.is_unlocked_for_ring(ring_opt) {
        return Err(anyhow!(
            "Repository/ring is locked. You must run 'git-agecrypt unlock' before rekeying."
        ));
    }

    // Safety check: ensure no uncommitted non-secret application files exist unless --force is used
    let dirty_non_secrets = repo.get_dirty_non_secret_files()?;
    if !dirty_non_secrets.is_empty() && !force {
        eprintln!();
        eprintln!(
            "git-agecrypt [WARNING]: Working tree has uncommitted modifications in non-secret file(s):"
        );
        for f in &dirty_non_secrets {
            eprintln!("  - {f}");
        }
        eprintln!();
        eprintln!(
            "Rekeying now risks bundling your unreviewed work-in-progress code into the security key-rotation commit."
        );
        eprintln!(
            "Please commit or stash your modifications before rekeying, or run with '--force' (-f) to proceed anyway."
        );
        return Err(anyhow!(
            "Rekey aborted: uncommitted modifications in non-secret files"
        ));
    }

    let keys_dir = repo.keys_dir_for_ring(ring_opt);
    if !keys_dir.exists() {
        return Err(anyhow!(
            "Keys directory not found in {}",
            keys_dir.display()
        ));
    }

    let ring_label = ring_opt.unwrap_or("default");
    eprintln!(
        "Starting repository rekeying for ring '{ring_label}' (rotating symmetric master key)..."
    );

    // 1. Discover all existing active recipients
    let entries = fs::read_dir(&keys_dir)?;
    let mut recipients_to_rekey: Vec<(PathBuf, String, Box<dyn age::Recipient + Send + 'static>)> =
        Vec::new();

    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("age") {
            let content = fs::read_to_string(&path)?;
            if let Some(pub_str) = crypto::extract_recipient_public_key(&content) {
                if let Ok(recipient) = crypto::parse_recipient(&pub_str) {
                    recipients_to_rekey.push((path, pub_str, recipient));
                } else {
                    return Err(anyhow!(
                        "Failed to parse recipient public key in {}: invalid recipient key",
                        path.display()
                    ));
                }
            } else {
                return Err(anyhow!(
                    "Recipient file {} lacks required '# public-key:' comment header. Rekey aborted to prevent partial rotation.",
                    path.display()
                ));
            }
        }
    }

    if recipients_to_rekey.is_empty() {
        return Err(anyhow!(
            "No valid recipients with recoverable public keys found in {}. \
             Cannot rotate master key without at least one recipient.",
            keys_dir.display()
        ));
    }

    // 2. Setup transactional backup and staging directories
    let state_dir = repo.ensure_local_state_dir_for_ring(ring_opt)?;
    let backup_dir = state_dir.join("rekey.backup");
    let staging_dir = state_dir.join("rekey.staging");
    let rekey_journal = state_dir.join("rekey.journal");

    if backup_dir.exists() {
        fs::remove_dir_all(&backup_dir)
            .context("Failed to clean up preexisting rekey backup directory")?;
    }
    if staging_dir.exists() {
        fs::remove_dir_all(&staging_dir)
            .context("Failed to clean up preexisting rekey staging directory")?;
    }
    fs::create_dir_all(backup_dir.join("keys"))?;
    fs::create_dir_all(staging_dir.join("keys"))?;

    let pub_file = repo.public_key_file_for_ring(ring_opt);
    if pub_file.exists() {
        fs::copy(&pub_file, backup_dir.join("repo.pub"))?;
    }
    for (path, _, _) in &recipients_to_rekey {
        if let Some(file_name) = path.file_name() {
            fs::copy(path, backup_dir.join("keys").join(file_name))?;
        }
    }
    let local_key_file = repo.local_master_key_file_for_ring(ring_opt);
    if local_key_file.exists() {
        let existing_key = Zeroizing::new(fs::read_to_string(&local_key_file)?);
        git::write_restricted_secret_file(&backup_dir.join("repo.key"), existing_key.as_bytes())?;
    }

    // 3. Generate brand new master identity
    let (new_identity, new_recipient) = crypto::generate_master_identity();
    let new_secret_str = new_identity.to_string();

    let journal_content = format!(
        "# format-version: 1\nring: {}\nnew_recipient: {}\n",
        ring_opt.unwrap_or("default"),
        new_recipient
    );
    let mut jf = File::create(&rekey_journal)?;
    jf.write_all(journal_content.as_bytes())?;
    jf.flush()?;
    jf.sync_all()?;
    git::sync_dir(&state_dir)?;
    git::crash_point("after_rekey_journal_create");

    // 4. Re-wrap new master key for all recipients into staging and verify each
    for (path, pub_str, recipient) in &recipients_to_rekey {
        let file_name = path
            .file_name()
            .ok_or_else(|| anyhow!("Invalid recipient path {}", path.display()))?;
        let staging_key_path = staging_dir.join("keys").join(file_name);
        let new_wrapped = crypto::wrap_master_key_with_metadata(
            new_secret_str.expose_secret(),
            recipient.as_ref(),
            pub_str,
        )?;
        git::write_atomic_metadata_file(&staging_key_path, new_wrapped.as_bytes())?;

        // Cryptographically verify recipient envelope syntax and age header before activating
        if let Err(e) = format::validate_wrapped_key_envelope(&new_wrapped) {
            let _ = fs::remove_file(&rekey_journal);
            let _ = fs::remove_dir_all(&staging_dir);
            let _ = fs::remove_dir_all(&backup_dir);
            return Err(anyhow!(
                "Sanity check failed for newly wrapped recipient envelope {}: {e}",
                staging_key_path.display()
            ));
        }
    }
    git::crash_point("after_rekey_staging_verified");

    // 5. Activation phase: atomically replace recipient envelopes, repo.pub, and local master key
    for (path, _, _) in &recipients_to_rekey {
        let file_name = path
            .file_name()
            .ok_or_else(|| anyhow!("Invalid recipient path {}", path.display()))?;
        let staging_key_path = staging_dir.join("keys").join(file_name);
        let content = fs::read(&staging_key_path)?;
        git::write_atomic_metadata_file(path, &content)?;
        let name_display = file_name.to_string_lossy();
        eprintln!("  * Re-wrapped key for {name_display}");
    }
    git::crash_point("during_rekey_envelope_switch");

    git::write_atomic_metadata_file(&pub_file, format!("{new_recipient}\n").as_bytes())?;
    git::crash_point("after_rekey_pub_write");

    repo.save_local_master_key_for_ring(new_secret_str.expose_secret(), ring_opt)?;
    git::crash_point("after_rekey_key_saved");

    repo.clear_cache_for_ring(ring_opt, false)?;
    git::crash_point("after_rekey_cache_purge");
    git::crash_point("after_old_delete");

    // 6. Re-stage strictly tracked secret files using targeted pathspecs (never '.'!)
    let ls_out = git::git_cmd_with_path(&repo.root)
        .args(["ls-files", "-z"])
        .output()
        .context("Failed to list tracked files")?;

    let all_tracked: Vec<String> = ls_out
        .stdout
        .split(|&b: &u8| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).to_string())
        .collect();
    let secret_files: Vec<String> = repo
        .filter_tracked_paths_for_ring(&all_tracked, ring_opt)
        .into_iter()
        .filter(|rel_str| repo.root.join(rel_str).is_file())
        .collect();

    if !secret_files.is_empty() {
        eprintln!("Re-encrypting working tree secrets with the new master key...");
        let mut streamed_ok = false;
        let mut last_staging_err = None;
        for attempt in 1..=3 {
            let child = git::git_cmd_with_path(&repo.root)
                .args([
                    "add",
                    "--renormalize",
                    "--pathspec-from-file=-",
                    "--pathspec-file-nul",
                ])
                .stdin(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn();

            match child {
                Ok(mut c) => {
                    let mut stdin_err = None;
                    if let Some(mut stdin) = c.stdin.take() {
                        for f in &secret_files {
                            if let Err(e) = stdin
                                .write_all(f.as_bytes())
                                .and_then(|_| stdin.write_all(b"\0"))
                            {
                                stdin_err = Some(e);
                                break;
                            }
                        }
                    }
                    if let Ok(out) = c.wait_with_output() {
                        if out.status.success() && stdin_err.is_none() {
                            streamed_ok = true;
                            break;
                        }
                        let err = String::from_utf8_lossy(&out.stderr);
                        if err.contains("index.lock") && attempt < 3 {
                            std::thread::sleep(std::time::Duration::from_millis(
                                50 * attempt as u64,
                            ));
                            continue;
                        }
                        last_staging_err = Some(if let Some(e) = stdin_err {
                            format!("stdin write error: {e}; git add stderr: {err}")
                        } else {
                            format!("git add exit {}: {err}", out.status)
                        });
                    }
                }
                Err(e) => {
                    last_staging_err = Some(format!("failed to spawn git add: {e}"));
                    break;
                }
            }
        }

        if !streamed_ok {
            if let Some(ref err) = last_staging_err {
                eprintln!(
                    "git-agecrypt rekey [NOTICE]: Primary streamed staging fallback triggered: {err}"
                );
            }
            // Fallback for older git versions or environments without pathspec-from-file support:
            // small command-line batches respecting Windows 8,191/32,767 character limits
            let mut current_batch: Vec<&str> = Vec::new();
            let mut current_len = 0;
            for f in &secret_files {
                if current_len + f.len() > 8000 && !current_batch.is_empty() {
                    let mut args = vec!["add", "--renormalize", "--"];
                    args.extend(current_batch.iter());
                    let out = git::run_git_cmd_with_index_retry(&repo.root, &args, 3)
                        .with_context(|| "Failed to execute git add fallback batch")?;
                    if !out.status.success() {
                        let err_msg = String::from_utf8_lossy(&out.stderr);
                        return Err(anyhow!(
                            "Failed to re-stage re-encrypted secret files (batch exit {}): {err_msg}\n\
                             Master key metadata was rotated, but staging of secrets failed.\n\
                             Run 'git-agecrypt rewrap --all' to re-stage remaining secrets.",
                            out.status
                        ));
                    }
                    current_batch.clear();
                    current_len = 0;
                }
                current_batch.push(f);
                current_len += f.len() + 1;
            }
            if !current_batch.is_empty() {
                let mut args = vec!["add", "--renormalize", "--"];
                args.extend(current_batch.iter());
                let out = git::run_git_cmd_with_index_retry(&repo.root, &args, 3)
                    .with_context(|| "Failed to execute git add fallback batch")?;
                if !out.status.success() {
                    let err_msg = String::from_utf8_lossy(&out.stderr);
                    return Err(anyhow!(
                        "Failed to re-stage re-encrypted secret files (batch exit {}): {err_msg}\n\
                         Master key metadata was rotated, but staging of secrets failed.\n\
                         Run 'git-agecrypt rewrap --all' to re-stage remaining secrets.",
                        out.status
                    ));
                }
            }
        }
    }

    // 7. Completed successfully: remove transaction journal, backup, and staging
    let _ = fs::remove_dir_all(&staging_dir);
    if backup_dir.exists()
        && let Err(e) = fs::remove_dir_all(&backup_dir)
    {
        eprintln!(
            "git-agecrypt [WARNING]: Failed to remove rekey backup directory {}: {e}. Manual cleanup recommended to remove old master key backup.",
            backup_dir.display()
        );
    }
    if rekey_journal.exists() {
        fs::remove_file(&rekey_journal)
            .context("Failed to remove rekey recovery journal after successful rekey")?;
    }
    git::crash_point("after_rekey_cleanup");

    eprintln!();
    eprintln!("Repository successfully re-keyed!");
    eprintln!(
        "Rotated master key and re-wrapped for {} active recipient(s).",
        recipients_to_rekey.len()
    );
    let commit_path = match ring_opt {
        Some(r) if r != "default" && !r.is_empty() => format!(".git-agecrypt/rings/{r}"),
        _ => ".git-agecrypt".to_string(),
    };
    eprintln!("To finalize and commit the rotation:");
    eprintln!("  git add {commit_path}");
    eprintln!("  git commit -m 'Rotate repository master key (rekey)'");
    Ok(())
}

/// RAII guard that ensures read-only filesystem attributes are restored on drop
/// even if operations fail or exit early with `?`.
struct ReadonlyGuard {
    path: PathBuf,
}

impl Drop for ReadonlyGuard {
    fn drop(&mut self) {
        if self.path.exists()
            && let Ok(mut perms) = fs::metadata(&self.path).map(|m| m.permissions())
        {
            perms.set_readonly(true);
            let _ = fs::set_permissions(&self.path, perms);
        }
    }
}

pub(crate) fn cmd_rewrap(
    paths: &[PathBuf],
    all: bool,
    identity_opt: Option<&str>,
    force: bool,
) -> Result<()> {
    let repo = GitRepo::discover()?;
    let _recovery_guard = repo.acquire_recovery_lock()?;
    format::ensure_supported_repository_format(&repo, None)?;

    let master_key_str = repo.read_local_master_key()?.ok_or_else(|| {
        anyhow!("Repository is locked. Run 'git-agecrypt unlock' before rewrapping.")
    })?;
    let active_id = MasterIdentity::from_str(&master_key_str).map_err(|e| anyhow!("{e}"))?;

    if paths.is_empty() && !all {
        return Err(anyhow!(
            "No files specified. Provide file paths to rewrap, or pass '--all' (-a) to scan all tracked secret files."
        ));
    }

    let mut target_rel_paths = Vec::new();

    if all {
        let ls_out = git::git_cmd_with_path(&repo.root)
            .args(["ls-files", "-z"])
            .output()
            .context("Failed to list repository files")?;

        let all_files: Vec<String> = ls_out
            .stdout
            .split(|&b: &u8| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).to_string())
            .collect();
        target_rel_paths = repo.filter_tracked_paths(&all_files);
    } else {
        let cwd = std::env::current_dir().unwrap_or_else(|_| repo.root.clone());
        let canon_root = fs::canonicalize(&repo.root).unwrap_or_else(|_| repo.root.clone());
        for p in paths {
            let abs_p = if p.is_absolute() {
                p.clone()
            } else {
                cwd.join(p)
            };
            let canon_abs = fs::canonicalize(&abs_p).unwrap_or_else(|_| abs_p.clone());
            let rel = match canon_abs.strip_prefix(&canon_root) {
                Ok(r) => r.to_string_lossy().replace('\\', "/"),
                Err(_) => match abs_p.strip_prefix(&repo.root) {
                    Ok(r) => r.to_string_lossy().replace('\\', "/"),
                    Err(_) => p.to_string_lossy().replace('\\', "/"),
                },
            };
            target_rel_paths.push(rel);
        }
    }

    if target_rel_paths.is_empty() {
        eprintln!("No tracked secret files found to rewrap.");
        return Ok(());
    }

    // Gather candidate identities to decrypt historical ciphertext
    let mut identities: Vec<Box<dyn age::Identity>> = Vec::new();
    identities.push(Box::new(active_id.clone()));

    if let Some(id_str) = identity_opt {
        let p = Path::new(id_str);
        if p.exists() {
            let ids = crypto::load_identities_from_file(p)?;
            identities.extend(ids);
        } else if let Ok(id) = MasterIdentity::from_str(id_str) {
            identities.push(Box::new(id));
        }
    }

    // Default SSH/age system keys
    let default_paths = crypto::get_default_identity_paths();
    for candidate in default_paths {
        if candidate.exists()
            && let Ok(ids) = crypto::load_identities_from_file_non_interactive(&candidate)
        {
            identities.extend(ids);
        }
    }

    // Also attempt to unwrap any historical master keys from .git-agecrypt/keys/*.age
    let keys_dir = repo.keys_dir();
    if keys_dir.exists()
        && let Ok(entries) = fs::read_dir(&keys_dir)
    {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) == Some("age")
                && let Ok(content) = fs::read_to_string(&p)
                && let Ok(hist_master) = crypto::unwrap_master_key(&content, &identities)
                && let Ok(hist_id) = MasterIdentity::from_str(&hist_master)
            {
                identities.push(Box::new(hist_id));
            }
        }
    }

    // Also discover historical master keys across Git commits (rekey history)
    let log_cmd = git::git_cmd_with_path(&repo.root)
        .args([
            "log",
            "HEAD",
            "--all",
            "--name-only",
            "--format=commit:%H",
            "--",
            ".git-agecrypt/keys",
        ])
        .output();

    if let Ok(out) = log_cmd
        && out.status.success()
    {
        let stdout_str = String::from_utf8_lossy(&out.stdout);
        let mut current_commit = String::new();
        for line in stdout_str.lines() {
            let trimmed = line.trim();
            if let Some(h) = trimmed.strip_prefix("commit:") {
                current_commit = h.to_string();
            } else if trimmed.ends_with(".age") && !current_commit.is_empty() {
                let cat_cmd = git::git_cmd_with_path(&repo.root)
                    .args([
                        "cat-file",
                        "blob",
                        &format!("{}:{}", current_commit, trimmed),
                    ])
                    .output();
                if let Ok(cat_out) = cat_cmd
                    && cat_out.status.success()
                {
                    let content = String::from_utf8_lossy(&cat_out.stdout);
                    if let Ok(hist_master) = crypto::unwrap_master_key(&content, &identities)
                        && let Ok(hist_id) = MasterIdentity::from_str(&hist_master)
                    {
                        identities.push(Box::new(hist_id));
                    }
                }
            }
        }
    }

    let mut rewrapped_count = 0;

    for rel_path in &target_rel_paths {
        let full_path = repo.root.join(rel_path);
        if !full_path.exists() {
            eprintln!(
                "git-agecrypt rewrap [WARNING]: File '{}' not found on disk. Skipping.",
                rel_path
            );
            continue;
        }

        let raw_bytes = fs::read(&full_path)?;
        let prefix_len = std::cmp::min(raw_bytes.len(), crypto::AGE_HEADER_MAGIC.len());
        let is_cipher = crypto::is_age_ciphertext(&raw_bytes[..prefix_len]);

        if is_cipher {
            let decryptor = match age::Decryptor::new(&raw_bytes[..]) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!(
                        "git-agecrypt rewrap [WARNING]: '{}' could not be parsed as Age ciphertext: {e}",
                        rel_path
                    );
                    continue;
                }
            };

            // Test if already decryptable with active master key
            let is_already_active =
                match decryptor.decrypt(std::iter::once(&active_id as &dyn age::Identity)) {
                    Ok(_) => true,
                    Err(age::DecryptError::NoMatchingKeys) => false,
                    Err(_) => false,
                };

            if is_already_active {
                if !all {
                    eprintln!(
                        "'{}' is already encrypted under active master key. Staging...",
                        rel_path
                    );
                    let _ = git::git_cmd_with_path(&repo.root)
                        .args(["add", "--", rel_path])
                        .status();
                }
                continue;
            }

            // Historical or foreign ciphertext: decrypt using gathered identities
            let id_refs: Vec<&dyn age::Identity> =
                identities.iter().map(|id| id.as_ref()).collect();
            let decryptor2 = age::Decryptor::new(&raw_bytes[..])
                .map_err(|e| anyhow!("Failed to parse age ciphertext in '{}': {e}", rel_path))?;

            let mut reader = match decryptor2.decrypt(id_refs.into_iter()) {
                Ok(r) => r,
                Err(e) => {
                    if repo.is_shallow() {
                        return Err(anyhow!(
                            "Cannot decrypt historical ciphertext in '{rel_path}' ({e}).\n\
                             Repository is a shallow clone (commit history is truncated).\n\
                             Historical rewrap requires commit history on shallow clones to discover rotated master keys.\n\
                             Run 'git fetch --unshallow' or configure 'fetch-depth: 0' in CI,\n\
                             or specify the historical decryption key directly via '--identity <KEY>'."
                        ));
                    }
                    return Err(anyhow!(
                        "Cannot decrypt historical ciphertext in '{}' ({}).\n\
                         Specify the decryption private key or historical master key via '--identity <KEY>'.",
                        rel_path,
                        e
                    ));
                }
            };

            // Stream decrypted plaintext into a temporary file in target parent dir for O(1) memory
            // and guaranteed same-filesystem affinity (preventing EXDEV on Docker / multi-mount setups).
            let parent_dir = match full_path.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("."),
            };
            let mut temp_dest = tempfile::NamedTempFile::new_in(parent_dir)?;
            io::copy(&mut reader, &mut temp_dest)?;
            temp_dest.flush()?;

            // Handle read-only permissions if present via RAII guard
            let orig_readonly = fs::metadata(&full_path)
                .map(|m| m.permissions().readonly())
                .unwrap_or(false);
            let _readonly_guard = if orig_readonly {
                if let Ok(mut perms) = fs::metadata(&full_path).map(|m| m.permissions()) {
                    git::set_permissions_writable(&mut perms);
                    let _ = fs::set_permissions(&full_path, perms);
                }
                Some(ReadonlyGuard {
                    path: full_path.clone(),
                })
            } else {
                None
            };

            // Atomically replace with exponential backoff for antivirus software on Windows
            let mut to_persist = temp_dest;
            let mut persisted = false;
            let mut last_err = None;
            for attempt in 0..5 {
                match to_persist.persist(&full_path) {
                    Ok(_) => {
                        persisted = true;
                        break;
                    }
                    Err(e) => {
                        last_err = Some(e.error);
                        to_persist = e.file;
                        std::thread::sleep(std::time::Duration::from_millis(10 * (1 << attempt)));
                    }
                }
            }
            if !persisted {
                let err_msg = last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "unknown error".to_string());
                return Err(anyhow!(
                    "Failed to replace '{}': {}",
                    full_path.display(),
                    err_msg
                ));
            }

            // Stage with git add: Git triggers clean_stream, which encrypts with active master key!
            let status = git::git_cmd_with_path(&repo.root)
                .args(["add", "--", rel_path])
                .status()
                .with_context(|| format!("Failed to stage rewrapped file '{rel_path}'"))?;

            // Explicitly drop guard here (restoring read-only attribute) before checking status
            drop(_readonly_guard);

            if status.success() {
                eprintln!(
                    "Successfully rewrapped '{}' under active master key.",
                    rel_path
                );
                rewrapped_count += 1;
            } else {
                return Err(anyhow!("Failed to re-stage '{}'", rel_path));
            }
        } else {
            if all {
                // In --all mode, skip files that are already plaintext on disk.
                // This protects uncommitted working-tree edits and WIP drafts from being prematurely staged!
                continue;
            }

            // User explicitly requested this path: check for uncommitted working-tree edits
            let status_out = git::git_cmd_with_path(&repo.root)
                .args(["status", "--porcelain", "-z", "--", rel_path])
                .output();
            if let Ok(st) = status_out
                && !st.stdout.is_empty()
                && !force
            {
                let entry = &st.stdout;
                if entry.len() >= 2 && entry[1] == b'M' {
                    eprintln!(
                        "git-agecrypt rewrap [WARNING]: File '{}' has unstaged local modifications in working tree.",
                        rel_path
                    );
                    eprintln!("Staging now would bundle your working-tree edits into the index.");
                    eprintln!(
                        "Run with '--force' (-f) to proceed with staging, or commit your edits first."
                    );
                    return Err(anyhow!(
                        "Rewrap aborted: uncommitted local modifications in '{rel_path}'"
                    ));
                }
            }

            // Plaintext on disk: stage it so clean filter encrypts it with active master key
            let status = git::git_cmd_with_path(&repo.root)
                .args(["add", "--", rel_path])
                .status()
                .with_context(|| format!("Failed to stage file '{rel_path}'"))?;

            if status.success() {
                eprintln!("Staged plaintext '{}' under active master key.", rel_path);
                rewrapped_count += 1;
            }
        }
    }

    eprintln!();
    eprintln!(
        "Rewrapped and staged {} file(s) under the active master key.",
        rewrapped_count
    );
    eprintln!("Files are now verified and ready to commit.");
    Ok(())
}
