#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{Context, Result, anyhow};

use super::GitRepo;
use super::fs_security::{
    crash_point, set_permissions_writable, sync_dir, write_atomic_metadata_file,
};
use super::worktree::git_cmd_with_path;
use crate::crypto::{AGE_HEADER_MAGIC, is_age_ciphertext};

impl GitRepo {
    /// Checks for and resolves any dangling or interrupted lock transactions on startup.
    ///
    /// If repo.key.locking exists:
    /// - If repo.key already exists, the transaction succeeded and locking_file is stale: delete it.
    /// - If repo.key does not exist, lock was interrupted (Ctrl+C, crash, SIGKILL): restore repo.key
    ///   AND selectively re-smudge any files recorded in WAL lock.journal (or raw ciphertexts/truncated 0-byte files).
    ///   Uncommitted plaintext modifications in any linked worktree are never overwritten.
    ///
    /// Also sweeps any orphaned temporary spool files left in .git/git-agecrypt/.
    pub fn recover_interrupted_transaction(&self) -> Result<()> {
        let _recovery_guard = self.acquire_recovery_lock()?;
        Ok(())
    }

    pub(super) fn recover_interrupted_transaction_locked(&self) -> Result<()> {
        let journal_file = self.lock_journal_file();
        let mut any_locking_found = false;
        let mut any_key_present = self.local_master_key_file().exists();

        // Collect all ring state directories (default ring + any scoped rings under rings/)
        let mut ring_state_dirs: Vec<(Option<String>, PathBuf)> =
            vec![(None, self.local_state_dir())];
        let rings_parent = self.local_state_dir().join("rings");
        if rings_parent.exists()
            && let Ok(entries) = fs::read_dir(&rings_parent)
        {
            for entry in entries.flatten() {
                if entry.path().is_dir() {
                    let rname = entry.file_name().to_string_lossy().to_string();
                    ring_state_dirs.push((Some(rname), entry.path()));
                }
            }
        }

        for (ring_name, state_dir) in &ring_state_dirs {
            let locking_file = state_dir.join("repo.key.locking");
            let key_file = state_dir.join("repo.key");
            if key_file.exists() {
                any_key_present = true;
            }
            if locking_file.exists() {
                any_locking_found = true;
                if key_file.exists() {
                    fs::remove_file(&locking_file).context(
                        "Failed to remove stale locking key after completed transaction",
                    )?;
                    if journal_file.exists() {
                        fs::remove_file(&journal_file)
                            .context("Failed to remove completed lock journal")?;
                    }
                } else {
                    let lock_mtime = fs::metadata(&locking_file)
                        .and_then(|m| m.modified())
                        .context("Failed to inspect interrupted lock transaction")?;
                    fs::rename(&locking_file, &key_file).context(
                        "Failed to restore master key from interrupted lock transaction",
                    )?;
                    sync_dir(state_dir)?;
                    any_key_present = true;
                    match ring_name {
                        Some(r) => eprintln!(
                            "git-agecrypt [WARNING]: Recovered interrupted lock transaction for ring '{r}'. Master key has been restored."
                        ),
                        None => eprintln!(
                            "git-agecrypt [WARNING]: Recovered interrupted lock transaction. Master key has been restored."
                        ),
                    }
                    // Replay recovery from WAL journal if present, or fallback to selective scan.
                    // The journal is retained automatically if replay fails.
                    self.replay_lock_journal_or_selective(Some(lock_mtime))?;
                }
            }
        }

        // Check for interrupted rekey transactions across all rings
        for (ring_name, state_dir) in &ring_state_dirs {
            let rekey_journal = state_dir.join("rekey.journal");
            if rekey_journal.exists() {
                self.recover_interrupted_rekey_for_ring(
                    ring_name.as_deref(),
                    state_dir,
                    &rekey_journal,
                )?;
            }
        }

        if !any_locking_found && journal_file.exists() {
            // Validate journal syntax first so a corrupted journal is never silently discarded.
            let content = fs::read_to_string(&journal_file)
                .context("Failed to read lock recovery journal")?;
            crate::format::parse_and_validate_lock_journal(&content)?;

            // A journal with an intact active key can only be from a crash
            // before the destructive key transition. It is safe to discard
            // that uncommitted journal. If the key is absent, however, the
            // repository state is ambiguous and the journal must be retained.
            if any_key_present {
                fs::remove_file(&journal_file)
                    .context("Failed to remove pre-transaction lock journal")?;
            } else {
                return Err(anyhow!(
                    "Lock journal exists without a master key or transaction marker; refusing to discard recovery metadata"
                ));
            }
        }

        // Clean up stale refresh.lock if older than 10s. This lock is auxiliary
        // state, so failure to remove it is non-fatal.
        let refresh_lock = self.local_state_dir().join("refresh.lock");
        if refresh_lock.exists()
            && let Ok(meta) = fs::metadata(&refresh_lock)
            && let Ok(mtime) = meta.modified()
            && let Ok(age) = mtime.elapsed()
            && age > std::time::Duration::from_secs(10)
        {
            let _ = fs::remove_file(&refresh_lock);
        }

        self.sweep_orphaned_tmp_files();
        Ok(())
    }

    /// Replays recovery for an interrupted lock transaction using the WAL journal (`lock.journal`),
    /// restoring any truncated (0-byte) or partially smudged (age ciphertext) secret files back to cleartext.
    /// If no journal exists (e.g. legacy transaction), falls back to scanning worktrees selectively.
    pub fn replay_lock_journal_or_selective(
        &self,
        lock_mtime: Option<std::time::SystemTime>,
    ) -> Result<()> {
        let journal_file = self.lock_journal_file();
        if journal_file.exists() {
            let content = fs::read_to_string(&journal_file)
                .context("Failed to read lock recovery journal")?;
            let entries = crate::format::parse_and_validate_lock_journal(&content)?;
            for (wt_str, rel_str) in &entries {
                let wt_path = PathBuf::from(wt_str);
                let rel_path = rel_str.as_str();
                let full_path = wt_path.join(rel_path);
                if full_path.exists() {
                    let repo_for_wt = GitRepo {
                        root: wt_path.clone(),
                        git_dir: self.git_dir.clone(),
                        common_dir: self.common_dir.clone(),
                    };

                    let is_empty = fs::metadata(&full_path)
                        .map(|m| m.len() == 0)
                        .unwrap_or(false);
                    let should_resmudge = if is_empty {
                        repo_for_wt.is_staged_blob_non_empty(rel_path)
                    } else if let Ok(mut f) = File::open(&full_path) {
                        let mut prefix = [0u8; AGE_HEADER_MAGIC.len()];
                        if let Ok(n) = f.read(&mut prefix) {
                            is_age_ciphertext(&prefix[..n])
                        } else {
                            false
                        }
                    } else {
                        false
                    };

                    if should_resmudge {
                        let orig_readonly = fs::metadata(&full_path)
                            .map(|m| m.permissions().readonly())
                            .unwrap_or(false);

                        if orig_readonly && let Ok(meta) = fs::metadata(&full_path) {
                            let mut perms = meta.permissions();
                            set_permissions_writable(&mut perms);
                            fs::set_permissions(&full_path, perms).context(
                                "Failed to make interrupted secret writable for recovery",
                            )?;
                        }

                        fs::remove_file(&full_path)
                            .context("Failed to remove interrupted secret before recovery")?;
                        let status = git_cmd_with_path(&wt_path)
                            .args(["checkout-index", "-f", "-u", "--", rel_path])
                            .status()
                            .context("Failed to restore interrupted secret from Git index")?;
                        if !status.success() {
                            return Err(anyhow!(
                                "Git failed to restore interrupted secret '{}': {status}",
                                full_path.display()
                            ));
                        }

                        if orig_readonly
                            && full_path.exists()
                            && let Ok(meta) = fs::metadata(&full_path)
                        {
                            let mut perms = meta.permissions();
                            perms.set_readonly(true);
                            fs::set_permissions(&full_path, perms)
                                .context("Failed to restore interrupted secret permissions")?;
                        }
                    }
                }
            }
            // Only discard the journal after every recorded recovery action has succeeded.
            fs::remove_file(&journal_file)
                .context("Failed to remove completed lock recovery journal")?;
            Ok(())
        } else {
            self.recover_worktrees_selective(lock_mtime)
        }
    }

    /// Selectively re-smudges only working tree files that currently contain raw Age ciphertext on disk.
    /// Does NOT touch plaintext files, ensuring uncommitted local modifications are never overwritten.
    /// 0-byte truncated files are only recovered if their modification timestamp aligns with the lock transaction (<= 60s).
    pub fn recover_worktrees_selective(
        &self,
        lock_mtime: Option<std::time::SystemTime>,
    ) -> Result<()> {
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
                        let is_empty = fs::metadata(&full_path)
                            .map(|m| m.len() == 0)
                            .unwrap_or(false);
                        let should_resmudge = if is_empty {
                            // 0-byte truncated file from interrupted checkout:
                            // Verify that file modification is temporally correlated with the lock transaction (within 60s).
                            // Intentional user modifications made outside the transaction window are preserved!
                            let file_mtime =
                                fs::metadata(&full_path).and_then(|m| m.modified()).ok();
                            let within_crash_window = match (file_mtime, lock_mtime) {
                                (Some(f_time), Some(l_time)) => {
                                    let diff = if f_time >= l_time {
                                        f_time.duration_since(l_time).unwrap_or_default()
                                    } else {
                                        l_time.duration_since(f_time).unwrap_or_default()
                                    };
                                    diff.as_secs() <= 60
                                }
                                _ => true,
                            };

                            within_crash_window && repo_for_wt.is_staged_blob_non_empty(&rel_path)
                        } else if let Ok(mut f) = File::open(&full_path) {
                            let mut prefix = [0u8; AGE_HEADER_MAGIC.len()];
                            if let Ok(n) = f.read(&mut prefix) {
                                is_age_ciphertext(&prefix[..n])
                            } else {
                                false
                            }
                        } else {
                            false
                        };

                        if should_resmudge {
                            let orig_readonly = fs::metadata(&full_path)
                                .map(|m| m.permissions().readonly())
                                .unwrap_or(false);

                            if orig_readonly && let Ok(meta) = fs::metadata(&full_path) {
                                let mut perms = meta.permissions();
                                set_permissions_writable(&mut perms);
                                let _ = fs::set_permissions(&full_path, perms);
                            }

                            let _ = fs::remove_file(&full_path);
                            let _ = git_cmd_with_path(&wt)
                                .args(["checkout-index", "-f", "-u", "--", &rel_path])
                                .status();

                            if orig_readonly
                                && full_path.exists()
                                && let Ok(meta) = fs::metadata(&full_path)
                            {
                                let mut perms = meta.permissions();
                                perms.set_readonly(true);
                                let _ = fs::set_permissions(&full_path, perms);
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Recovers an interrupted rekey transaction for a ring, rolling back to the previous
    /// generation if interrupted before complete activation, or completing cleanup if all
    /// metadata was already activated.
    ///
    /// Preserves the journal and backups until restoration is verified consistent, and
    /// propagates any restoration or verification errors to prevent premature deletion
    /// of recovery material.
    pub fn recover_interrupted_rekey_for_ring(
        &self,
        ring: Option<&str>,
        state_dir: &Path,
        rekey_journal: &Path,
    ) -> Result<()> {
        let content =
            fs::read_to_string(rekey_journal).context("Failed to read rekey recovery journal")?;

        let mut new_recipient_expected = None;
        for line in content.lines() {
            let line = line.trim();
            if let Some(val) = line.strip_prefix("new_recipient:") {
                new_recipient_expected = Some(val.trim().to_string());
            }
        }

        let pub_file = self.public_key_file_for_ring(ring);
        let current_pub = fs::read_to_string(&pub_file).unwrap_or_default();
        let current_pub_trimmed = current_pub.trim();

        let current_master_key = self.read_local_master_key_for_ring(ring).ok().flatten();
        let master_matches_new = match (&new_recipient_expected, &current_master_key) {
            (Some(expected), Some(mk)) => {
                if let Ok(id) = age::x25519::Identity::from_str(mk) {
                    format!("{}", id.to_public()) == *expected
                } else {
                    false
                }
            }
            _ => false,
        };

        let backup_dir = state_dir.join("rekey.backup");
        let staging_dir = state_dir.join("rekey.staging");

        if let Some(ref expected_pub) = new_recipient_expected
            && current_pub_trimmed == expected_pub
            && master_matches_new
        {
            // Completed key metadata rotation (Phase 1 key rotation succeeded before crash):
            // Clean up auxiliary staging and backup directories, and delete journal.
            let _ = fs::remove_dir_all(&staging_dir);
            if backup_dir.exists() {
                fs::remove_dir_all(&backup_dir).context(
                    "Failed to clean up rekey backup directory after completed rotation",
                )?;
            }
            fs::remove_file(rekey_journal)
                .context("Failed to remove rekey journal after completed rotation")?;

            let ring_label = ring.unwrap_or("default");
            eprintln!(
                "git-agecrypt [NOTICE]: Rekey key rotation for ring '{ring_label}' was previously completed. If any working tree secrets were not yet committed, run 'git-agecrypt rewrap --all' to ensure all files are re-staged."
            );
        } else {
            // Interrupted rekey transaction (interrupted before key rotation was fully active):
            // Roll back all recipient envelopes, repo.pub, and master key to the previous generation.
            if !backup_dir.exists() {
                return Err(anyhow!(
                    "Cannot recover interrupted rekey for ring '{}': backup directory {} is missing. Recovery journal preserved at {}. Manual recovery required.",
                    ring.unwrap_or("default"),
                    backup_dir.display(),
                    rekey_journal.display()
                ));
            }

            let backup_pub = backup_dir.join("repo.pub");
            if !backup_pub.exists() {
                return Err(anyhow!(
                    "Cannot recover interrupted rekey for ring '{}': backup public key {} is missing. Recovery journal preserved at {}. Manual recovery required.",
                    ring.unwrap_or("default"),
                    backup_pub.display(),
                    rekey_journal.display()
                ));
            }

            let backup_keys = backup_dir.join("keys");
            if !backup_keys.exists() {
                return Err(anyhow!(
                    "Cannot recover interrupted rekey for ring '{}': backup keys directory {} is missing. Recovery journal preserved at {}. Manual recovery required.",
                    ring.unwrap_or("default"),
                    backup_keys.display(),
                    rekey_journal.display()
                ));
            }

            let pub_content = fs::read(&backup_pub).with_context(|| {
                format!("Failed to read backup public key {}", backup_pub.display())
            })?;
            write_atomic_metadata_file(&pub_file, &pub_content).with_context(|| {
                format!("Failed to restore public key from {}", backup_pub.display())
            })?;

            let keys_dir = self.keys_dir_for_ring(ring);
            fs::create_dir_all(&keys_dir).with_context(|| {
                format!("Failed to ensure keys directory {}", keys_dir.display())
            })?;

            // Restore all backup keys
            for entry in fs::read_dir(&backup_keys).with_context(|| {
                format!(
                    "Failed to read backup keys directory {}",
                    backup_keys.display()
                )
            })? {
                let entry = entry?;
                let p = entry.path();
                if p.is_file() {
                    let dest = keys_dir.join(entry.file_name());
                    let content = fs::read(&p).with_context(|| {
                        format!("Failed to read backup key envelope {}", p.display())
                    })?;
                    write_atomic_metadata_file(&dest, &content).with_context(|| {
                        format!("Failed to restore recipient envelope {}", dest.display())
                    })?;
                }
            }

            // Remove any newly staged/activated keys that did not exist in backup
            if keys_dir.exists() {
                for entry in fs::read_dir(&keys_dir).with_context(|| {
                    format!("Failed to read keys directory {}", keys_dir.display())
                })? {
                    let entry = entry?;
                    let p = entry.path();
                    if p.is_file() && !backup_keys.join(entry.file_name()).exists() {
                        fs::remove_file(&p).with_context(|| {
                            format!(
                                "Failed to clean up uncommitted key envelope {}",
                                p.display()
                            )
                        })?;
                    }
                }
            }

            let backup_key = backup_dir.join("repo.key");
            if backup_key.exists() {
                let key_str = fs::read_to_string(&backup_key).with_context(|| {
                    format!("Failed to read backup master key {}", backup_key.display())
                })?;
                self.save_local_master_key_for_ring(&key_str, ring)
                    .context("Failed to restore local master key from backup")?;
            }

            // Verify repository consistency after restoration BEFORE deleting recovery assets:
            // 1. Verify repo.pub matches backup_pub
            let current_pub = fs::read_to_string(&pub_file)
                .context("Failed to read restored public key for consistency check")?;
            let expected_backup_pub = fs::read_to_string(&backup_pub)
                .context("Failed to read backup public key for consistency check")?;
            if current_pub.trim() != expected_backup_pub.trim() {
                return Err(anyhow!(
                    "Rekey recovery consistency check failed: restored public key does not match backup"
                ));
            }

            // 2. Verify all restored recipient envelopes parse validly
            for entry in fs::read_dir(&backup_keys)? {
                let entry = entry?;
                let p = entry.path();
                if p.is_file() {
                    let dest = keys_dir.join(entry.file_name());
                    if !dest.exists() {
                        return Err(anyhow!(
                            "Rekey recovery consistency check failed: restored key envelope {} is missing",
                            dest.display()
                        ));
                    }
                    let content = fs::read_to_string(&dest).with_context(|| {
                        format!("Failed to read restored envelope {}", dest.display())
                    })?;
                    crate::format::validate_wrapped_key_envelope(&content).with_context(|| {
                        format!(
                            "Restored envelope {} failed envelope validation",
                            dest.display()
                        )
                    })?;
                }
            }

            // 3. Verify local master key matches repo.pub if both are restored
            if backup_key.exists() {
                let restored_master = self
                    .read_local_master_key_for_ring(ring)
                    .context("Failed to read restored master key for consistency check")?
                    .ok_or_else(|| anyhow!("Restored master key is missing"))?;
                let id = age::x25519::Identity::from_str(&restored_master)
                    .map_err(|e| anyhow!("Restored master key is invalid: {e}"))?;
                let restored_pub =
                    fs::read_to_string(&pub_file).context("Failed to read restored public key")?;
                if format!("{}", id.to_public()) != restored_pub.trim() {
                    return Err(anyhow!(
                        "Rekey recovery consistency check failed: restored master key does not match restored repo.pub"
                    ));
                }
            }

            // Only remove staging, backup, and journal AFTER restoration and verification succeed!
            let _ = fs::remove_dir_all(&staging_dir);
            if backup_dir.exists() {
                fs::remove_dir_all(&backup_dir)
                    .context("Failed to clean up rekey backup directory")?;
            }
            fs::remove_file(rekey_journal).context("Failed to remove rekey recovery journal")?;

            let ring_label = ring.unwrap_or("default");
            eprintln!(
                "git-agecrypt [WARNING]: Recovered interrupted rekey transaction for ring '{ring_label}'. Rolled back recipient envelopes and master key to previous generation."
            );
        }

        Ok(())
    }

    /// Recursively scans .git/git-agecrypt/ and removes any abandoned temporary spool files
    /// (e.g. .tmp*, *tmp*, *.tmp) while strictly preserving persistent files (repo.key, *.age, *.pub).
    pub fn sweep_orphaned_tmp_files(&self) {
        let state_dir = self.local_state_dir();
        sweep_tmp_recursive(&state_dir);
    }

    /// Executes the mutation phase of a lock command while the caller holds
    /// the repository-wide recovery guard, rolling back `repo.key` and
    /// re-smudging files if the operation fails.
    /// Atomically stages `repo.key` -> `repo.key.locking`.
    /// If `f()` succeeds: removes `repo.key.locking` and `lock.journal`.
    /// If `f()` fails: restores `repo.key.locking` -> `repo.key` AND replays recovery from `lock.journal`.
    pub fn transactional_lock_for_ring<F: FnOnce() -> Result<()>>(
        &self,
        ring: Option<&str>,
        f: F,
    ) -> Result<()> {
        let key_file = self.local_master_key_file_for_ring(ring);

        // The caller holds the repository-wide recovery guard for the complete
        // lock command, including its preflight checks. This prevents startup
        // recovery or another key-changing command from observing half of the
        // transaction between validation and mutation.
        if !key_file.exists() {
            return f();
        }

        crash_point("before_tx_begin");

        // 1. Preflight check: ensure all secret files across all worktrees can be written to
        self.preflight_check_writable()
            .context("Aborting lock due to locked file(s)")?;

        // 2. Write-Ahead Log (WAL): Record all target secret files across all worktrees into lock.journal
        let journal_file = self.lock_journal_file();
        let mut journal_content = String::new();
        if let Ok(worktrees) = self.list_worktrees() {
            for wt in worktrees {
                if !wt.join(".git").exists() {
                    continue;
                }
                let repo_for_wt = GitRepo {
                    root: wt.clone(),
                    git_dir: self.git_dir.clone(),
                    common_dir: self.common_dir.clone(),
                };
                if let Ok(out) = git_cmd_with_path(&wt).args(["ls-files", "-z"]).output() {
                    let all_paths: Vec<String> = out
                        .stdout
                        .split(|&b| b == 0)
                        .filter(|s| !s.is_empty())
                        .map(|s| String::from_utf8_lossy(s).to_string())
                        .collect();
                    for rel_path in repo_for_wt.filter_tracked_paths_for_ring(&all_paths, ring) {
                        journal_content.push_str(&format!("{}\t{}\n", wt.display(), rel_path));
                    }
                }
            }
        }

        let mut jf =
            File::create(&journal_file).context("Failed to create lock WAL journal file")?;
        crash_point("after_journal_create");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&journal_file, fs::Permissions::from_mode(0o600))
                .context("Failed to restrict lock WAL journal permissions")?;
        }
        jf.write_all(journal_content.as_bytes())
            .context("Failed to write lock WAL journal file")?;
        crash_point("after_journal_transition");
        jf.sync_all()
            .context("Failed to synchronize lock journal")?;
        crash_point("after_journal_fsync");
        if let Some(parent) = journal_file.parent() {
            sync_dir(parent)?;
        }

        let state_dir = self.ensure_local_state_dir_for_ring(ring)?;
        let locking_file = state_dir.join("repo.key.locking");
        if locking_file.exists() {
            fs::remove_file(&locking_file)
                .context("Failed to remove stale locking key before starting transaction")?;
        }
        fs::rename(&key_file, &locking_file).context("Failed to stage master key for locking")?;
        crash_point("after_key_rename");
        sync_dir(&state_dir)?;
        crash_point("after_dir_fsync");

        match f() {
            Ok(()) => {
                crash_point("before_cleanup");
                if locking_file.exists() {
                    fs::remove_file(&locking_file)
                        .context("Failed to remove completed locking key")?;
                }
                if journal_file.exists() {
                    fs::remove_file(&journal_file)
                        .context("Failed to remove completed lock WAL journal")?;
                }
                sync_dir(&state_dir).context("Failed to synchronize completed lock cleanup")?;
                crash_point("after_cleanup");
                Ok(())
            }
            Err(err) => {
                // Rollback: restore the master key and replay the journal. Any
                // rollback failure is returned alongside the original operation
                // error; the journal remains available for startup recovery.
                let recovery = (|| -> Result<()> {
                    if locking_file.exists() {
                        let lock_mtime = fs::metadata(&locking_file)
                            .and_then(|m| m.modified())
                            .context("Failed to inspect locking key during rollback")?;
                        fs::rename(&locking_file, &key_file)
                            .context("Failed to restore master key during rollback")?;
                        sync_dir(&state_dir)
                            .context("Failed to synchronize master-key rollback")?;
                        self.replay_lock_journal_or_selective(Some(lock_mtime))
                            .context("Failed to replay lock journal during rollback")
                    } else {
                        Ok(())
                    }
                })();

                match recovery {
                    Ok(()) => Err(err),
                    Err(recovery_err) => Err(err.context(format!(
                        "Lock operation failed; rollback also failed: {recovery_err}"
                    ))),
                }
            }
        }
    }
}

/// Recursively scans `dir` and removes any abandoned temporary spool files
/// (e.g. .tmp*, *tmp*, *.tmp) while strictly preserving persistent files (repo.key, *.age, *.pub).
fn sweep_tmp_recursive(dir: &Path) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                sweep_tmp_recursive(&path);
            } else if let Some(file_name) = path.file_name().and_then(|n| n.to_str()) {
                let lower = file_name.to_lowercase();
                let is_spool = lower.starts_with(".tmp")
                    || lower.starts_with("tmp.")
                    || lower.ends_with(".tmp")
                    || lower.starts_with("repo.key.tmp.");
                if is_spool
                    && !lower.ends_with(".age")
                    && !lower.ends_with(".key")
                    && !lower.ends_with(".pub")
                    && lower != "repo.key"
                {
                    let _ = fs::remove_file(&path);
                }
            }
        }
    }
}
