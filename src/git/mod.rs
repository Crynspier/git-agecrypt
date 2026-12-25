#![deny(unsafe_code)]

mod attrs;
mod checks;
mod fs_security;
mod lock;
mod recovery;
mod worktree;

use crate::crypto::MasterIdentity;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::Command;
use std::str::FromStr;

use anyhow::{Context, Result, anyhow};
use sha2::Digest;

pub use attrs::{is_shell_safe_repo_path, validate_ring_name};
pub use fs_security::{
    crash_point, ensure_extended_path, ensure_not_symlink_or_reparse, open_pinned_secret_file,
    set_permissions_writable, sync_dir, write_atomic_metadata_file, write_restricted_secret_file,
};
pub use lock::{
    DEFAULT_RECOVERY_LOCK_TIMEOUT_MS, RecoveryLockGuard, acquire_recovery_lock,
    acquire_recovery_lock_with_timeout, configured_recovery_lock_timeout, is_pid_alive,
};
pub use worktree::{git_cmd_with_path, peel_to_commit, run_git_cmd_with_index_retry};

pub struct GitRepo {
    pub root: PathBuf,
    pub git_dir: PathBuf,
    pub common_dir: PathBuf,
}

impl GitRepo {
    /// Discovers the enclosing Git repository, git directory, and common directory (supporting worktrees).
    pub fn discover() -> Result<Self> {
        let output = Command::new("git")
            .args([
                "-c",
                "color.ui=false",
                "rev-parse",
                "--git-dir",
                "--git-common-dir",
                "--is-bare-repository",
            ])
            .output()
            .map_err(|e| anyhow!("Failed to execute git command: {e}. Is git installed?"))?;

        if !output.status.success() {
            return Err(anyhow!("Not inside a Git repository"));
        }

        let text = String::from_utf8(output.stdout)?;
        let mut lines = text.lines().map(|l| l.trim());
        let git_dir_str = lines
            .next()
            .ok_or_else(|| anyhow!("Failed to obtain git directory"))?;
        let common_dir_str = lines.next().unwrap_or(git_dir_str);
        let is_bare_str = lines.next().unwrap_or("false");
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

        let root_opt = if is_bare_str == "true" {
            None
        } else {
            let top_out = Command::new("git")
                .args(["-c", "color.ui=false", "rev-parse", "--show-toplevel"])
                .output()
                .map_err(|e| anyhow!("Failed to execute git command: {e}"))?;
            if !top_out.status.success() {
                return Err(anyhow!("Failed to obtain repository root"));
            }
            let top_str = String::from_utf8(top_out.stdout)?.trim().to_string();
            Some(top_str)
        };

        let git_dir_path = PathBuf::from(git_dir_str);
        let git_dir = if git_dir_path.is_absolute() {
            git_dir_path
        } else {
            cwd.join(git_dir_path)
        };

        let common_dir_path = PathBuf::from(common_dir_str);
        let common_dir = if common_dir_path.is_absolute() {
            common_dir_path
        } else {
            cwd.join(common_dir_path)
        };

        let root = match root_opt {
            Some(r) => PathBuf::from(r),
            None => git_dir.clone(),
        };

        Ok(Self {
            root,
            git_dir,
            common_dir,
        })
    }

    /// Checks whether this repository is a bare repository (no working tree).
    pub fn is_bare(&self) -> bool {
        let out = git_cmd_with_path(&self.root)
            .args(["rev-parse", "--is-bare-repository"])
            .output();
        if let Ok(o) = out
            && o.status.success()
        {
            return String::from_utf8_lossy(&o.stdout).trim() == "true";
        }
        false
    }

    /// Checks whether this repository is a shallow clone (e.g. created with `--depth 1`).
    pub fn is_shallow(&self) -> bool {
        let out = git_cmd_with_path(&self.root)
            .args(["rev-parse", "--is-shallow-repository"])
            .output();
        if let Ok(o) = out
            && o.status.success()
        {
            return String::from_utf8_lossy(&o.stdout).trim() == "true";
        }
        self.git_dir.join("shallow").exists()
    }

    /// Path to the committed `.git-agecrypt` directory.
    pub fn agecrypt_metadata_dir(&self) -> PathBuf {
        self.root.join(".git-agecrypt")
    }

    /// Returns the metadata directory for a given ring.
    /// If ring is None or "default", returns `.git-agecrypt`.
    /// Otherwise returns `.git-agecrypt/rings/<ring>`.
    pub fn ring_metadata_dir(&self, ring: Option<&str>) -> PathBuf {
        match ring {
            None | Some("default") | Some("") => self.agecrypt_metadata_dir(),
            Some(r) => self.agecrypt_metadata_dir().join("rings").join(r),
        }
    }

    /// Checks if a proposed or accessed ring name collides with an existing ring on disk differing only in case.
    /// On case-insensitive filesystems (Windows NTFS, macOS APFS), collisions lead to silent state contamination.
    pub fn check_ring_case_collision(&self, ring: &str) -> Result<()> {
        let rings_dir = self.agecrypt_metadata_dir().join("rings");
        if rings_dir.exists() {
            for entry in fs::read_dir(&rings_dir)? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().to_string();
                if name.eq_ignore_ascii_case(ring) && name != ring {
                    return Err(anyhow!(
                        "Security violation: ring name '{}' collides with existing ring '{}' differing only in letter case. On case-insensitive filesystems (Windows/macOS), this leads to state confusion. Please use exact matching case.",
                        ring,
                        name
                    ));
                }
            }
        }
        Ok(())
    }

    /// Path to the committed public key file (`.git-agecrypt/repo.pub`).
    pub fn public_key_file(&self) -> PathBuf {
        self.public_key_file_for_ring(None)
    }

    /// Path to the committed public key file for a ring.
    pub fn public_key_file_for_ring(&self, ring: Option<&str>) -> PathBuf {
        self.ring_metadata_dir(ring).join("repo.pub")
    }

    /// Path to the committed recipient keys directory (`.git-agecrypt/keys/`).
    pub fn keys_dir(&self) -> PathBuf {
        self.keys_dir_for_ring(None)
    }

    /// Path to recipient keys directory for a ring.
    pub fn keys_dir_for_ring(&self, ring: Option<&str>) -> PathBuf {
        self.ring_metadata_dir(ring).join("keys")
    }

    /// Path to local untracked cache directory in the common git dir (shared across worktrees).
    pub fn local_state_dir(&self) -> PathBuf {
        self.common_dir.join("git-agecrypt")
    }

    /// Path to local state directory for a ring.
    pub fn local_state_dir_for_ring(&self, ring: Option<&str>) -> PathBuf {
        match ring {
            None | Some("default") | Some("") => self.local_state_dir(),
            Some(r) => self.local_state_dir().join("rings").join(r),
        }
    }

    /// Ensures local state directory for a ring exists with 0700 permissions.
    pub fn ensure_local_state_dir_for_ring(&self, ring: Option<&str>) -> Result<PathBuf> {
        let state_dir = self.local_state_dir_for_ring(ring);
        fs::create_dir_all(&state_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700))
                .context("Failed to restrict git-agecrypt state directory permissions")?;
        }
        let spool_dir = self.spool_dir();
        fs::create_dir_all(&spool_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&spool_dir, fs::Permissions::from_mode(0o700))
                .context("Failed to restrict git-agecrypt spool directory permissions")?;
        }
        Ok(state_dir)
    }

    /// Path to the local auxiliary spool/cleanup directory (`.git/git-agecrypt/spool`).
    /// Large stream spools may instead use the host temporary-file facility.
    pub fn spool_dir(&self) -> PathBuf {
        let dir = self.local_state_dir().join("spool");
        ensure_extended_path(&dir)
    }

    /// Path to local untracked master key (`repo.key`).
    pub fn local_master_key_file(&self) -> PathBuf {
        self.local_master_key_file_for_ring(None)
    }

    /// Path to local untracked master key for a ring.
    pub fn local_master_key_file_for_ring(&self, ring: Option<&str>) -> PathBuf {
        self.local_state_dir_for_ring(ring).join("repo.key")
    }

    /// Path to ciphertext cache directory for a ring.
    pub fn cache_dir_for_ring(&self, ring: Option<&str>) -> PathBuf {
        let base_cache = self.local_state_dir_for_ring(ring).join("cache");
        let dir = if let Ok(pub_key) = fs::read_to_string(self.public_key_file_for_ring(ring)) {
            let digest = sha2::Sha256::digest(pub_key.trim().as_bytes());
            let hash_hex = crate::crypto::format_cache_hash(&digest);
            base_cache.join(&hash_hex[..16])
        } else {
            base_cache.join("default")
        };
        ensure_extended_path(&dir)
    }

    /// Purges cached ciphertexts for a specific ring, failing closed if transactional wipe is requested.
    pub fn clear_cache_for_ring(&self, ring: Option<&str>, transactional: bool) -> Result<()> {
        let base_cache = self.local_state_dir_for_ring(ring).join("cache");
        if base_cache.exists()
            && let Err(e) = fs::remove_dir_all(&base_cache)
        {
            if transactional {
                return Err(e).with_context(|| {
                    format!(
                        "Failed to transactionally wipe cache directory {}",
                        base_cache.display()
                    )
                });
            } else {
                eprintln!("git-agecrypt [WARN]: Non-fatal cache eviction error: {e}");
            }
        }
        Ok(())
    }

    /// Checks if the repository (default ring) is currently unlocked.
    pub fn is_unlocked(&self) -> bool {
        self.is_unlocked_for_ring(None)
    }

    /// Checks if a ring is currently unlocked with a valid age master key.
    pub fn is_unlocked_for_ring(&self, ring: Option<&str>) -> bool {
        if let Ok(Some(key_str)) = self.read_local_master_key_for_ring(ring) {
            MasterIdentity::from_str(&key_str).is_ok()
        } else {
            false
        }
    }

    /// List all registered rings in the repository (including "default" if configured).
    pub fn list_rings(&self) -> Result<Vec<String>> {
        let mut rings = Vec::new();
        if self.public_key_file().exists() || self.keys_dir().exists() {
            rings.push("default".to_string());
        }
        let rings_dir = self.agecrypt_metadata_dir().join("rings");
        if rings_dir.exists()
            && let Ok(entries) = fs::read_dir(rings_dir)
        {
            for entry in entries.flatten() {
                if let Ok(file_type) = entry.file_type()
                    && file_type.is_dir()
                {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if !name.starts_with('.') && !rings.contains(&name) {
                        rings.push(name);
                    }
                }
            }
        }
        rings.sort();
        Ok(rings)
    }

    /// Path to the write-ahead log (WAL) journal file for lock operations.
    pub fn lock_journal_file(&self) -> PathBuf {
        self.local_state_dir().join("lock.journal")
    }

    /// Reads the stored local master key if present.
    pub fn read_local_master_key(&self) -> Result<Option<String>> {
        self.read_local_master_key_for_ring(None)
    }

    /// Reads the stored local master key for a specific ring if present.
    pub fn read_local_master_key_for_ring(&self, ring: Option<&str>) -> Result<Option<String>> {
        let key_file = self.local_master_key_file_for_ring(ring);
        if !key_file.exists() {
            return Ok(None);
        }
        ensure_not_symlink_or_reparse(&key_file)?;
        match fs::read_to_string(&key_file) {
            Ok(content) => Ok(Some(content.trim().to_string())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("Failed to read {}", key_file.display())),
        }
    }

    /// Checks if the locally saved master key is stale relative to the committed `.git-agecrypt/repo.pub`.
    /// This happens when an upstream teammate re-keyed the repository and the current user pulled changes.
    pub fn is_local_master_key_stale(&self) -> Result<bool> {
        self.is_local_master_key_stale_for_ring(None)
    }

    /// Checks if the locally saved master key for a specific ring is stale.
    pub fn is_local_master_key_stale_for_ring(&self, ring: Option<&str>) -> Result<bool> {
        let pub_file = self.public_key_file_for_ring(ring);
        if !pub_file.exists() {
            return Ok(false);
        }
        let Some(key_str) = self.read_local_master_key_for_ring(ring)? else {
            return Ok(false);
        };
        let pub_content = fs::read_to_string(&pub_file)?;
        let expected_recipient = pub_content.trim();
        if expected_recipient.is_empty() {
            return Ok(false);
        }

        if let Ok(identity) = MasterIdentity::from_str(&key_str) {
            let actual_recipient = identity.to_public();
            if actual_recipient != expected_recipient {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
