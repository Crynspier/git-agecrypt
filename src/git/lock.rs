#![allow(unsafe_code)]

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{Context, Result, anyhow};
use fs2::FileExt;

use super::GitRepo;
use super::fs_security::ensure_not_symlink_or_reparse;
#[cfg(not(windows))]
use super::fs_security::open_pinned_secret_file;

/// Checks whether a process with the given PID is currently alive on the system.
#[cfg(windows)]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == std::process::id() {
        return true;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    const ERROR_ACCESS_DENIED: u32 = 5;

    unsafe {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn OpenProcess(
                dwDesiredAccess: u32,
                bInheritHandle: i32,
                dwProcessId: u32,
            ) -> *mut std::ffi::c_void;
            fn GetExitCodeProcess(hProcess: *mut std::ffi::c_void, lpExitCode: *mut u32) -> i32;
            fn CloseHandle(hObject: *mut std::ffi::c_void) -> i32;
            fn GetLastError() -> u32;
        }
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            let err = GetLastError();
            // If access is denied, the process exists and is alive under an elevated/foreign token
            return err == ERROR_ACCESS_DENIED;
        }
        let mut exit_code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut exit_code);
        CloseHandle(handle);
        ok != 0 && exit_code == STILL_ACTIVE
    }
}

#[cfg(not(windows))]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == std::process::id() {
        return true;
    }
    unsafe {
        unsafe extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        kill(pid as i32, 0) == 0
    }
}

/// Default maximum wait time (30 seconds) when acquiring `recovery.lock`.
/// Can be overridden via `GIT_AGECRYPT_LOCK_TIMEOUT_MS` for deterministic testing.
pub const DEFAULT_RECOVERY_LOCK_TIMEOUT_MS: u64 = 30_000;

/// Guard representing exclusive ownership of the repository-wide OS-level recovery and
/// mutation lock (`.git/git-agecrypt/recovery.lock` in `common_dir`).
///
/// # Locking & Durability Contract
/// - **Exclusive Coordinator**: All commands that mutate local keys (`repo.key`, `repo.key.locking`),
///   recovery journals (`lock.journal`), recipient envelopes (`.git-agecrypt/keys/*.age`),
///   or `.git/config` filter definitions must hold `RecoveryLockGuard` from before preflight
///   validation through completion.
/// - **OS-Managed Release**: Relies strictly on kernel-managed file descriptor/handle locks
///   (`flock` on Unix, `LockFileEx` on Windows). When a process exits or is killed (`SIGKILL` /
///   `TerminateProcess`), the OS kernel automatically releases the lock. `recovery.lock` is
///   never reclaimed via heuristic PID or mtime checks.
/// - **Path-Replacement Protection**: On Windows, `recovery.lock` is opened without
///   `FILE_SHARE_DELETE`, preventing unlinking or renaming while any handle is open. On Unix,
///   after `try_lock_exclusive()` succeeds, the locked file descriptor's `(st_dev, st_ino)` is
///   verified against `symlink_metadata(lock_path)` so an unlinked or replaced lock file is
///   never trusted.
/// - **Lock Ordering**: `recovery.lock` is the outermost lock across the repository and all
///   linked worktrees. Git's `index.lock` is acquired only inside a held `RecoveryLockGuard`.
/// - **Network Filesystem Caveat**: Network filesystems without reliable POSIX `flock` or SMB
///   byte-range locking (e.g., NFSv3 without `rpc.lockd`, mounts with `nolock`) are not
///   supported for concurrent multi-writer operations.
pub struct RecoveryLockGuard {
    // Keeping this handle alive keeps the OS-level lock held. The operating
    // system releases it when the handle or owning process goes away.
    file: File,
}

impl Drop for RecoveryLockGuard {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

pub fn configured_recovery_lock_timeout() -> std::time::Duration {
    if let Ok(val) = std::env::var("GIT_AGECRYPT_LOCK_TIMEOUT_MS")
        && let Ok(ms) = val.trim().parse::<u64>()
    {
        return std::time::Duration::from_millis(ms);
    }
    std::time::Duration::from_millis(DEFAULT_RECOVERY_LOCK_TIMEOUT_MS)
}

pub fn acquire_recovery_lock(state_dir: &Path) -> Result<RecoveryLockGuard> {
    acquire_recovery_lock_with_timeout(state_dir, configured_recovery_lock_timeout())
}

pub fn acquire_recovery_lock_with_timeout(
    state_dir: &Path,
    timeout: std::time::Duration,
) -> Result<RecoveryLockGuard> {
    if state_dir.exists() {
        ensure_not_symlink_or_reparse(state_dir)?;
    }
    fs::create_dir_all(state_dir).context("Failed to create local state directory")?;
    ensure_not_symlink_or_reparse(state_dir)?;
    let lock_path = state_dir.join("recovery.lock");
    ensure_not_symlink_or_reparse(&lock_path)?;

    let start = std::time::Instant::now();
    let mut attempt: u64 = 0;

    loop {
        ensure_not_symlink_or_reparse(&lock_path)?;

        #[cfg(windows)]
        let open_res = {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_SHARE_READ: u32 = 0x00000001;
            const FILE_SHARE_WRITE: u32 = 0x00000002;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x00200000;
            // Omit FILE_SHARE_DELETE so no concurrent process can unlink or replace recovery.lock
            // while a lock holder or waiter has an open handle.
            fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&lock_path)
        };

        #[cfg(not(windows))]
        let open_res = open_pinned_secret_file(state_dir, "recovery.lock", false);

        let file = match open_res {
            Ok(f) => f,
            Err(e) => {
                if start.elapsed() >= timeout {
                    return Err(e).with_context(|| {
                        format!(
                            "Timed out after {:?} opening repository recovery lock '{}'",
                            timeout,
                            lock_path.display()
                        )
                    });
                }
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(10.min(5 * attempt)));
                continue;
            }
        };

        ensure_not_symlink_or_reparse(&lock_path)?;

        match file.try_lock_exclusive() {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let fd_meta = file
                        .metadata()
                        .context("Failed to stat locked recovery.lock fd")?;
                    match fs::symlink_metadata(&lock_path) {
                        Ok(path_meta) => {
                            if path_meta.file_type().is_symlink() {
                                let _ = fs2::FileExt::unlock(&file);
                                return Err(anyhow!(
                                    "Security violation: recovery lock path '{}' was replaced with a symlink",
                                    lock_path.display()
                                ));
                            }
                            if fd_meta.dev() != path_meta.dev() || fd_meta.ino() != path_meta.ino()
                            {
                                // Coordination path was unlinked or replaced while waiting; retry on the live path.
                                let _ = fs2::FileExt::unlock(&file);
                                continue;
                            }
                        }
                        Err(_) => {
                            // File was unlinked on disk after we opened it; retry so we recreate and lock the live path.
                            let _ = fs2::FileExt::unlock(&file);
                            continue;
                        }
                    }
                }
                return Ok(RecoveryLockGuard { file });
            }
            Err(lock_err) => {
                if start.elapsed() >= timeout {
                    return Err(anyhow!(
                        "Timed out after {:?} waiting to acquire repository recovery lock '{}' (held by another active git-agecrypt process: {}). Wait for the concurrent operation to finish or terminate any hung git-agecrypt process.",
                        timeout,
                        lock_path.display(),
                        lock_err
                    ));
                }
                attempt += 1;
                let sleep_ms = (10 + attempt * 5).min(50);
                std::thread::sleep(std::time::Duration::from_millis(sleep_ms));
            }
        }
    }
}

impl GitRepo {
    /// Acquires the repository-wide `recovery.lock` and atomically performs any pending
    /// crash/lock-transaction recovery while holding the same lock guard.
    ///
    /// Because recovery runs under the returned `RecoveryLockGuard`, callers that hold this
    /// guard across preflight checks and mutations never have a lock gap between startup
    /// recovery and command execution.
    pub fn acquire_recovery_lock(&self) -> Result<RecoveryLockGuard> {
        let guard = acquire_recovery_lock(&self.local_state_dir())?;
        self.recover_interrupted_transaction_locked()?;
        Ok(guard)
    }

    /// Reads and validates the local master key only if it parses as a valid X25519
    /// identity matching the ring's committed `repo.pub`. Avoids returning an empty or
    /// partially-written key during concurrent refreshes and eliminates double-read TOCTOU.
    fn read_fresh_master_key_for_ring(&self, ring: Option<&str>) -> Option<String> {
        let pub_file = self.public_key_file_for_ring(ring);
        let expected_pub = fs::read_to_string(&pub_file).ok()?;
        let expected_pub = expected_pub.trim();
        if expected_pub.is_empty() {
            return None;
        }
        let key_str = self.read_local_master_key_for_ring(ring).ok()??;
        let id = age::x25519::Identity::from_str(&key_str).ok()?;
        if format!("{}", id.to_public()) == expected_pub {
            Some(key_str)
        } else {
            None
        }
    }

    /// Attempts to automatically synchronize and unwrap a rotated master key for a specific ring.
    pub fn try_auto_refresh_master_key_for_ring(
        &self,
        ring: Option<&str>,
    ) -> Result<Option<String>> {
        let keys_dir = self.keys_dir_for_ring(ring);
        if !keys_dir.exists() {
            return Ok(None);
        }

        // Fast-path: check if another worker already refreshed the key
        if let Some(fresh) = self.read_fresh_master_key_for_ring(ring) {
            return Ok(Some(fresh));
        }

        let state_dir = self.ensure_local_state_dir_for_ring(ring)?;
        let lock_path = state_dir.join("refresh.lock");
        let start = std::time::Instant::now();
        let mut _guard = None;

        // Acquire advisory lock with wait-and-adopt protocol for parallel smudge workers
        while start.elapsed() < std::time::Duration::from_secs(5) {
            if let Some(fresh) = self.read_fresh_master_key_for_ring(ring) {
                return Ok(Some(fresh));
            }

            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut file) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600));
                    }
                    let pid = std::process::id();
                    let now_ts = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let _ = write!(file, "{pid}:{now_ts}");
                    let _ = file.flush();

                    struct LockGuard(PathBuf);
                    impl Drop for LockGuard {
                        fn drop(&mut self) {
                            let _ = fs::remove_file(&self.0);
                        }
                    }
                    _guard = Some(LockGuard(lock_path.clone()));
                    drop(file);
                    break;
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    // Check PID liveness and timestamp to break stale or abandoned locks immediately
                    let mut is_stale = false;
                    if let Ok(content) = fs::read_to_string(&lock_path) {
                        let parts: Vec<&str> = content.trim().split(':').collect();
                        if let Some(pid_str) = parts.first()
                            && let Ok(pid) = pid_str.parse::<u32>()
                            && !is_pid_alive(pid)
                        {
                            is_stale = true;
                        }
                        if !is_stale
                            && parts.len() >= 2
                            && let Ok(ts) = parts[1].parse::<u64>()
                        {
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs();
                            if now.saturating_sub(ts) > 5 {
                                is_stale = true;
                            }
                        }
                    } else if let Ok(meta) = fs::metadata(&lock_path)
                        && let Ok(mtime) = meta.modified()
                        && let Ok(age) = mtime.elapsed()
                        && age > std::time::Duration::from_secs(5)
                    {
                        is_stale = true;
                    }

                    if is_stale {
                        let _ = fs::remove_file(&lock_path);
                        continue;
                    }

                    std::thread::sleep(std::time::Duration::from_millis(30));
                }
                Err(_) => {
                    std::thread::sleep(std::time::Duration::from_millis(30));
                }
            }
        }

        // H8: fail SAFE, not open. Without the advisory lock we must not race a
        // concurrent refresh and interleave a key rotation; degrade to the current key.
        if _guard.is_none() {
            eprintln!(
                "git-agecrypt [WARNING]: refresh.lock held by another process for over 5s; \
                 skipping automatic key refresh to avoid a concurrent key rotation. \
                 Run 'git-agecrypt unlock' to retry."
            );
            return self.read_local_master_key_for_ring(ring);
        }

        // Check again after acquiring the advisory lock
        if let Some(fresh) = self.read_fresh_master_key_for_ring(ring) {
            return Ok(Some(fresh));
        }

        // Only use non-interactive loader so we never touch stdin or prompt in background filter!
        let candidates = crate::crypto::get_default_identity_paths();
        let mut identities = Vec::new();
        for candidate in candidates {
            if candidate.exists()
                && let Ok(ids) =
                    crate::crypto::load_identities_from_file_non_interactive(&candidate)
            {
                identities.extend(ids);
            }
        }

        if identities.is_empty() {
            return Ok(None);
        }

        let expected_pub =
            if let Ok(pub_content) = fs::read_to_string(self.public_key_file_for_ring(ring)) {
                let trimmed = pub_content.trim().to_string();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed)
                }
            } else {
                None
            };

        let entries = fs::read_dir(&keys_dir)?;
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("age")
                && let Ok(content) = fs::read_to_string(&path)
                && let Ok(master_key) = crate::crypto::unwrap_master_key(&content, &identities)
            {
                if let Some(ref exp) = expected_pub
                    && let Ok(id) = age::x25519::Identity::from_str(&master_key)
                    && format!("{}", id.to_public()) != *exp
                {
                    continue;
                }
                let _recovery_guard = acquire_recovery_lock(&self.local_state_dir())?;
                self.save_local_master_key_for_ring(&master_key, ring)?;
                return Ok(Some(master_key));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_recovery_lock_serializes_concurrent_acquisition() {
        let temp = tempfile::tempdir().expect("Failed to create temporary lock directory");
        let state_dir = temp.path().to_path_buf();
        let first = acquire_recovery_lock(&state_dir).expect("First lock acquisition failed");
        let (acquired_tx, acquired_rx) = std::sync::mpsc::channel();
        let waiter_dir = state_dir.clone();
        let waiter = std::thread::spawn(move || {
            let _guard =
                acquire_recovery_lock(&waiter_dir).expect("Waiter lock acquisition failed");
            acquired_tx
                .send(())
                .expect("Failed to report lock acquisition");
        });

        assert!(
            acquired_rx
                .recv_timeout(std::time::Duration::from_millis(100))
                .is_err(),
            "A second process must not enter while the first lock is held"
        );
        drop(first);
        acquired_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("Waiter did not acquire the lock after release");
        waiter.join().expect("Lock waiter thread panicked");
    }

    #[test]
    fn test_is_pid_alive() {
        let my_pid = std::process::id();
        assert!(is_pid_alive(my_pid), "Current process must be alive");
        assert!(!is_pid_alive(99999999), "PID 99999999 must not be alive");
    }
}
