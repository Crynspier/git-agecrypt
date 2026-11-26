use anyhow::{Context, Result, anyhow};
use fs2::FileExt;
use glob::Pattern;
use sha2::Digest;
use std::fs::{self, File};
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::crypto::{AGE_HEADER_MAGIC, is_age_ciphertext};

/// Normalizes Windows paths to extended-length prefix (`\\?\`) when approaching MAX_PATH (260 chars).
/// Resolves relative paths to absolute paths first, and ensures all path separators are strictly backslashes (`\`)
/// because the Win32 verbatim `\\?\` prefix explicitly disables kernel path normalization and rejects forward slashes
/// or relative segments ('.' and '..') with ERROR_INVALID_NAME.
#[cfg(windows)]
pub fn ensure_extended_path(path: &Path) -> PathBuf {
    let abs_path = if path.is_relative() {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    } else {
        path.to_path_buf()
    };
    let s = abs_path.to_string_lossy().replace('/', "\\");
    if s.len() >= 240 && !s.starts_with(r"\\?\") {
        if let Ok(canonical) = fs::canonicalize(&abs_path) {
            let canon_str = canonical.to_string_lossy().replace('/', "\\");
            return PathBuf::from(canon_str);
        }
        if let Some(parent) = abs_path.parent()
            && let Ok(canon_parent) = fs::canonicalize(parent)
            && let Some(file_name) = abs_path.file_name()
        {
            let combined = canon_parent.join(file_name);
            let comb_str = combined.to_string_lossy().replace('/', "\\");
            return PathBuf::from(comb_str);
        }
        if let Some(stripped) = s.strip_prefix(r"\\") {
            return PathBuf::from(format!(r"\\?\UNC\{stripped}"));
        } else if s.chars().nth(1) == Some(':') {
            return PathBuf::from(format!(r"\\?\{s}"));
        }
    }
    PathBuf::from(s)
}

#[cfg(not(windows))]
pub fn ensure_extended_path(path: &Path) -> PathBuf {
    path.to_path_buf()
}

/// Cross-platform helper to safely make a file writable by its owner without setting group/world write bits on Unix.
#[inline]
pub fn set_permissions_writable(perms: &mut fs::Permissions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = perms.mode();
        perms.set_mode(mode | 0o200);
    }
    #[cfg(not(unix))]
    {
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
    }
}

/// In-flight deterministic crash hook for testing crash consistency under SIGKILL/TerminateProcess.
///
/// H4: fires only when BOTH `GIT_AGECRYPT_CRASH_HOOKS_ARMED=1` (explicit test-harness opt-in,
/// set by tests/common/mod.rs) AND `GIT_AGECRYPT_CRASH_POINT` matches `point_name`. Requiring the
/// separate arming flag prevents a stray `GIT_AGECRYPT_CRASH_POINT` in a production environment
/// from silently killing real clean/smudge/rekey processes.
#[inline]
pub fn crash_point(point_name: &'static str) {
    if std::env::var_os("GIT_AGECRYPT_CRASH_HOOKS_ARMED").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return;
    }
    if let Ok(target) = std::env::var("GIT_AGECRYPT_CRASH_POINT")
        && target == point_name
    {
        #[cfg(unix)]
        unsafe {
            libc::raise(libc::SIGKILL);
        }
        #[cfg(windows)]
        unsafe {
            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn GetCurrentProcess() -> isize;
                fn TerminateProcess(hProcess: isize, uExitCode: u32) -> i32;
            }
            TerminateProcess(GetCurrentProcess(), 137);
        }
    }
}

/// Opens a file inside parent_dir while guaranteeing protection against TOCTOU symlink swaps.
/// On Unix, uses `openat(..., O_NOFOLLOW)` on the directory descriptor.
/// On Windows, opens with `FILE_FLAG_OPEN_REPARSE_POINT` and verifies no reparse point.
pub fn open_pinned_secret_file(
    parent_dir: &Path,
    file_name: &str,
    create_excl: bool,
) -> Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::io::{FromRawFd, IntoRawFd};
        let dir_file = File::open(parent_dir)
            .with_context(|| format!("Failed to open parent dir {}", parent_dir.display()))?;
        let dir_fd = dir_file.into_raw_fd();
        let c_name = std::ffi::CString::new(file_name)?;
        let mut flags = libc::O_RDWR | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_CREAT;
        if create_excl {
            flags |= libc::O_EXCL;
        }
        let fd = unsafe { libc::openat(dir_fd, c_name.as_ptr(), flags, 0o600) };
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::close(dir_fd);
        }
        if fd < 0 {
            return Err(anyhow!("Failed to open pinned file '{file_name}': {err}"));
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x00200000;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        let full_path = parent_dir.join(file_name);
        let mut opts = fs::OpenOptions::new();
        opts.read(true).write(true);
        if create_excl {
            opts.create_new(true);
        } else {
            opts.create(true);
        }
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        let file = opts
            .open(&full_path)
            .with_context(|| format!("Failed to open pinned file {}", full_path.display()))?;
        // Validate directly on the open handle (zero TOCTOU race with path swaps).
        let meta = file.metadata().with_context(|| {
            format!(
                "Failed to inspect handle metadata for {}",
                full_path.display()
            )
        })?;
        if meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            return Err(anyhow!(
                "Security violation: path '{}' is a symlink or reparse point, which is strictly prohibited for security-critical repository metadata",
                full_path.display()
            ));
        }
        Ok(file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let full_path = parent_dir.join(file_name);
        ensure_not_symlink_or_reparse(&full_path)?;
        let mut opts = fs::OpenOptions::new();
        opts.read(true).write(true);
        if create_excl {
            opts.create_new(true);
        } else {
            opts.create(true);
        }
        let file = opts.open(&full_path)?;
        ensure_not_symlink_or_reparse(&full_path)?;
        Ok(file)
    }
}

/// Validates that a ring name conforms to strict security grammar:
/// - Must match ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$
/// - Length must be between 1 and 64 characters
/// - First character must be ASCII alphanumeric
/// - Subsequent characters may only be ASCII alphanumeric, '_', '.', or '-'
/// - Cannot equal "default", ".", or ".."
/// - Cannot match Windows reserved device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9)
pub fn validate_ring_name(ring: &str) -> Result<()> {
    if ring.is_empty() {
        return Err(anyhow!("Ring name cannot be empty"));
    }
    if ring.len() > 64 {
        return Err(anyhow!(
            "Ring name '{}' exceeds maximum allowed length of 64 characters",
            ring
        ));
    }
    if ring == "default" {
        return Err(anyhow!(
            "Ring name cannot be 'default' (the default ring is represented by omitting --ring)"
        ));
    }
    if ring == "." || ring == ".." {
        return Err(anyhow!("Ring name cannot be '.' or '..'"));
    }

    let first = ring.chars().next().unwrap();
    if !first.is_ascii_alphanumeric() {
        return Err(anyhow!(
            "Ring name '{}' must start with an alphanumeric character [a-zA-Z0-9]",
            ring
        ));
    }

    for c in ring.chars() {
        if !c.is_ascii_alphanumeric() && c != '_' && c != '.' && c != '-' {
            return Err(anyhow!(
                "Ring name '{}' contains invalid character '{}'. Only ASCII alphanumeric, '_', '.', and '-' are allowed",
                ring,
                c
            ));
        }
    }

    // Windows reserved device names check (case-insensitive)
    let stem = ring.split('.').next().unwrap_or(ring).to_ascii_uppercase();
    const RESERVED_NAMES: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if RESERVED_NAMES.contains(&stem.as_str()) {
        return Err(anyhow!(
            "Ring name '{}' matches reserved system device name '{}'",
            ring,
            stem
        ));
    }

    Ok(())
}

/// Returns true if a repository-relative path is safe to embed in Git filter/merge driver
/// command strings. Git expands `%f` / `%O` / `%A` / `%B` / `%P` in driver commands *through
/// the shell* without quoting, so characters such as `"`, backtick, `$`, or `\` in a tracked
/// filename would allow shell command injection in every clone of the repository (C2).
/// Control characters are rejected as well because NUL would panic `std::process::Command`
/// and newlines can corrupt `.gitattributes`.
pub fn is_shell_safe_repo_path(path: &str) -> bool {
    !path
        .bytes()
        .any(|b| matches!(b, b'"' | b'`' | b'$' | b'\\' | 0x00..=0x1f | 0x7f))
}

/// Requests synchronization of the parent directory entry on POSIX filesystems (directory fsync).
/// Safe no-op on platforms or pseudo-filesystems that do not support directory fsync;
/// this is not a universal proof of physical-media persistence.
pub fn sync_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        if path.is_dir()
            && let Ok(dir) = File::open(path)
        {
            match dir.sync_all() {
                Ok(()) => {}
                Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {}
                Err(e) if e.kind() == io::ErrorKind::Unsupported => {}
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("Failed to fsync directory {}", path.display()));
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Ensures that a sensitive path is not a symlink, directory junction, or reparse point.
/// This prevents symlink redirection attacks where an adversary swaps metadata or key paths.
pub fn ensure_not_symlink_or_reparse(path: &Path) -> Result<()> {
    if let Ok(meta) = path.symlink_metadata() {
        #[cfg(windows)]
        let is_reparse = {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        };
        #[cfg(not(windows))]
        let is_reparse = meta.file_type().is_symlink();

        if is_reparse {
            return Err(anyhow!(
                "Security violation: path '{}' is a symlink or reparse point, which is strictly prohibited for security-critical repository metadata",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Writes sensitive local secret material (such as a rekey master-key backup) with strict
/// owner-only permissions (`0o600` on Unix, explicit user-only ACL via `icacls` on Windows)
/// established *before* writing secret bytes, followed by `sync_all()` and parent `sync_dir()`.
pub fn write_restricted_secret_file(dest: &Path, contents: &[u8]) -> Result<()> {
    let parent = dest
        .parent()
        .ok_or_else(|| anyhow!("Secret file '{}' has no parent directory", dest.display()))?;
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("Invalid secret filename '{}'", dest.display()))?;
    fs::create_dir_all(parent)
        .with_context(|| format!("Failed to create secret directory {}", parent.display()))?;
    ensure_not_symlink_or_reparse(parent)?;
    if dest.exists() {
        ensure_not_symlink_or_reparse(dest)?;
        fs::remove_file(dest)
            .with_context(|| format!("Failed to remove existing secret file {}", dest.display()))?;
    }

    let mut file = open_pinned_secret_file(parent, file_name, true)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dest, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(windows)]
    {
        let user = std::env::var("USERNAME")
            .ok()
            .filter(|u| !u.is_empty())
            .ok_or_else(|| anyhow!("USERNAME is unavailable; cannot establish secret-file ACL"))?;
        let path_str = dest.to_string_lossy().replace('/', "\\");
        let grant_arg = format!("{user}:(R,W)");
        let out = Command::new("icacls")
            .arg(&path_str)
            .arg("/inheritance:r")
            .arg("/grant:r")
            .arg(&grant_arg)
            .output()
            .with_context(|| format!("Could not run icacls on {}", dest.display()))?;
        if !out.status.success() {
            return Err(anyhow!(
                "Failed to restrict permissions on {}: icacls exited {}: {}",
                dest.display(),
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }
    file.write_all(contents)?;
    file.flush()?;
    file.sync_all()?;
    sync_dir(parent)?;
    Ok(())
}

/// Atomically writes a committed metadata file (such as `repo.pub` or `.git-agecrypt/keys/*.age`)
/// by writing to a same-directory temporary file, calling `sync_all()`, and atomically replacing
/// the destination path so an interrupted `rekey` or `add-recipient` never leaves a truncated file.
pub fn write_atomic_metadata_file(dest: &Path, contents: &[u8]) -> Result<()> {
    let parent = dest
        .parent()
        .ok_or_else(|| anyhow!("Metadata file '{}' has no parent directory", dest.display()))?;
    fs::create_dir_all(parent)
        .with_context(|| format!("Failed to create metadata directory {}", parent.display()))?;
    ensure_not_symlink_or_reparse(parent)?;
    if dest.exists() {
        ensure_not_symlink_or_reparse(dest)?;
    }

    let mut temp = tempfile::NamedTempFile::new_in(parent).with_context(|| {
        format!(
            "Failed to create temporary metadata file in {}",
            parent.display()
        )
    })?;
    temp.as_file_mut()
        .write_all(contents)
        .with_context(|| format!("Failed to write temporary file for {}", dest.display()))?;
    temp.as_file_mut()
        .flush()
        .with_context(|| format!("Failed to flush temporary file for {}", dest.display()))?;
    temp.as_file_mut()
        .sync_all()
        .with_context(|| format!("Failed to sync temporary file for {}", dest.display()))?;
    temp.persist(dest)
        .map_err(|e| e.error)
        .with_context(|| format!("Failed to atomically replace {}", dest.display()))?;
    sync_dir(parent)?;
    Ok(())
}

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
            let hash_hex = format!("{:x}", digest);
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
            age::x25519::Identity::from_str(&key_str).is_ok()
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

    /// Atomically stores the master secret key for a specific ring.
    pub fn save_local_master_key_for_ring(
        &self,
        secret_key: &str,
        ring: Option<&str>,
    ) -> Result<()> {
        let state_dir = self.ensure_local_state_dir_for_ring(ring)?;
        ensure_not_symlink_or_reparse(&state_dir)?;
        let dest = self.local_master_key_file_for_ring(ring);
        if dest.exists() {
            ensure_not_symlink_or_reparse(&dest)?;
        }

        static TEMP_KEY_COUNTER: AtomicU64 = AtomicU64::new(0);
        let nonce = TEMP_KEY_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp_filename = format!("repo.key.tmp.{}.{}", std::process::id(), nonce);
        let temp_path = state_dir.join(&temp_filename);
        crash_point("after_tmp_create");
        {
            let mut file = open_pinned_secret_file(&state_dir, &temp_filename, true)?;
            // Establish restrictive permissions before any key bytes are written.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let perms = fs::Permissions::from_mode(0o600);
                fs::set_permissions(&temp_path, perms)?;
            }

            #[cfg(windows)]
            {
                let user = std::env::var("USERNAME")
                    .ok()
                    .filter(|user| !user.is_empty())
                    .ok_or_else(|| {
                        anyhow!("USERNAME is unavailable; cannot establish key-file ACL")
                    })?;
                {
                    let path_str = temp_path.to_string_lossy().replace('/', "\\");
                    let grant_arg = format!("{user}:(R,W)");
                    // H6: never ignore the result - a failed ACL means the plaintext temp
                    // file is readable by other local users, which must be surfaced.
                    match Command::new("icacls")
                        .arg(&path_str)
                        .arg("/inheritance:r")
                        .arg("/grant:r")
                        .arg(&grant_arg)
                        .output()
                    {
                        Ok(out) if out.status.success() => {}
                        Ok(out) => {
                            return Err(anyhow!(
                                "Failed to restrict permissions on {}: icacls exited {}: {}",
                                temp_path.display(),
                                out.status,
                                String::from_utf8_lossy(&out.stderr).trim()
                            ));
                        }
                        Err(e) => {
                            return Err(anyhow!(
                                "Could not run icacls to restrict permissions on {}: {e}",
                                temp_path.display()
                            ));
                        }
                    }
                }
            }

            file.write_all(secret_key.trim().as_bytes())?;
            file.flush()?;
            file.sync_all()?;
            crash_point("after_plaintext_write");
        }

        let dest = self.local_master_key_file_for_ring(ring);

        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            let from_wide: Vec<u16> = temp_path.as_os_str().encode_wide().chain(Some(0)).collect();
            let to_wide: Vec<u16> = dest.as_os_str().encode_wide().chain(Some(0)).collect();
            const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
            const MOVEFILE_WRITE_THROUGH: u32 = 0x8;

            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn MoveFileExW(
                    lpExistingFileName: *const u16,
                    lpNewFileName: *const u16,
                    dwFlags: u32,
                ) -> i32;
            }

            let mut success = false;
            for _ in 0..5 {
                let ret = unsafe {
                    MoveFileExW(
                        from_wide.as_ptr(),
                        to_wide.as_ptr(),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                    )
                };
                if ret != 0 {
                    success = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            if !success {
                // Never remove the last known-good key as a replacement fallback.
                // If Windows cannot perform an atomic replacement, retain the
                // existing key and return an error; the temporary key remains
                // recoverable and is cleaned up by the caller/startup sweep.
                return Err(anyhow!(
                    "Failed to atomically replace master key {}; the existing key was preserved",
                    dest.display()
                ));
            }
        }

        #[cfg(not(windows))]
        {
            fs::rename(&temp_path, &dest)?;
        }
        crash_point("after_key_rename");
        sync_dir(&state_dir)?;
        crash_point("after_dir_fsync");
        Ok(())
    }

    /// Checks for and resolves any dangling or interrupted lock transactions on startup.
    ///
    /// If repo.key.locking exists:
    /// - If repo.key already exists, the transaction succeeded and locking_file is stale: delete it.
    /// - If repo.key does not exist, lock was interrupted (Ctrl+C, crash, SIGKILL): restore repo.key
    ///   AND selectively re-smudge any files recorded in WAL lock.journal (or raw ciphertexts/truncated 0-byte files).
    ///   Uncommitted plaintext modifications in any linked worktree are never overwritten.
    ///
    /// Also sweeps any orphaned temporary spool files left in .git/git-agecrypt/.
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

    pub fn recover_interrupted_transaction(&self) -> Result<()> {
        let _recovery_guard = self.acquire_recovery_lock()?;
        Ok(())
    }

    fn recover_interrupted_transaction_locked(&self) -> Result<()> {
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

        if let Ok(identity) = age::x25519::Identity::from_str(&key_str) {
            let actual_recipient = format!("{}", identity.to_public());
            if actual_recipient != expected_recipient {
                return Ok(true);
            }
        }
        Ok(false)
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
        if !self
            .is_local_master_key_stale_for_ring(ring)
            .unwrap_or(true)
        {
            return self.read_local_master_key_for_ring(ring);
        }

        let state_dir = self.ensure_local_state_dir_for_ring(ring)?;
        let lock_path = state_dir.join("refresh.lock");
        let start = std::time::Instant::now();
        let mut _guard = None;

        // Acquire advisory lock with wait-and-adopt protocol for parallel smudge workers
        while start.elapsed() < std::time::Duration::from_secs(5) {
            if !self
                .is_local_master_key_stale_for_ring(ring)
                .unwrap_or(true)
            {
                return self.read_local_master_key_for_ring(ring);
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

        // Check again after acquiring or timing out
        if !self
            .is_local_master_key_stale_for_ring(ring)
            .unwrap_or(true)
        {
            return self.read_local_master_key_for_ring(ring);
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

    /// Reads patterns configured for agecrypt from `.gitattributes` and validates attributes.
    pub fn get_tracked_patterns(&self) -> Result<Vec<String>> {
        self.get_tracked_patterns_for_ring(None)
    }

    /// Reads patterns configured for any agecrypt ring from `.gitattributes`.
    pub fn get_tracked_patterns_all_rings(&self) -> Result<Vec<String>> {
        let gitattributes_path = self.root.join(".gitattributes");
        if !gitattributes_path.exists() {
            return Ok(Vec::new());
        }
        let content = fs::read_to_string(&gitattributes_path)?;
        let mut patterns = Vec::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.contains("filter=agecrypt") {
                let parts: Vec<&str> = trimmed.split_whitespace().collect();
                if let Some(pat) = parts.first() {
                    patterns.push(pat.to_string());
                }
            }
        }
        Ok(patterns)
    }

    /// Reads patterns configured for agecrypt (or a specific ring) from `.gitattributes`.
    pub fn get_tracked_patterns_for_ring(&self, ring: Option<&str>) -> Result<Vec<String>> {
        let gitattributes_path = self.root.join(".gitattributes");
        if !gitattributes_path.exists() {
            return Ok(Vec::new());
        }

        let is_default = matches!(ring, None | Some("default") | Some(""));
        let target_ring = if is_default { "default" } else { ring.unwrap() };

        let content = fs::read_to_string(&gitattributes_path)?;
        let mut patterns = Vec::new();

        if let Ok(rules) = crate::format::parse_gitattributes_rules(&content) {
            for (pat, r) in rules {
                if r == target_ring {
                    patterns.push(pat);
                }
            }
        }

        // Warnings for driver collisions or missing binary flags
        let filter_needle = if is_default {
            "filter=agecrypt".to_string()
        } else {
            format!("filter=agecrypt-{}", ring.unwrap())
        };
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.contains(&filter_needle) {
                if trimmed.contains("filter=lfs") {
                    eprintln!(
                        "git-agecrypt [WARNING]: Rule in .gitattributes specifies both '{filter_needle}' and 'filter=lfs'. \
                         Git does not support filter chaining; one driver will silently override the other!"
                    );
                }
                if !trimmed.contains("-text") && !trimmed.contains("binary") {
                    eprintln!(
                        "git-agecrypt [WARNING]: Rule in .gitattributes does not specify '-text'. \
                         Add '-text' to ensure Git never corrupts binary Age ciphertexts with Windows CRLF conversion."
                    );
                }
            }
        }

        Ok(patterns)
    }

    /// Checks if a file path matches any tracked agecrypt pattern.
    pub fn matches_tracked_pattern(&self, file_path: &str, patterns: &[String]) -> bool {
        let normalized = file_path.replace('\\', "/");
        for pat in patterns {
            if let Ok(matcher) = Pattern::new(pat) {
                if matcher.matches(&normalized) {
                    return true;
                }
                // Handle patterns like "secrets/**" matching "secrets/sub/file.env"
                if pat.ends_with("/**") {
                    let prefix = pat.trim_end_matches("/**");
                    if prefix.is_empty()
                        || normalized == prefix
                        || normalized.starts_with(&format!("{prefix}/"))
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Batch-queries Git's `filter` attribute for many paths in a single `git check-attr --stdin -z`
    /// subprocess instead of spawning one process per file (eliminates O(N) subprocess overhead).
    pub fn get_file_filters_batch(
        &self,
        paths: &[String],
    ) -> std::collections::HashMap<String, String> {
        let mut results = std::collections::HashMap::new();
        if paths.is_empty() {
            return results;
        }

        let normalized_paths: Vec<String> = paths
            .iter()
            .map(|p| p.trim_matches('"').trim_matches('\'').replace('\\', "/"))
            .collect();

        let mut child = match git_cmd_with_path(&self.root)
            .args(["check-attr", "--stdin", "-z", "filter"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => return results,
        };

        // Write stdin on a scoped thread so large path lists never deadlock against stdout pipe buffering.
        let stdin_opt = child.stdin.take();
        let output_res = std::thread::scope(|s| {
            let writer_handle = s.spawn(move || {
                if let Some(mut stdin) = stdin_opt {
                    let mut buf = Vec::with_capacity(normalized_paths.len() * 32);
                    for p in &normalized_paths {
                        buf.extend_from_slice(p.as_bytes());
                        buf.push(0);
                    }
                    let _ = stdin.write_all(&buf);
                }
            });
            let out = child.wait_with_output();
            let _ = writer_handle.join();
            out
        });

        if let Ok(output) = output_res
            && output.status.success()
        {
            // Output format with `-z`: <path>\0<attribute>\0<value>\0 repeated
            let mut fields = output.stdout.split(|&b| b == 0);
            while let (Some(path_bytes), Some(_attr_bytes), Some(val_bytes)) =
                (fields.next(), fields.next(), fields.next())
            {
                if path_bytes.is_empty() {
                    continue;
                }
                let path = String::from_utf8_lossy(path_bytes).replace('\\', "/");
                let val = String::from_utf8_lossy(val_bytes).trim().to_string();
                if val != "unspecified" && val != "unset" {
                    results.insert(path, val);
                }
            }
        }
        results
    }

    /// Batch version of `is_file_tracked`: returns only paths governed by any `agecrypt` ring filter.
    pub fn filter_tracked_paths(&self, paths: &[String]) -> Vec<String> {
        if paths.is_empty() {
            return Vec::new();
        }
        let filters = self.get_file_filters_batch(paths);
        let fallback_patterns = self.get_tracked_patterns().unwrap_or_default();
        paths
            .iter()
            .filter(|p| {
                let norm = p.trim_matches('"').trim_matches('\'').replace('\\', "/");
                if let Some(actual) = filters.get(&norm) {
                    if actual == "agecrypt" {
                        return true;
                    }
                    if let Some(ring_suffix) = actual.strip_prefix("agecrypt-")
                        && !ring_suffix.is_empty()
                        && validate_ring_name(ring_suffix).is_ok()
                    {
                        return true;
                    }
                }
                self.matches_tracked_pattern(&norm, &fallback_patterns)
            })
            .cloned()
            .collect()
    }

    /// Batch version of `is_file_tracked_for_ring`: returns only paths governed by the specified ring.
    pub fn filter_tracked_paths_for_ring(
        &self,
        paths: &[String],
        ring: Option<&str>,
    ) -> Vec<String> {
        if paths.is_empty() {
            return Vec::new();
        }
        let is_default = matches!(ring, None | Some("default") | Some(""));
        let expected_filter = if is_default {
            "agecrypt".to_string()
        } else {
            let r = ring.unwrap();
            if validate_ring_name(r).is_err() {
                return Vec::new();
            }
            format!("agecrypt-{r}")
        };

        let filters = self.get_file_filters_batch(paths);
        let fallback_patterns = self.get_tracked_patterns_for_ring(ring).unwrap_or_default();

        paths
            .iter()
            .filter(|p| {
                let norm = p.trim_matches('"').trim_matches('\'').replace('\\', "/");
                if let Some(actual) = filters.get(&norm) {
                    if actual == &expected_filter {
                        return true;
                    }
                    if actual == "agecrypt" || actual.starts_with("agecrypt-") {
                        return false;
                    }
                }
                self.matches_tracked_pattern(&norm, &fallback_patterns)
            })
            .cloned()
            .collect()
    }

    /// Gets the filter attribute value configured for `file_path`.
    pub fn get_file_filter(&self, file_path: &str) -> Option<String> {
        let clean = file_path.trim_matches('"').trim_matches('\'');
        let normalized = clean.replace('\\', "/");
        let output = git_cmd_with_path(&self.root)
            .args(["check-attr", "filter", "--", &normalized])
            .output()
            .ok()?;
        if output.status.success() {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                if let Some((_, val)) = line.split_once(": filter: ") {
                    let v = val.trim();
                    if v != "unspecified" && v != "unset" {
                        return Some(v.to_string());
                    }
                }
            }
        }
        None
    }

    /// Checks whether Git assigns the `agecrypt` filter (default or any ring) to a file path.
    pub fn is_file_tracked(&self, file_path: &str) -> bool {
        if let Some(actual) = self.get_file_filter(file_path) {
            if actual == "agecrypt" {
                return true;
            }
            if let Some(ring_suffix) = actual.strip_prefix("agecrypt-")
                && !ring_suffix.is_empty()
                && validate_ring_name(ring_suffix).is_ok()
            {
                return true;
            }
        }
        // Fallback: check default ring patterns
        if let Ok(patterns) = self.get_tracked_patterns() {
            let normalized = file_path.replace('\\', "/");
            if self.matches_tracked_pattern(&normalized, &patterns) {
                return true;
            }
        }
        false
    }

    /// Checks whether Git assigns the `agecrypt` (or ring-specific) filter to a file path.
    pub fn is_file_tracked_for_ring(&self, file_path: &str, ring: Option<&str>) -> bool {
        let is_default = matches!(ring, None | Some("default") | Some(""));
        let expected_filter = if is_default {
            "agecrypt".to_string()
        } else {
            let r = ring.unwrap();
            if validate_ring_name(r).is_err() {
                return false;
            }
            format!("agecrypt-{r}")
        };

        if let Some(actual) = self.get_file_filter(file_path) {
            if actual == expected_filter {
                return true;
            }
            if actual == "agecrypt" || actual.starts_with("agecrypt-") {
                return false;
            }
        }

        // Fallback: check root .gitattributes patterns
        if let Ok(patterns) = self.get_tracked_patterns_for_ring(ring) {
            let normalized = file_path.replace('\\', "/");
            return self.matches_tracked_pattern(&normalized, &patterns);
        }
        false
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
            } else {
                if i + 1 < raw_slices.len() {
                    let path = String::from_utf8_lossy(raw_slices[i + 1]).to_string();
                    paths_to_check.push(path);
                    i += 2;
                    continue;
                }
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
                            age::x25519::Identity::from_str(&k).ok()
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
                        } else {
                            if idx + 1 < slices.len() {
                                let p = String::from_utf8_lossy(slices[idx + 1]).to_string();
                                idx += 2;
                                (None, p)
                            } else {
                                idx += 1;
                                continue;
                            }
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
                            age::x25519::Identity::from_str(&k).ok()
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

    /// Refreshes the working tree non-destructively by default.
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
    fn test_ensure_extended_path_slash_normalization() {
        #[cfg(windows)]
        {
            let p = Path::new(
                "C:/very/long/path/with/forward/slashes/that/needs/normalization/and/is/approaching/the/win32/maximum/path/length/limit/which/is/260/characters/in/length/and/requires/extended/path/prefixing/with/question/mark/prefix/so/that/it/does/not/fail/with/invalid/name",
            );
            let extended = ensure_extended_path(p);
            let s = extended.to_string_lossy();
            if let Some(stripped) = s.strip_prefix(r"\\?\") {
                assert!(
                    !stripped.contains('/'),
                    "Win32 extended path must never contain forward slashes: {s}"
                );
                assert!(s.contains('\\'));
            }
        }
    }

    #[test]
    fn test_ensure_extended_path_resolves_relative_paths() {
        #[cfg(windows)]
        {
            let rel = Path::new("some/relative/long/path/for/win32/extended/path/testing");
            let extended = ensure_extended_path(rel);
            let s = extended.to_string_lossy();
            assert!(
                !s.contains('/'),
                "Win32 path must never contain forward slashes: {s}"
            );
            assert!(
                extended.is_absolute(),
                "ensure_extended_path must always return an absolute path: {s}"
            );
        }
    }

    #[test]
    fn test_is_pid_alive() {
        let my_pid = std::process::id();
        assert!(is_pid_alive(my_pid), "Current process must be alive");
        assert!(!is_pid_alive(99999999), "PID 99999999 must not be alive");
    }

    #[test]
    fn test_ensure_extended_path_unc_formatting() {
        #[cfg(windows)]
        {
            let long_unc = format!(r"\\nas\share\projects\{}", "sub/".repeat(60));
            let extended = ensure_extended_path(Path::new(&long_unc));
            let s = extended.to_string_lossy();
            assert!(
                s.starts_with(r"\\?\UNC\nas\share\projects\"),
                "UNC path must be formatted as \\\\?\\UNC\\: {s}"
            );
            assert!(
                !s.contains('/'),
                "UNC path must not contain forward slashes: {s}"
            );
        }
    }

    #[test]
    fn test_write_restricted_secret_file_roundtrip() {
        let temp = tempfile::tempdir().expect("Failed to create tempdir");
        let dest = temp.path().join("backup").join("repo.key");
        let payload = b"AGE-SECRET-KEY-1TESTSECRETKEYVALUE\n";
        write_restricted_secret_file(&dest, payload).expect("write_restricted_secret_file failed");
        assert_eq!(fs::read(&dest).unwrap(), payload);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
