#![allow(unsafe_code)]

use std::fs::{self, File};
#[cfg(unix)]
use std::io;
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, anyhow};

use super::GitRepo;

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

impl GitRepo {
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
}

#[cfg(test)]
mod tests {
    use super::*;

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
