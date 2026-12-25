#![allow(unsafe_code)]

use git_agecrypt::crypto::MasterIdentity;
use std::fs;
#[cfg(target_os = "linux")]
use std::fs::File;
use std::io::Read;
#[cfg(target_os = "linux")]
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::str::FromStr;

use anyhow::{Context, Result, anyhow};
use git_agecrypt::{crypto, git};
use zeroize::Zeroizing;

use super::validate_ring_arg;
use git::GitRepo;

/// H10: environment variable names (compared case-insensitively) that may never be
/// loaded from a repository env file - they allow hijacking execution of the spawned
/// command (dynamic-loader injection, PATH resolution, shell startup hooks).
const FORBIDDEN_ENV_VARS: &[&str] = &[
    "PATH",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_DEBUG",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "BASH_ENV",
    "PROMPT_COMMAND",
    "PS4",
    "IFS",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "NODE_OPTIONS",
    "RUBYLIB",
    "PERL5LIB",
    "PERL5OPT",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
];

pub(crate) fn enforce_non_dumpable_if_requested() {
    #[cfg(target_os = "linux")]
    if std::env::var_os("GIT_AGECRYPT_RUN_NON_DUMPABLE").is_some() {
        // Some exec paths may reset dumpability; restore the protection in
        // git-agecrypt children before they process any inherited state.
        unsafe {
            libc::prctl(libc::PR_SET_DUMPABLE, 0);
        }
    }
}

pub(crate) fn cmd_test_dumpable(output: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE) };
        if dumpable < 0 {
            return Err(std::io::Error::last_os_error())
                .context("Failed to query process dumpability");
        }
        fs::write(output, format!("{dumpable}\n"))?;
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = output;
        Err(anyhow!("dumpability probe is only supported on Linux"))
    }
}

#[cfg(target_os = "linux")]
fn pass_via_memfd(
    env_vars: &std::collections::HashMap<String, Zeroizing<String>>,
    command: &[String],
) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    use std::os::unix::process::CommandExt;

    let mut content = Zeroizing::new(String::new());
    for (k, v) in env_vars {
        content.push_str(k);
        content.push('=');
        content.push_str(v.as_str());
        content.push('\n');
    }

    let name = CString::new("git_agecrypt_env")?;
    let fd =
        unsafe { libc::syscall(libc::SYS_memfd_create, name.as_ptr(), libc::MFD_CLOEXEC) } as i32;
    if fd < 0 {
        return Err(anyhow!(
            "memfd_create failed: {}",
            io::Error::last_os_error()
        ));
    }

    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(content.as_bytes())?;
    drop(content);
    file.flush()?;
    use std::io::Seek;
    file.seek(io::SeekFrom::Start(0))?;

    let raw_fd_val = std::mem::ManuallyDrop::new(file).as_raw_fd();

    // Mark this process non-dumpable before creating the command process. The
    // setting is inherited across fork and is also applied again in pre_exec
    // immediately before exec, preventing same-UID proc/ptrace access to the
    // inherited secret file descriptor.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) } != 0 {
        return Err(std::io::Error::last_os_error()).context("Failed to disable process dumping");
    }

    let mut child = process::Command::new(&command[0]);
    child.args(&command[1..]);
    child.env("GIT_AGECRYPT_ENV_FD", raw_fd_val.to_string());
    child.env("GIT_AGECRYPT_ENV_FILE", format!("/dev/fd/{raw_fd_val}"));
    child.env("GIT_AGECRYPT_RUN_NON_DUMPABLE", "1");

    unsafe {
        child.pre_exec(move || {
            let flags = libc::fcntl(raw_fd_val, libc::F_GETFD);
            if flags >= 0 {
                let _ = libc::fcntl(raw_fd_val, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
            }
            // Block unprivileged same-UID /proc/<pid>/fd inspection and ptrace attachment.
            if libc::prctl(libc::PR_SET_DUMPABLE, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let status = child
        .status()
        .with_context(|| format!("Failed to execute command '{}'", command[0]))?;
    unsafe {
        libc::close(raw_fd_val);
    }
    process::exit(status.code().unwrap_or(1));
}

#[cfg(not(target_os = "linux"))]
fn pass_via_memfd(
    _env_vars: &std::collections::HashMap<String, Zeroizing<String>>,
    _command: &[String],
    allow_env_fallback: bool,
) -> Result<()> {
    if !allow_env_fallback {
        return Err(anyhow!(
            "git-agecrypt run [ERROR]: --fd requires Linux anonymous memfd support (SYS_memfd_create). Anonymous in-memory file descriptors are not natively supported on this platform. To explicitly allow falling back to standard process environment injection, re-run with --allow-env-fallback."
        ));
    }
    eprintln!(
        "git-agecrypt run [NOTICE]: In-memory anonymous file descriptor passing (--fd / memfd_create) is only supported on Linux. Falling back to standard child process environment variable injection because --allow-env-fallback was specified."
    );
    Ok(())
}

pub(crate) fn cmd_run(
    env_file_opt: Option<&Path>,
    ring_opt: Option<&str>,
    fd_flag: bool,
    allow_env_fallback: bool,
    command: &[String],
) -> Result<()> {
    let _ = allow_env_fallback;
    let ring_opt = validate_ring_arg(ring_opt)?;
    if command.is_empty() {
        return Err(anyhow!("No command specified to run"));
    }

    let repo = GitRepo::discover()?;

    let files_to_read: Vec<PathBuf> = if let Some(ef) = env_file_opt {
        let full = if ef.is_absolute() {
            ef.to_path_buf()
        } else {
            std::env::current_dir()?.join(ef)
        };
        if !full.exists() {
            return Err(anyhow!(
                "Specified env file '{}' does not exist",
                ef.display()
            ));
        }
        vec![full]
    } else {
        let mut env_files = Vec::new();
        if let Some(r) = ring_opt {
            let ring_env = repo.root.join(format!(".env.{r}"));
            if ring_env.exists() {
                env_files.push(ring_env);
            }
            let ring_dir_env = repo.root.join(format!("secrets/{r}/.env"));
            if ring_dir_env.exists() && !env_files.contains(&ring_dir_env) {
                env_files.push(ring_dir_env);
            }
        }
        let default_env = repo.root.join(".env");
        if default_env.exists() && !env_files.contains(&default_env) {
            env_files.push(default_env);
        }
        if let Ok(out) = git::git_cmd_with_path(&repo.root)
            .args(["ls-files", "-z"])
            .output()
            && out.status.success()
        {
            let env_candidates: Vec<String> = out
                .stdout
                .split(|&b: &u8| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).trim().to_string())
                .filter(|rel| {
                    if rel.is_empty() {
                        return false;
                    }
                    let lower = rel.to_lowercase();
                    lower.ends_with(".env")
                        || lower.contains(".env.")
                        || lower.ends_with(".secret.env")
                })
                .collect();
            for rel in repo.filter_tracked_paths_for_ring(&env_candidates, ring_opt) {
                let candidate = repo.root.join(&rel);
                if candidate.exists() && candidate.is_file() && !env_files.contains(&candidate) {
                    env_files.push(candidate);
                }
            }
        }
        if let Ok(patterns) = repo.get_tracked_patterns_for_ring(ring_opt) {
            for pat in patterns {
                let lower = pat.to_lowercase();
                if lower.ends_with(".env")
                    || lower.contains(".env.")
                    || lower.ends_with(".secret.env")
                {
                    let candidate = repo.root.join(&pat);
                    if candidate.exists() && candidate.is_file() && !env_files.contains(&candidate)
                    {
                        env_files.push(candidate);
                    }
                }
            }
        }
        if env_files.is_empty() {
            let cwd_env = std::env::current_dir()?.join(".env");
            if cwd_env.exists() {
                env_files.push(cwd_env);
            }
        }
        if env_files.is_empty() {
            return Err(anyhow!(
                "No .env file found in repository root or current directory. Specify one with -e/--env-file."
            ));
        }
        env_files
    };

    let mut master_key_opt: Option<Zeroizing<String>> = None;
    let mut env_vars: std::collections::HashMap<String, Zeroizing<String>> =
        std::collections::HashMap::new();

    for path in files_to_read {
        // M13: hard cap on env file size; a secret env file is a few KiB at most,
        // and an unbounded read of a hostile/swap file could exhaust memory.
        const MAX_ENV_FILE_BYTES: u64 = 1024 * 1024;
        let file_len = fs::metadata(&path)
            .with_context(|| format!("Failed to stat secret env file: {}", path.display()))?
            .len();
        if file_len > MAX_ENV_FILE_BYTES {
            return Err(anyhow!(
                "Secret env file '{}' is too large ({} bytes; maximum is {} bytes)",
                path.display(),
                file_len,
                MAX_ENV_FILE_BYTES
            ));
        }
        let bytes = fs::read(&path)
            .with_context(|| format!("Failed to read secret env file: {}", path.display()))?;

        let prefix_len = std::cmp::min(bytes.len(), crypto::AGE_HEADER_MAGIC.len());
        let plaintext = if crypto::is_age_ciphertext(&bytes[..prefix_len]) {
            if master_key_opt.is_none() {
                if let Ok(Some(key)) = repo.read_local_master_key_for_ring(ring_opt) {
                    master_key_opt = Some(Zeroizing::new(key));
                } else if let Ok(Some(key)) = repo.try_auto_refresh_master_key_for_ring(ring_opt) {
                    master_key_opt = Some(Zeroizing::new(key));
                } else {
                    let keys_dir = repo.keys_dir_for_ring(ring_opt);
                    if keys_dir.exists() {
                        let mut identities = Vec::new();
                        for candidate in crypto::get_default_identity_paths() {
                            if candidate.exists()
                                && let Ok(ids) =
                                    crypto::load_identities_from_file_non_interactive(&candidate)
                            {
                                identities.extend(ids);
                            }
                        }
                        if !identities.is_empty()
                            && let Ok(entries) = fs::read_dir(&keys_dir)
                        {
                            for entry in entries.flatten() {
                                let key_path = entry.path();
                                if key_path.extension().and_then(|s| s.to_str()) == Some("age")
                                    && let Ok(content) = fs::read_to_string(&key_path)
                                    && let Ok(key) =
                                        crypto::unwrap_master_key(&content, &identities)
                                {
                                    master_key_opt = Some(Zeroizing::new(key));
                                    break;
                                }
                            }
                        }
                    }

                    if master_key_opt.is_none() {
                        return Err(anyhow!(
                            "File '{}' is encrypted with git-agecrypt, but repository is locked and no valid identity was found.\n\
                             Run 'git-agecrypt unlock' first or provide an unlocked identity.",
                            path.display()
                        ));
                    }
                }
            }

            let Some(master_key) = master_key_opt.as_ref() else {
                return Err(anyhow!(
                    "Master key unavailable to decrypt '{}'",
                    path.display()
                ));
            };
            let id = MasterIdentity::from_str(master_key.as_str())
                .map_err(|e| anyhow!("Invalid master key identity: {e}"))?;
            let decryptor = age::Decryptor::new(&bytes[..]).map_err(|e| {
                anyhow!(
                    "Failed to parse age ciphertext for '{}': {e}",
                    path.display()
                )
            })?;
            let mut reader = decryptor
                .decrypt(std::iter::once(&id as &dyn age::Identity))
                .map_err(|e| anyhow!("Failed to decrypt secret file '{}': {e}", path.display()))?;
            let mut decrypted_str = Zeroizing::new(String::new());
            reader.read_to_string(&mut decrypted_str)?;
            decrypted_str
        } else {
            Zeroizing::new(
                String::from_utf8(bytes).with_context(|| {
                    format!("File '{}' is not valid UTF-8 text", path.display())
                })?,
            )
        };

        for line in plaintext.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            let candidate = if let Some(stripped) = trimmed.strip_prefix("export ") {
                stripped.trim()
            } else {
                trimmed
            };
            if let Some((k, v)) = candidate.split_once('=') {
                let k = k.trim().to_string();
                let mut v = v.trim().to_string();
                if ((v.starts_with('"') && v.ends_with('"'))
                    || (v.starts_with('\'') && v.ends_with('\'')))
                    && v.len() >= 2
                {
                    v = v[1..v.len() - 1].to_string();
                }
                // H10: hard-fail on malformed names; a NUL byte would panic
                // Command::env, and hijack variables must never come from a
                // repository-controlled env file.
                if k.is_empty() || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                    return Err(anyhow!(
                        "Invalid environment variable name '{k}' in env file"
                    ));
                }
                if k.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
                    return Err(anyhow!(
                        "Invalid environment variable name '{k}': must not start with a digit"
                    ));
                }
                if v.contains('\0') {
                    return Err(anyhow!(
                        "Invalid environment variable '{k}': value contains a NUL byte"
                    ));
                }
                if FORBIDDEN_ENV_VARS.contains(&k.to_ascii_uppercase().as_str()) {
                    eprintln!(
                        "git-agecrypt run [WARNING]: ignoring '{k}': this variable could hijack command execution and is blocked."
                    );
                    continue;
                }
                env_vars.insert(k, Zeroizing::new(v));
            }
        }
    }

    // Scrub master key from parent memory before spawning the child process.
    drop(master_key_opt);

    if fd_flag {
        #[cfg(target_os = "linux")]
        {
            return pass_via_memfd(&env_vars, command);
        }
        #[cfg(not(target_os = "linux"))]
        {
            pass_via_memfd(&env_vars, command, allow_env_fallback)?;
        }
    }

    let mut child = process::Command::new(&command[0]);
    child.args(&command[1..]);
    for (k, v) in &env_vars {
        child.env(k, v.as_str());
    }
    // Scrub secret env values from parent heap before waiting/exiting.
    drop(env_vars);

    let status = child
        .status()
        .with_context(|| format!("Failed to execute command '{}'", command[0]))?;
    process::exit(status.code().unwrap_or(1));
}
