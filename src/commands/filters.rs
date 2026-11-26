#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::process;
use std::str::FromStr;

use anyhow::{Context, Result, anyhow};
use git_agecrypt::{crypto, format, git, merge};

use super::{is_broken_pipe, validate_ring_arg};
use git::GitRepo;

pub(crate) fn cmd_clean(file_path: Option<&str>, ring_opt: Option<&str>) -> Result<()> {
    let ring_opt = validate_ring_arg(ring_opt)?;
    // Git clean filter: reads stdin, writes stdout.
    // ALL LOGGING MUST BE ON STDERR.
    let repo = GitRepo::discover().context("git-agecrypt clean: failed to discover git repo")?;
    format::ensure_supported_repository_format(&repo, ring_opt)?;

    // If file_path is provided, verify whether it is a symlink on disk.
    // Git pipes symlink target text through clean filter; symlink targets MUST NOT be encrypted!
    if let Some(path_str) = file_path {
        let target_path = repo.root.join(path_str);
        if let Ok(meta) = fs::symlink_metadata(&target_path)
            && meta.file_type().is_symlink()
        {
            let stdin = io::stdin();
            let stdout = io::stdout();
            let mut reader = BufReader::new(stdin.lock());
            let mut writer = BufWriter::new(stdout.lock());
            io::copy(&mut reader, &mut writer)?;
            writer.flush()?;
            return Ok(());
        }
    }

    let pub_file = repo.public_key_file_for_ring(ring_opt);
    if !pub_file.exists() {
        return Err(anyhow!(
            "git-agecrypt clean: public key file not found: {}. Run 'git-agecrypt init'",
            pub_file.display()
        ));
    }

    let pub_key_str = fs::read_to_string(&pub_file)?;
    let recipient = crypto::parse_recipient(&pub_key_str)?;

    let master_key_opt = repo.read_local_master_key_for_ring(ring_opt)?;
    let identity_opt: Option<age::x25519::Identity> = if let Some(ref key_str) = master_key_opt {
        age::x25519::Identity::from_str(key_str).ok()
    } else {
        None
    };

    let stdin = io::stdin();
    let stdout = io::stdout();

    let reader = BufReader::new(stdin.lock());
    let writer = BufWriter::new(stdout.lock());
    let cache_dir = repo.cache_dir_for_ring(ring_opt);
    let cache_key = master_key_opt.as_deref().map(|s| s.as_bytes());
    let staged_blob = if let Some(path_str) = file_path {
        repo.get_staged_blob(path_str)
    } else {
        None
    };

    if let Err(err) = crypto::clean_stream(
        reader,
        writer,
        recipient.as_ref(),
        Some(&cache_dir),
        identity_opt.as_ref().map(|id| id as &dyn age::Identity),
        cache_key,
        staged_blob.as_deref(),
    ) {
        if is_broken_pipe(&err) {
            return Ok(());
        }
        return Err(err);
    }
    Ok(())
}

pub(crate) fn cmd_smudge(file_path: Option<&str>, ring_opt: Option<&str>) -> Result<()> {
    let ring_opt = validate_ring_arg(ring_opt)?;
    // Git smudge filter: reads stdin, writes stdout.
    // ALL LOGGING MUST BE ON STDERR.
    let repo = GitRepo::discover().context("git-agecrypt smudge: failed to discover git repo")?;
    format::ensure_supported_repository_format(&repo, ring_opt)?;

    let is_stale = repo
        .is_local_master_key_stale_for_ring(ring_opt)
        .unwrap_or(false);
    let master_key_opt = if is_stale {
        // Master key was rotated upstream! Attempt automatic transparent re-unlock
        if let Ok(Some(new_key)) = repo.try_auto_refresh_master_key_for_ring(ring_opt) {
            eprintln!(
                "git-agecrypt smudge: Upstream master key was rotated; automatically synchronized credentials."
            );
            Some(new_key)
        } else {
            eprintln!(
                "git-agecrypt smudge [WARNING]: Local master key is stale because repository was rekeyed upstream. \
                 Run 'git-agecrypt unlock' with your private key to decrypt files."
            );
            // Stale key cannot decrypt new ciphertexts; treat as locked so ciphertext passes through without crashing checkout
            None
        }
    } else {
        repo.read_local_master_key_for_ring(ring_opt)?
    };

    let identity_opt: Option<age::x25519::Identity> = if let Some(ref key_str) = master_key_opt {
        age::x25519::Identity::from_str(key_str).ok()
    } else {
        None
    };

    let stdin = io::stdin();
    let stdout = io::stdout();

    let reader = BufReader::new(stdin.lock());
    let writer = BufWriter::new(stdout.lock());
    let cache_dir = repo.cache_dir_for_ring(ring_opt);
    let cache_key = master_key_opt.as_deref().map(|s| s.as_bytes());

    if let Err(err) = crypto::smudge_stream(
        reader,
        writer,
        identity_opt.as_ref().map(|id| id as &dyn age::Identity),
        Some(&cache_dir),
        cache_key,
    ) {
        if is_broken_pipe(&err) {
            return Ok(());
        }
        if let Some(p) = file_path {
            eprintln!("git-agecrypt smudge [ERROR] for file '{p}': {err}");
        }
        return Err(err);
    }
    Ok(())
}

pub(crate) fn cmd_textconv(file: &Path, ring_opt: Option<&str>) -> Result<()> {
    let ring_opt = validate_ring_arg(ring_opt)?;
    let repo = GitRepo::discover()?;
    format::ensure_supported_repository_format(&repo, ring_opt)?;
    let key_opt = if repo
        .is_local_master_key_stale_for_ring(ring_opt)
        .unwrap_or(false)
    {
        if let Ok(Some(new_key)) = repo.try_auto_refresh_master_key_for_ring(ring_opt) {
            Some(new_key)
        } else {
            repo.read_local_master_key_for_ring(ring_opt)?
        }
    } else {
        repo.read_local_master_key_for_ring(ring_opt)?
    };

    let target_file = if file.exists() {
        file.to_path_buf()
    } else if repo.root.join(file).exists() {
        repo.root.join(file)
    } else {
        file.to_path_buf()
    };

    if !target_file.exists() {
        return Ok(());
    }

    let input = File::open(&target_file)?;
    let mut reader = BufReader::new(input);
    let mut prefix = [0u8; 22];
    let n = reader.read(&mut prefix)?;

    if !crypto::is_age_ciphertext(&prefix[..n]) {
        // Plaintext file
        let mut full_file = File::open(&target_file)?;
        if let Err(err) = io::copy(&mut full_file, &mut io::stdout()) {
            if err.kind() == io::ErrorKind::BrokenPipe {
                return Ok(());
            }
            return Err(err.into());
        }
        return Ok(());
    }

    // Ciphertext
    if let Some(key_str) = key_opt
        && let Ok(identity) = age::x25519::Identity::from_str(&key_str)
    {
        let file_again = File::open(&target_file)?;
        let mut stream_reader = BufReader::new(file_again);
        let mut out = io::stdout();
        if let Err(err) = crypto::decrypt_stream(&mut stream_reader, &mut out, &identity) {
            if is_broken_pipe(&err) {
                return Ok(());
            }
            println!(
                "[git-agecrypt: file is encrypted with a historical or foreign key. Run 'git-agecrypt rewrap' to view diff]"
            );
            return Ok(());
        }
        return Ok(());
    }

    println!("[git-agecrypt: file is encrypted. Run 'git-agecrypt unlock' to view diff]");
    Ok(())
}

pub(crate) fn cmd_merge(
    base: &Path,
    ours: &Path,
    theirs: &Path,
    marker_size: Option<usize>,
    file_path: Option<&str>,
    ring_opt: Option<&str>,
) -> Result<()> {
    let ring_opt = validate_ring_arg(ring_opt)?;
    let repo = GitRepo::discover()?;
    format::ensure_supported_repository_format(&repo, ring_opt)?;
    let key_str = if repo
        .is_local_master_key_stale_for_ring(ring_opt)
        .unwrap_or(false)
    {
        if let Ok(Some(new_key)) = repo.try_auto_refresh_master_key_for_ring(ring_opt) {
            new_key
        } else {
            repo.read_local_master_key_for_ring(ring_opt)?.ok_or_else(|| {
                anyhow!("Repository is locked. Cannot execute 3-way merge on encrypted files. Run 'git-agecrypt unlock' first.")
            })?
        }
    } else {
        repo.read_local_master_key_for_ring(ring_opt)?.ok_or_else(|| {
            anyhow!("Repository is locked. Cannot execute 3-way merge on encrypted files. Run 'git-agecrypt unlock' first.")
        })?
    };

    let identity = age::x25519::Identity::from_str(&key_str).map_err(|e| anyhow!("{e}"))?;
    let pub_file = repo.public_key_file_for_ring(ring_opt);
    let pub_key_str = fs::read_to_string(pub_file)?;
    let recipient = crypto::parse_recipient(&pub_key_str)?;

    // C1: place decrypted merge intermediates in the repository's restricted spool
    // directory instead of the shared (often world-readable) system temp dir.
    let merge_spool_dir = repo.local_state_dir().join("merge-spool");
    let exit_code = merge::run_3way_merge(
        base,
        ours,
        theirs,
        marker_size,
        file_path.unwrap_or("unknown"),
        &identity,
        recipient.as_ref(),
        Some(&merge_spool_dir),
    )?;

    if exit_code != 0 {
        process::exit(exit_code);
    }

    Ok(())
}
