use crate::crypto::MasterIdentity;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::str::FromStr;

use anyhow::{Context, Result, anyhow};
use zeroize::Zeroizing;

use super::parser::ensure_supported_repository_format;
use crate::crypto::{self, AGE_HEADER_MAGIC, is_age_ciphertext};
use crate::git::GitRepo;

/// Clean-room recovery helper: decrypts a wrapped master key envelope using a standard age/SSH
/// private identity string or file content, and uses that unwrapped master key to decrypt an age
/// secret blob without relying on any local `.git/git-agecrypt` state.
pub fn standalone_recover_secret_bytes(
    wrapped_master_key_armor: &str,
    user_identity_bytes: &[u8],
    secret_ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let identities = crypto::load_identities_from_buffer(user_identity_bytes)?;
    let master_key_str = Zeroizing::new(crypto::unwrap_master_key(
        wrapped_master_key_armor,
        &identities,
    )?);
    let master_identity = MasterIdentity::from_str(&master_key_str)
        .map_err(|e| anyhow!("Invalid unwrapped master key: {e}"))?;

    let mut reader = std::io::Cursor::new(secret_ciphertext);
    let mut plaintext = Vec::new();
    crypto::decrypt_stream(&mut reader, &mut plaintext, &master_identity)?;
    Ok(plaintext)
}

/// Exports a tracked secret file to a standalone standard `age`-encrypted file encrypted directly
/// to `recipient_str` (independent of repository rings or `.git/git-agecrypt` state).
/// Never writes plaintext or raw keys to stdout.
pub fn export_secret_to_age_file(
    repo: &GitRepo,
    secret_path: &Path,
    recipient_str: &str,
    output_path: &Path,
    ring_opt: Option<&str>,
    identity_opt: Option<&str>,
    overwrite: bool,
) -> Result<()> {
    ensure_supported_repository_format(repo, ring_opt)?;

    if output_path.exists() && !overwrite {
        return Err(anyhow!(
            "Output file '{}' already exists. Pass '--yes' (-y) to overwrite.",
            output_path.display()
        ));
    }

    let target_recipient = crypto::parse_recipient(recipient_str)
        .with_context(|| format!("Invalid target recipient '{recipient_str}'"))?;

    // Resolve path inside repository
    let full_secret_path = if secret_path.is_absolute() {
        secret_path.to_path_buf()
    } else if repo.root.join(secret_path).exists() {
        repo.root.join(secret_path)
    } else {
        secret_path.to_path_buf()
    };

    let rel_path = full_secret_path
        .strip_prefix(&repo.root)
        .unwrap_or(secret_path)
        .to_string_lossy()
        .replace('\\', "/");

    // Read raw bytes from disk if present, otherwise from Git index/HEAD
    let raw_bytes = if full_secret_path.exists() {
        fs::read(&full_secret_path)
            .with_context(|| format!("Failed to read secret file {}", full_secret_path.display()))?
    } else if let Some(staged) = repo.get_staged_blob(&rel_path) {
        staged
    } else {
        return Err(anyhow!(
            "Secret file '{}' not found in working tree or Git index",
            secret_path.display()
        ));
    };

    let prefix_len = std::cmp::min(raw_bytes.len(), AGE_HEADER_MAGIC.len());
    let is_cipher = is_age_ciphertext(&raw_bytes[..prefix_len]);

    let plaintext: Zeroizing<Vec<u8>> = if !is_cipher {
        // File in working tree is already decrypted plaintext
        Zeroizing::new(raw_bytes)
    } else {
        // Gather candidate master keys to decrypt the ciphertext
        let mut candidate_master_keys: Vec<Zeroizing<String>> = Vec::new();

        if let Ok(Some(local_key)) = repo.read_local_master_key_for_ring(ring_opt) {
            candidate_master_keys.push(Zeroizing::new(local_key));
        }

        // Also check if an interrupted lock left repo.key.locking
        let locking_path = repo
            .local_state_dir_for_ring(ring_opt)
            .join("repo.key.locking");
        if locking_path.exists()
            && let Ok(k) = fs::read_to_string(&locking_path)
        {
            candidate_master_keys.push(Zeroizing::new(k.trim().to_string()));
        }

        // If user provided --identity or local master key wasn't enough, unwrap from keys/*.age
        let mut user_identities: Vec<Box<dyn age::Identity>> = Vec::new();
        if let Some(id_arg) = identity_opt {
            let p = Path::new(id_arg);
            if p.exists() {
                user_identities.extend(crypto::load_identities_from_file(p)?);
            } else {
                user_identities.extend(crypto::load_identities_from_buffer(id_arg.as_bytes())?);
            }
        } else if candidate_master_keys.is_empty() {
            for candidate in crypto::get_default_identity_paths() {
                if candidate.exists()
                    && let Ok(ids) = crypto::load_identities_from_file_non_interactive(&candidate)
                {
                    user_identities.extend(ids);
                }
            }
        }

        if !user_identities.is_empty() {
            let keys_dir = repo.keys_dir_for_ring(ring_opt);
            if keys_dir.exists()
                && let Ok(entries) = fs::read_dir(&keys_dir)
            {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.extension().and_then(|s| s.to_str()) == Some("age")
                        && let Ok(content) = fs::read_to_string(&p)
                        && let Ok(unwrapped) = crypto::unwrap_master_key(&content, &user_identities)
                    {
                        candidate_master_keys.push(Zeroizing::new(unwrapped));
                    }
                }
            }
        }

        let mut decrypted_opt: Option<Zeroizing<Vec<u8>>> = None;
        for mk in &candidate_master_keys {
            if let Ok(id) = MasterIdentity::from_str(mk) {
                let mut cursor = std::io::Cursor::new(&raw_bytes);
                let mut out = Vec::new();
                if crypto::decrypt_stream(&mut cursor, &mut out, &id).is_ok() {
                    decrypted_opt = Some(Zeroizing::new(out));
                    break;
                }
            }
        }

        // Also try decrypting directly with user_identities in case the file was directly encrypted
        if decrypted_opt.is_none()
            && !user_identities.is_empty()
            && let Ok(decryptor) = age::Decryptor::new(&raw_bytes[..])
        {
            let id_refs: Vec<&dyn age::Identity> =
                user_identities.iter().map(|i| i.as_ref()).collect();
            if let Ok(mut reader) = decryptor.decrypt(id_refs.into_iter()) {
                let mut out = Vec::new();
                reader.read_to_end(&mut out)?;
                decrypted_opt = Some(Zeroizing::new(out));
            }
        }

        decrypted_opt.ok_or_else(|| {
            anyhow!(
                "Cannot decrypt '{}' for export: repository is locked and no matching identity was provided. Unlock the repository or pass '--identity <KEY_FILE>'.",
                secret_path.display()
            )
        })?
    };

    if let Some(parent) = output_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let out_file = File::create(output_path)
        .with_context(|| format!("Failed to create output file {}", output_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(output_path, fs::Permissions::from_mode(0o600));
    }
    let mut writer = BufWriter::new(out_file);
    let reader = BufReader::new(std::io::Cursor::new(&plaintext[..]));
    crypto::clean_stream(
        reader,
        &mut writer,
        target_recipient.as_ref(),
        None,
        None,
        None,
        None,
    )?;
    writer.flush()?;

    Ok(())
}
