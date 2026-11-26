#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, anyhow};
use git_agecrypt::{crypto, format, git, github};
use sha2::Digest;

use super::validate_ring_arg;
use git::GitRepo;

pub(crate) fn cmd_add_recipient(
    identity: Option<&str>,
    github: Option<&str>,
    name: Option<&str>,
    ring_opt: Option<&str>,
) -> Result<()> {
    if identity.is_some() && github.is_some() {
        return Err(anyhow!(
            "Cannot specify both --identity (-i) and --github simultaneously. Choose one recipient source."
        ));
    }

    let ring_opt = validate_ring_arg(ring_opt)?;
    let repo = GitRepo::discover()?;
    let _recovery_guard = repo.acquire_recovery_lock()?;
    cmd_add_recipient_locked(&repo, identity, github, name, ring_opt)
}

pub(super) fn cmd_add_recipient_locked(
    repo: &GitRepo,
    identity: Option<&str>,
    github: Option<&str>,
    name: Option<&str>,
    ring_opt: Option<&str>,
) -> Result<()> {
    format::ensure_supported_repository_format(repo, ring_opt)?;
    let master_key = repo.read_local_master_key_for_ring(ring_opt)?.ok_or_else(|| {
        anyhow!(
            "Repository/ring is locked. You must run 'git-agecrypt unlock' before adding recipients."
        )
    })?;

    let mut keys_to_add: Vec<(String, String)> = Vec::new();

    if let Some(user) = github {
        eprintln!("Fetching SSH public keys from GitHub for user '{user}'...");
        let keys = github::fetch_github_keys(user)?;
        for (i, key) in keys.into_iter().enumerate() {
            let label = if let Some(n) = name {
                if i == 0 {
                    n.to_string()
                } else {
                    format!("{n}-{i}")
                }
            } else {
                format!("github-{user}-{i}")
            };
            keys_to_add.push((label, key));
        }
    } else if let Some(id_str) = identity {
        let path = Path::new(id_str);
        if path.exists() {
            let content = fs::read_to_string(path)?;
            let label = name.map(|s| s.to_string()).unwrap_or_else(|| {
                path.file_stem()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_string()
            });
            for (i, line) in content.lines().enumerate() {
                let trimmed = line.trim();
                if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    let sub_label = if i == 0 {
                        label.clone()
                    } else {
                        format!("{label}-{i}")
                    };
                    keys_to_add.push((sub_label, trimmed.to_string()));
                }
            }
        } else {
            let label = name.map(|s| s.to_string()).unwrap_or_else(|| {
                let digest = sha2::Sha256::digest(id_str.as_bytes());
                format!("recipient-{}", &hex_digest(&digest)[..8])
            });
            keys_to_add.push((label, id_str.to_string()));
        }
    } else {
        return Err(anyhow!(
            "Must provide either --identity (-i) or --github <user>"
        ));
    }

    let keys_dir = repo.keys_dir_for_ring(ring_opt);
    fs::create_dir_all(&keys_dir)?;

    for (label, key_str) in keys_to_add {
        let recipient = crypto::parse_recipient(&key_str)?;
        let wrapped =
            crypto::wrap_master_key_with_metadata(&master_key, recipient.as_ref(), &key_str)?;
        let safe_filename: String = label
            .to_ascii_lowercase()
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '-' || c == '_' || c == '.' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let mut filename = format!("{safe_filename}.age");
        let mut dest = keys_dir.join(&filename);

        // Check for existing recipient file case-insensitively
        let existing_file = if let Ok(entries) = fs::read_dir(&keys_dir) {
            entries
                .filter_map(|e| e.ok())
                .find(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .eq_ignore_ascii_case(&filename)
                })
                .map(|e| e.path())
        } else {
            None
        };

        if let Some(existing_path) = existing_file
            && let Ok(existing_content) = fs::read_to_string(&existing_path)
            && let Some(existing_pk) = crypto::extract_recipient_public_key(&existing_content)
            && existing_pk.trim() != key_str.trim()
        {
            // Key collision with a different public key: disambiguate with short hash to avoid silent clobbering
            let hash_bytes = sha2::Sha256::digest(key_str.as_bytes());
            let hash_hex: String = hash_bytes[..4].iter().map(|b| format!("{b:02x}")).collect();
            let disambiguated = format!("{safe_filename}_{hash_hex}.age");
            eprintln!(
                "git-agecrypt add-recipient [WARNING]: Recipient '{safe_filename}.age' already exists with a different public key.\n\
                             Enrolling as '{disambiguated}' to prevent key clobbering."
            );
            filename = disambiguated;
            dest = keys_dir.join(&filename);
        }

        git::write_atomic_metadata_file(&dest, wrapped.as_bytes())?;
        let is_default = matches!(ring_opt, None | Some("default") | Some(""));
        if is_default {
            eprintln!("Enrolled recipient '{label}' -> .git-agecrypt/keys/{filename}");
        } else {
            eprintln!(
                "Enrolled recipient '{label}' in ring '{}' -> {}",
                ring_opt.unwrap(),
                dest.display()
            );
        }
    }

    let is_default = matches!(ring_opt, None | Some("default") | Some(""));
    if is_default {
        eprintln!("Remember to commit .git-agecrypt/keys/ to share access with team members.");
    } else {
        eprintln!(
            "Remember to commit {} to share access with team members.",
            keys_dir.display()
        );
    }
    Ok(())
}

pub(crate) fn cmd_remove_recipient(name: &str, ring_opt: Option<&str>) -> Result<()> {
    let ring_opt = validate_ring_arg(ring_opt)?;
    let repo = GitRepo::discover()?;
    let _recovery_guard = repo.acquire_recovery_lock()?;
    format::ensure_supported_repository_format(&repo, ring_opt)?;
    let keys_dir = repo.keys_dir_for_ring(ring_opt);
    let label = name.trim_end_matches(".age");
    // M1: reject path separators, traversal segments, and control characters so a
    // crafted name cannot make this command delete files outside keys_dir.
    if label.is_empty()
        || label == "."
        || label == ".."
        || label
            .bytes()
            .any(|b| matches!(b, b'/' | b'\\' | 0x00..=0x1f | 0x7f))
    {
        return Err(anyhow!(
            "Invalid recipient name '{name}': must be a plain file name without path separators or control characters"
        ));
    }
    let target_name = format!("{label}.age");

    let actual_key_file = if keys_dir.join(&target_name).exists() {
        Some(keys_dir.join(&target_name))
    } else if let Ok(entries) = fs::read_dir(&keys_dir) {
        entries
            .filter_map(|e| e.ok())
            .find(|e| {
                e.file_name()
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&target_name)
            })
            .map(|e| e.path())
    } else {
        None
    };

    let Some(key_file) = actual_key_file else {
        return Err(anyhow!(
            "Recipient file '{label}.age' not found in {}",
            keys_dir.display()
        ));
    };

    fs::remove_file(&key_file)
        .with_context(|| format!("Failed to remove recipient file: {}", key_file.display()))?;
    git::crash_point("after_old_delete");

    eprintln!("Removed recipient '{label}' ({})", key_file.display());
    eprintln!();
    eprintln!("IMPORTANT NOTICE: Offboarding a collaborator requires cycling the master key!");
    eprintln!(
        "Deleting their recipient file prevents them from unlocking future re-keyed commits,"
    );
    eprintln!("but they still possess the current symmetric master key.");
    let rekey_cmd = match ring_opt {
        Some(r) if r != "default" && !r.is_empty() => format!("git-agecrypt rekey --ring {r}"),
        _ => "git-agecrypt rekey".to_string(),
    };
    eprintln!("Run '{rekey_cmd}' now to generate a new master key and re-encrypt all secrets.");
    Ok(())
}

pub(crate) fn cmd_list_recipients(ring_opt: Option<&str>) -> Result<()> {
    let ring_opt = validate_ring_arg(ring_opt)?;
    let repo = GitRepo::discover()?;
    format::ensure_supported_repository_format(&repo, ring_opt)?;
    let keys_dir = repo.keys_dir_for_ring(ring_opt);
    if !keys_dir.exists() {
        eprintln!("No recipients directory found in {}.", keys_dir.display());
        return Ok(());
    }

    let mut entries: Vec<_> = fs::read_dir(&keys_dir)?.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());

    let mut count = 0;
    println!("Enrolled recipients in {}:", keys_dir.display());
    for entry in entries {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("age") {
            let filename = path.file_name().unwrap_or_default().to_string_lossy();
            let size = entry.metadata()?.len();
            let content = fs::read_to_string(&path).unwrap_or_default();
            let pub_info = crypto::extract_recipient_public_key(&content)
                .map(|k| {
                    let truncated: String = k.chars().take(30).collect();
                    if k.chars().count() > 30 {
                        format!(" [{truncated}...]")
                    } else {
                        format!(" [{truncated}]")
                    }
                })
                .unwrap_or_default();
            println!("  * {} ({} bytes){}", filename, size, pub_info);
            count += 1;
        }
    }

    if count == 0 {
        println!("  (No recipient keys found)");
    }
    Ok(())
}

fn hex_digest(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
