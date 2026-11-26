#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, Read};
use std::path::Path;

use age::secrecy::ExposeSecret;
use anyhow::{Result, anyhow};
use git_agecrypt::{crypto, format, git, shield};
use zeroize::Zeroizing;

use super::recipients::cmd_add_recipient_locked;
use super::validate_ring_arg;
use git::GitRepo;

pub(crate) fn cmd_init(
    create_gitattributes: bool,
    ai_shield: bool,
    ring_opt: Option<&str>,
) -> Result<()> {
    let ring_opt = validate_ring_arg(ring_opt)?;
    let repo = GitRepo::discover()?;
    let _recovery_guard = repo.acquire_recovery_lock()?;
    cmd_init_locked(&repo, create_gitattributes, ai_shield, ring_opt)
}

pub(super) fn cmd_init_locked(
    repo: &GitRepo,
    create_gitattributes: bool,
    ai_shield: bool,
    ring_opt: Option<&str>,
) -> Result<()> {
    format::ensure_supported_repository_format(repo, ring_opt)?;
    let is_default_ring = matches!(ring_opt, None | Some("default") | Some(""));

    if is_default_ring {
        eprintln!("Initializing git-agecrypt in {}", repo.root.display());
        if repo.root.join(".git-crypt").exists() {
            eprintln!(
                "git-agecrypt: Notice: Existing .git-crypt directory found. To migrate an existing git-crypt repository, run 'git-agecrypt migrate-from-git-crypt'."
            );
        }
    } else {
        let r = ring_opt.unwrap();
        repo.check_ring_case_collision(r)?;
        eprintln!(
            "Initializing git-agecrypt ring '{}' in {}",
            r,
            repo.root.display()
        );
    }

    let keys_dir = repo.keys_dir_for_ring(ring_opt);
    fs::create_dir_all(&keys_dir)?;

    let pub_file = repo.public_key_file_for_ring(ring_opt);
    if pub_file.exists() {
        if repo.is_unlocked_for_ring(ring_opt) {
            if is_default_ring {
                eprintln!("Repository already initialized. Re-configuring git filters...");
            } else {
                eprintln!("Ring already initialized. Re-configuring git filters...");
            }
        } else if is_default_ring {
            eprintln!(
                "Repository is initialized but locked. Configured git filters. Run 'git-agecrypt unlock' to decrypt."
            );
        } else {
            eprintln!(
                "Ring is initialized but locked. Configured git filters. Run 'git-agecrypt unlock --ring {}' to decrypt.",
                ring_opt.unwrap()
            );
        }
    } else {
        let (identity, recipient) = crypto::generate_master_identity();
        git::write_atomic_metadata_file(&pub_file, format!("{recipient}\n").as_bytes())?;
        repo.save_local_master_key_for_ring(identity.to_string().expose_secret(), ring_opt)?;
        if is_default_ring {
            eprintln!("Generated new 256-bit repository master key.");
            eprintln!("Public key saved to .git-agecrypt/repo.pub: {recipient}");
        } else {
            eprintln!(
                "Generated new 256-bit repository master key for ring '{}'.",
                ring_opt.unwrap()
            );
            eprintln!("Public key saved to {}: {recipient}", pub_file.display());
        }

        // Auto-enroll default SSH key if present
        if let Some(ssh_pub) = find_default_ssh_public_key()
            && let Ok(recipient_box) = crypto::parse_recipient(&ssh_pub)
        {
            let wrapped = crypto::wrap_master_key_with_metadata(
                identity.to_string().expose_secret(),
                recipient_box.as_ref(),
                &ssh_pub,
            )?;
            let initial_key_file = keys_dir.join("initial_user.age");
            git::write_atomic_metadata_file(&initial_key_file, wrapped.as_bytes())?;
            eprintln!("Automatically enrolled your local SSH public key as a recipient.");
        }
    }

    // Configure git config filters
    repo.configure_git_filters_for_ring(ring_opt)?;
    if is_default_ring {
        eprintln!("Configured git filter, diff, and merge drivers in .git/config.");

        // Install pre-commit, pre-merge-commit, and pre-push hooks
        repo.install_pre_commit_hook()?;
        eprintln!(
            "Installed safeguard hooks into .git/hooks/ (pre-commit, pre-merge-commit, pre-push)."
        );

        // Create default .gitattributes template if requested (with -text binary attribute)
        if create_gitattributes {
            let gitattributes_path = repo.root.join(".gitattributes");
            if !gitattributes_path.exists() {
                let template = r#"# git-agecrypt tracked secrets (binary ciphertext, no CRLF conversion)
*.secret.env filter=agecrypt diff=agecrypt merge=agecrypt -text
secrets/** filter=agecrypt diff=agecrypt merge=agecrypt -text
"#;
                fs::write(&gitattributes_path, template)?;
                eprintln!(
                    "Created default .gitattributes template (with -text binary safety flag)."
                );
            }
        }

        // Synchronize AI agent and IDE ignore files (.cursorignore, .claudeignore, .aiderignore, .aiignore)
        let tracked_patterns = repo.get_tracked_patterns()?;
        if !tracked_patterns.is_empty() {
            let updated = shield::sync_ai_shields(&repo.root, &tracked_patterns, ai_shield)?;
            if !updated.is_empty() {
                eprintln!(
                    "Synchronized AI agent and IDE ignore files (.cursorignore, .claudeignore, .aiderignore, .aiignore)."
                );
            }
        }
    } else {
        let r = ring_opt.unwrap();
        eprintln!("Configured git filter, diff, and merge drivers for ring '{r}' in .git/config.");
        eprintln!();
        eprintln!("Add rules to .gitattributes for this ring:");
        eprintln!(
            "  secrets/{r}/** filter=agecrypt-{r} diff=agecrypt-{r} merge=agecrypt-{r} -text"
        );
    }

    eprintln!(
        "Initialization complete! Files matching .gitattributes will be transparently encrypted on commit."
    );
    Ok(())
}

pub(crate) fn cmd_unlock(
    key_file: Option<&str>,
    force: bool,
    ring_opt: Option<&str>,
) -> Result<()> {
    let ring_opt = validate_ring_arg(ring_opt)?;
    let repo = GitRepo::discover()?;
    let _transaction_guard = repo.acquire_recovery_lock()?;
    format::ensure_supported_repository_format(&repo, ring_opt)?;
    let keys_dir = repo.keys_dir_for_ring(ring_opt);
    if !keys_dir.exists() {
        return Err(anyhow!(
            "Repository does not have {} directory",
            keys_dir.display()
        ));
    }

    // 1. Gather identities
    let mut identities = Vec::new();

    if let Some(path_str) = key_file {
        if path_str == "-" {
            eprintln!("Reading private key identity from standard input...");
            // M14: cap the identity read from stdin at 1 MiB (an identity file is ~100 bytes);
            // an unbounded read_to_end let a malicious or broken pipe exhaust memory.
            let mut buf = Vec::new();
            io::stdin().take(1024 * 1024).read_to_end(&mut buf)?;
            let ids = crypto::load_identities_from_buffer(&buf)?;
            identities.extend(ids);
        } else {
            let path = Path::new(path_str);
            eprintln!("Loading private key identity from {}...", path.display());
            let ids = crypto::load_identities_from_file(path)?;
            identities.extend(ids);
        }
    } else {
        // Probe default SSH and age locations
        let candidates = crypto::get_default_identity_paths();
        for candidate in candidates {
            if candidate.exists()
                && let Ok(ids) = crypto::load_identities_from_file(&candidate)
            {
                identities.extend(ids);
            }
        }
    }

    if identities.is_empty() {
        return Err(anyhow!(
            "No private keys found. Specify a key with 'git-agecrypt unlock <KEY_FILE>' \
             or pass key via stdin: 'echo \"$KEY\" | git-agecrypt unlock -'"
        ));
    }

    // 2. Iterate through all keys/*.age and attempt unwrapping
    let entries = fs::read_dir(&keys_dir)?;
    let mut unwrapped_key: Option<Zeroizing<String>> = None;

    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("age") {
            let content = fs::read_to_string(&path)?;
            if let Ok(key) = crypto::unwrap_master_key(&content, &identities) {
                unwrapped_key = Some(Zeroizing::new(key));
                let name_display = path
                    .file_name()
                    .map(|s| s.to_string_lossy())
                    .unwrap_or_default();
                eprintln!("Successfully unlocked using recipient key {name_display}");
                break;
            }
        }
    }

    let master_key = unwrapped_key.ok_or_else(|| {
        anyhow!(
            "None of the provided private keys match any recipient in {}",
            keys_dir.display()
        )
    })?;

    git::crash_point("after_unwrap_key");

    // 3. Atomically save unwrapped master key
    repo.save_local_master_key_for_ring(&master_key, ring_opt)?;

    git::crash_point("after_unlock_key_saved");

    // 4. Safe checkout / refresh working trees across all linked worktrees
    if ring_opt.is_none() {
        repo.refresh_all_worktrees_for_ring(force, Some("default"))?;
    } else {
        repo.refresh_all_worktrees_for_ring(force, ring_opt)?;
    }

    git::crash_point("after_unlock_refresh");

    let is_default = matches!(ring_opt, None | Some("default") | Some(""));
    if is_default {
        eprintln!(
            "Repository unlocked successfully. Tracked secrets are now decrypted in your working tree."
        );
    } else {
        eprintln!(
            "Repository ring '{}' unlocked successfully. Tracked secrets are now decrypted in your working tree.",
            ring_opt.unwrap()
        );
    }
    Ok(())
}

pub(crate) fn cmd_lock(force: bool, ring_opt: Option<&str>) -> Result<()> {
    let ring_opt = validate_ring_arg(ring_opt)?;
    let repo = GitRepo::discover()?;
    let _transaction_guard = repo.acquire_recovery_lock()?;
    format::ensure_supported_repository_format(&repo, ring_opt)?;

    if let Some(op) = repo.check_active_git_operations()?
        && !force
    {
        eprintln!("git-agecrypt [WARNING]: Active Git operation detected: {op}.");
        eprintln!(
            "Locking now will corrupt Git's working state and risk committing double-encrypted secrets."
        );
        eprintln!(
            "Please finish or abort the operation (e.g. 'git rebase --abort' / 'git merge --abort') \
                 or run with '--force' (-f) to lock anyway."
        );
        return Err(anyhow!(
            "Lock aborted: active Git operation in progress: {op}"
        ));
    }

    // An omitted ring selects the default ring, not every registered ring.
    // Keep scoped operations from inspecting or refreshing unrelated ring files.
    let scoped_ring = ring_opt.or(Some("default"));
    let dirty_across = repo.get_dirty_files_across_worktrees_for_ring(scoped_ring)?;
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
        eprintln!("Aborting lock to prevent data loss. Run with '--force' (-f) to lock anyway.");
        return Err(anyhow!(
            "Lock aborted: uncommitted changes in tracked secret file(s)"
        ));
    }

    let unreachable_wts = repo.get_unreachable_worktrees()?;
    if !unreachable_wts.is_empty() && !force {
        eprintln!("git-agecrypt [WARNING]: Linked worktree(s) are detached or unreachable:");
        for wt in &unreachable_wts {
            eprintln!("  - {}", wt.display());
        }
        eprintln!(
            "Plaintext secrets on detached storage devices cannot be re-smudged to ciphertext.\n\
             Locking now would leave plaintext secrets exposed on those media while removing local keys.\n\
             Run with '--force' (-f) to lock anyway, or run 'git worktree prune' if the worktree was deleted."
        );
        return Err(anyhow!(
            "Aborting lock due to unreachable linked worktree(s)"
        ));
    }

    // Cleanliness and uncommitted edits across all worktrees were already strictly validated above.
    // Pass force=true to refresh_all_worktrees so that re-checking git status while repo.key is staged
    // does not falsely trigger dirty detection due to racy git timestamp cache differences.
    if let Some(r) = ring_opt {
        repo.transactional_lock_for_ring(Some(r), || {
            repo.refresh_all_worktrees_for_ring(true, Some(r))
        })?;
        repo.clear_cache_for_ring(Some(r), false)?;
        eprintln!("Ring '{r}' locked across all linked worktrees. Local credentials removed.");
    } else {
        repo.transactional_lock_for_ring(None, || {
            repo.refresh_all_worktrees_for_ring(true, Some("default"))
        })?;
        repo.clear_cache_for_ring(None, false)?;
        eprintln!(
            "Repository (default ring) locked across all linked worktrees. Local credentials removed."
        );
    }
    Ok(())
}

pub(crate) fn cmd_migrate(identity: Option<&str>) -> Result<()> {
    let repo = GitRepo::discover()?;
    let _recovery_guard = repo.acquire_recovery_lock()?;
    format::ensure_supported_repository_format(&repo, None)?;
    eprintln!("Checking repository for git-crypt migration...");

    let gitattributes_path = repo.root.join(".gitattributes");
    if !gitattributes_path.exists() {
        return Err(anyhow!("No .gitattributes found in repository"));
    }

    let attr_content = fs::read_to_string(&gitattributes_path)?;
    if !attr_content.contains("filter=git-crypt") {
        eprintln!("No 'filter=git-crypt' patterns found in .gitattributes.");
    }

    let updated_attr = attr_content
        .replace(
            "filter=git-crypt diff=git-crypt",
            "filter=agecrypt diff=agecrypt merge=agecrypt -text",
        )
        .replace(
            "filter=git-crypt",
            "filter=agecrypt diff=agecrypt merge=agecrypt -text",
        );

    fs::write(&gitattributes_path, updated_attr)?;
    eprintln!("Updated .gitattributes: migrated filter=git-crypt -> filter=agecrypt");

    // Run init and optional recipient enrollment while holding the same _recovery_guard
    cmd_init_locked(&repo, false, false, None)?;

    if let Some(id) = identity {
        cmd_add_recipient_locked(&repo, Some(id), None, Some("migration-recipient"), None)?;
    }

    // Renormalize git index so clean filter is invoked on existing files
    eprintln!(
        "Renormalizing index so Git recompiles all tracked files through git-agecrypt clean..."
    );
    let _ = git::git_cmd_with_path(&repo.root)
        .args(["add", "--renormalize", "."])
        .status();

    eprintln!();
    eprintln!("Migration setup complete!");
    eprintln!("To finalize migration, re-stage your encrypted files and commit:");
    eprintln!("  git add .gitattributes .git-agecrypt");
    eprintln!("  git add -u");
    eprintln!("  git commit -m 'Migrate secrets encryption from git-crypt to git-agecrypt'");

    Ok(())
}

fn find_default_ssh_public_key() -> Option<String> {
    let home = dirs::home_dir()?;
    let candidates = [
        home.join(".ssh").join("id_ed25519.pub"),
        home.join(".ssh").join("id_rsa.pub"),
    ];

    for path in candidates {
        if path.exists()
            && let Ok(content) = fs::read_to_string(&path)
        {
            let trimmed = content.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}
