#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use anyhow::{Result, anyhow};
use git_agecrypt::{format, git, shield};

use super::validate_ring_arg;
use git::GitRepo;

pub(crate) fn cmd_status() -> Result<()> {
    let repo = GitRepo::discover()?;
    format::ensure_supported_repository_format(&repo, None)?;
    println!("git-agecrypt Status:");
    println!("  Repository root:   {}", repo.root.display());

    let is_stale = repo.is_local_master_key_stale().unwrap_or(false);
    let unlocked_str = if is_stale {
        "OUT-OF-SYNC / STALE (Master key was rotated upstream. Run 'git-agecrypt unlock' to synchronize.)"
    } else if repo.is_unlocked() {
        "YES (plaintext on disk)"
    } else {
        "NO (locked)"
    };
    println!("  Unlocked:          {}", unlocked_str);

    let pub_file = repo.public_key_file();
    if pub_file.exists() {
        let pub_key = fs::read_to_string(pub_file)?;
        println!("  Public Recipient:  {}", pub_key.trim());
    } else {
        println!("  Public Recipient:  Not initialized (run 'git-agecrypt init')");
    }

    let patterns = repo.get_tracked_patterns()?;
    println!(
        "  Tracked patterns:  {}",
        if patterns.is_empty() {
            "(none in .gitattributes)".to_string()
        } else {
            patterns.join(", ")
        }
    );

    let keys_dir = repo.keys_dir();
    let recipient_count = if keys_dir.exists() {
        fs::read_dir(&keys_dir)?
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("age"))
            .count()
    } else {
        0
    };
    println!("  Enrolled keys:     {}", recipient_count);

    if let Ok(rings) = repo.list_rings()
        && !rings.is_empty()
    {
        println!("  Configured rings:  {}", rings.join(", "));
    }

    Ok(())
}

pub(crate) fn cmd_inspect(format_opt: &str, ring_opt: Option<&str>) -> Result<()> {
    let ring_opt = validate_ring_arg(ring_opt)?;
    let repo = GitRepo::discover()?;
    let report = format::inspect_repository(&repo, ring_opt)?;
    match format_opt.trim().to_ascii_lowercase().as_str() {
        "json" => {
            print!("{}", report.to_json());
        }
        "text" => {
            print!("{}", report.to_text());
        }
        other => {
            return Err(anyhow!(
                "Unsupported inspect output format '{}': expected 'text' or 'json'",
                other
            ));
        }
    }
    if !report.supported {
        return Err(anyhow!(
            "Repository metadata uses an unsupported or malformed format version"
        ));
    }
    Ok(())
}

pub(crate) fn cmd_export_age(
    file: &Path,
    recipient: &str,
    output: &Path,
    ring_opt: Option<&str>,
    identity_opt: Option<&str>,
    yes: bool,
) -> Result<()> {
    let ring_opt = validate_ring_arg(ring_opt)?;
    let repo = GitRepo::discover()?;
    format::export_secret_to_age_file(&repo, file, recipient, output, ring_opt, identity_opt, yes)?;
    eprintln!(
        "Exported '{}' encrypted for recipient to standalone age file '{}'.",
        file.display(),
        output.display()
    );
    Ok(())
}

pub(crate) fn cmd_shield(check: bool) -> Result<()> {
    let repo = GitRepo::discover()?;
    let _recovery_guard = repo.acquire_recovery_lock()?;
    let patterns = repo.get_tracked_patterns()?;
    if check {
        let synced = shield::check_ai_shields(&repo.root, &patterns)?;
        if synced {
            println!("AI agent and IDE ignore files are synchronized with .gitattributes.");
            Ok(())
        } else {
            eprintln!(
                "git-agecrypt shield: AI ignore files are NOT synchronized with .gitattributes."
            );
            eprintln!("Run 'git-agecrypt shield' to synchronize.");
            std::process::exit(1);
        }
    } else {
        let updated = shield::sync_ai_shields(&repo.root, &patterns, true)?;
        if updated.is_empty() {
            println!("AI agent and IDE ignore files are already up to date.");
        } else {
            println!(
                "Successfully synchronized {} AI ignore file(s):",
                updated.len()
            );
            for p in updated {
                let name = p.file_name().unwrap_or_default().to_string_lossy();
                println!("  - {name}");
            }
        }
        Ok(())
    }
}

pub(crate) fn cmd_install_hooks() -> Result<()> {
    let repo = GitRepo::discover()?;
    let _recovery_guard = repo.acquire_recovery_lock()?;
    repo.install_pre_commit_hook()?;
    eprintln!("Safeguard hooks (pre-commit, pre-merge-commit, pre-push) successfully installed.");
    Ok(())
}

pub(crate) fn cmd_check(
    pre_push: bool,
    pre_receive: bool,
    commit_range: Option<&str>,
    report_only: bool,
    allow_untracked_secrets: bool,
) -> Result<()> {
    let repo = GitRepo::discover()?;
    if pre_receive {
        repo.check_pre_receive(report_only, allow_untracked_secrets)?;
    } else if let Some(range) = commit_range {
        repo.check_commit_range(range, report_only, allow_untracked_secrets)?;
    } else if pre_push {
        match repo.check_pushed_commits() {
            Ok(()) => {}
            Err(e) if report_only => {
                eprintln!("git-agecrypt check [REPORT-ONLY]: {e}");
            }
            Err(e) => return Err(e),
        }
    } else {
        format::ensure_supported_repository_format(&repo, None)?;
        match repo.check_staged_files(allow_untracked_secrets) {
            Ok(()) => {}
            Err(e) if report_only => {
                eprintln!("git-agecrypt check [REPORT-ONLY]: {e}");
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
