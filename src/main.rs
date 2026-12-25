#![deny(unsafe_code)]

mod commands;

use std::process;

use anyhow::{Context, Result};
use clap::Parser;
use git_agecrypt::{cli, git};

use cli::{Cli, Commands};
use git::GitRepo;

fn main() {
    // Strict stderr discipline: Panics must NEVER print to stdout to avoid corrupting git streams!
    // H12: print only the source location - panic payloads can embed secret material
    // (identity keys, decrypted buffers) that must never reach logs or git streams.
    std::panic::set_hook(Box::new(|panic_info| {
        if let Some(loc) = panic_info.location() {
            eprintln!("git-agecrypt fatal panic at {loc}");
        } else {
            eprintln!("git-agecrypt fatal panic");
        }
    }));

    // Intercept SIGINT/Ctrl+C to terminate cleanly. Any interrupted lock transaction
    // will be deterministically recovered on the next command via GitRepo::recover_interrupted_transaction,
    // avoiding multithreaded Windows sharing violations (ERROR_SHARING_VIOLATION).
    // macOS uses native SIGINT termination. ctrlc would require the Apple SDK
    // for dispatch2, and the handler only exits (recovery runs on next startup).
    #[cfg(not(target_os = "macos"))]
    let _ = ctrlc::set_handler(move || {
        process::exit(130);
    });

    commands::runtime::enforce_non_dumpable_if_requested();

    let cli = Cli::parse();

    if let Err(err) = run(cli) {
        if commands::is_broken_pipe(&err) {
            // Pager exited early (e.g. less or git diff terminated). Silently exit 0.
            process::exit(0);
        }
        eprintln!("git-agecrypt [ERROR]: {err:?}");
        process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    // Mutating commands (`init`, `add-recipient`, `remove-recipient`, `rekey`, `rewrap`,
    // `unlock`, `lock`, `migrate-from-git-crypt`, `install-hooks`, `shield`) acquire
    // `repo.acquire_recovery_lock()` themselves and hold that single guard across startup
    // recovery, preflight validation, and mutation with zero lock gap.
    // `inspect` is strictly read-only so it can report pending recovery state without mutating it.
    // Other non-filter commands (`status`, `list-recipients`, `export-age`, `run`, `check`)
    // run startup recovery first unless running in bare/pre-receive mode.
    match &cli.command {
        Commands::Status
        | Commands::ListRecipients { .. }
        | Commands::ExportAge { .. }
        | Commands::Run { .. } => {
            if let Ok(repo) = GitRepo::discover()
                && !repo.is_bare()
            {
                repo.recover_interrupted_transaction()
                    .context("Failed to recover interrupted lock transaction")?;
            }
        }
        Commands::Check { pre_receive, .. } if !*pre_receive => {
            if let Ok(repo) = GitRepo::discover()
                && !repo.is_bare()
            {
                repo.recover_interrupted_transaction()
                    .context("Failed to recover interrupted lock transaction")?;
            }
        }
        _ => {}
    }

    match cli.command {
        Commands::Init {
            gitattributes,
            ai_shield,
            ring,
        } => commands::lifecycle::cmd_init(gitattributes, ai_shield, ring.as_deref()),
        Commands::AddRecipient {
            identity,
            github,
            name,
            ring,
        } => commands::recipients::cmd_add_recipient(
            identity.as_deref(),
            github.as_deref(),
            name.as_deref(),
            ring.as_deref(),
        ),
        Commands::RemoveRecipient { name, ring } => {
            commands::recipients::cmd_remove_recipient(&name, ring.as_deref())
        }
        Commands::ListRecipients { ring } => {
            commands::recipients::cmd_list_recipients(ring.as_deref())
        }
        Commands::Rekey { force, ring } => commands::rotation::cmd_rekey(force, ring.as_deref()),
        Commands::Rewrap {
            paths,
            all,
            identity,
            force,
        } => commands::rotation::cmd_rewrap(&paths, all, identity.as_deref(), force),
        Commands::Unlock {
            key_file,
            force,
            ring,
        } => commands::lifecycle::cmd_unlock(key_file.as_deref(), force, ring.as_deref()),
        Commands::Lock { force, ring } => commands::lifecycle::cmd_lock(force, ring.as_deref()),
        Commands::Status => commands::admin::cmd_status(),
        Commands::Inspect { format, ring } => {
            commands::admin::cmd_inspect(&format, ring.as_deref())
        }
        Commands::ExportAge {
            file,
            recipient,
            output,
            ring,
            identity,
            yes,
        } => commands::admin::cmd_export_age(
            &file,
            &recipient,
            &output,
            ring.as_deref(),
            identity.as_deref(),
            yes,
        ),
        Commands::Shield { check } => commands::admin::cmd_shield(check),
        Commands::InstallHooks => commands::admin::cmd_install_hooks(),
        Commands::Check {
            pre_push,
            pre_receive,
            commit_range,
            report_only,
            allow_untracked_secrets,
        } => commands::admin::cmd_check(
            pre_push,
            pre_receive,
            commit_range.as_deref(),
            report_only,
            allow_untracked_secrets,
        ),
        Commands::Clean { file_path, ring } => {
            commands::filters::cmd_clean(file_path.as_deref(), ring.as_deref())
        }
        Commands::Smudge { file_path, ring } => {
            commands::filters::cmd_smudge(file_path.as_deref(), ring.as_deref())
        }
        Commands::Textconv { file, ring } => {
            commands::filters::cmd_textconv(&file, ring.as_deref())
        }
        Commands::Merge {
            base,
            ours,
            theirs,
            marker_size,
            file_path,
            ring,
        } => commands::filters::cmd_merge(
            &base,
            &ours,
            &theirs,
            marker_size,
            file_path.as_deref(),
            ring.as_deref(),
        ),
        Commands::MigrateFromGitCrypt { identity } => {
            commands::lifecycle::cmd_migrate(identity.as_deref())
        }
        Commands::TestDumpable { output } => commands::runtime::cmd_test_dumpable(&output),
        Commands::Run {
            env_file,
            ring,
            fd,
            allow_env_fallback,
            command,
        } => commands::runtime::cmd_run(
            env_file.as_deref(),
            ring.as_deref(),
            fd,
            allow_env_fallback,
            &command,
        ),
    }
}
