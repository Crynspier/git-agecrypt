# Changelog

All notable changes to `git-agecrypt` (`agecrypt` on crates.io) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). All `0.6.x` releases are 100% compatible with Format Version `1` repositories.

## [0.6.6] - 2026-11-29

### Security
- **Compiler-enforced `unsafe` isolation:** Added `#![deny(unsafe_code)]` at crate roots (`src/lib.rs`, `src/main.rs`) and `#![forbid(unsafe_code)]` across every non-FFI module; `unsafe` is strictly isolated to 3 small OS FFI files (`src/git/fs_security.rs`, `src/git/lock.rs`, `src/commands/runtime.rs`).
- **Redacted semantic conflict diagnostics:** `git-agecrypt merge` semantic conflict warnings no longer print plaintext secret values to stderr.
- **Secret memory hygiene:** Wrapped decrypted secret buffers and environment maps in `Zeroizing<T>` in `cmd_run` and `pass_via_memfd`, dropping them before spawning/waiting on child processes.
- **Restricted `rekey` backups:** Backup master key writes use `write_restricted_secret_file` (`0o600` on Unix / explicit user-only `icacls` ACL on Windows established before writing secret bytes).
- **Windows TOCTOU & NTFS junction hardening:** Eliminated handle-vs-path TOCTOU in `open_pinned_secret_file` and added `FILE_ATTRIBUTE_REPARSE_POINT` detection in `ensure_not_symlink_or_reparse`.
- **Pre-push enforcement parity:** Upgraded `check --pre-push` to evaluate per-commit `.gitattributes` rules, rename-to-unprotected-path leaks, shell-unsafe filenames, and ring-scoped historical key checks.
- **Dependency advisory fix:** Updated transitive `url` crate `2.5.8 -> 2.5.9` (`RUSTSEC-2026-0592`).

### Fixed
- **Refresh-lock adoption race:** Eliminated an empty-file / TOCTOU race in `try_auto_refresh_master_key_for_ring` by reading and validating the refreshed key against `repo.pub` in a single atomic check.
- **Streaming CRLF/LF merge normalization:** Replaced in-memory file buffering with true 64 KiB streaming `NamedTempFile` swap in `src/merge.rs`.
- **Cross-mount cache persistence (`EXDEV`):** Cache writes in `src/crypto.rs` create temporary files inside the target cache directory rather than the system temp dir.
- **Portable `pre-receive` hook example:** Fixed POSIX shell portability and whitespace-in-filename handling in `examples/hooks/pre-receive`.
- **Zero non-test `.unwrap()` calls & zero `rustdoc` warnings:** Replaced all remaining non-test `.unwrap()` calls in `src/` with pattern matching / error propagation, fixed all 5 `rustdoc` warnings, and added a `-D warnings` rustdoc check to CI.

### Changed
- **Performance:** Added batched `git check-attr --stdin -z filter` queries across hot loops (`check`, `rekey`, `rewrap`, `refresh`, `inspect`, `run`), removing O(N) subprocess spawning overhead.
- **Modular architecture (zero public API breakage):** Split monoliths (`src/git.rs`, `src/main.rs`, `src/format.rs`) into cohesive submodules with facade re-exports preserving all `git_agecrypt::*` paths, plus `.git-blame-ignore-revs` and updated audit anchors in `docs/security-review-package.md`.
- **CI & Release hardening:** Migrated retired `macos-14` runner to `macos-15`, expanded Windows CI to 15 integration test suites, fixed job-level prerelease guard expression in `release.yml`, and enforced `--locked` + fail-closed crates.io publishing.

## [0.6.5] - 2026-10-27

- Audit hardening, fail-closed enforcement, verification matrix, and crates.io `agecrypt` package publication.

## [0.6.0] - 2026-10-26

- Format Version `1` specification freeze, server-side `check --pre-receive` / `--commit-range` enforcement, `inspect`, `export-age`, and Sigstore build-provenance release attestations.
