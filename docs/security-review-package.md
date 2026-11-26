# `git-agecrypt` External Security Review Readiness Package

**Scope:** Threat model, cryptographic architecture, data-flow diagrams, complete `unsafe` and OS syscall inventory, dependency rationale, crash/durability model, concurrency/locking model, and reviewer focus areas.

> [!NOTE]
> `git-agecrypt` has not yet undergone a paid third-party cryptographic audit. This package provides a complete, self-contained technical reference for internal security reviewers, enterprise adopters, and external cryptographic auditors.

---

## 1. System Overview and Trust Boundaries

`git-agecrypt` is a client-side Git filter, diff, and 3-way merge driver accompanied by client and server policy verification commands (`check`, `inspect`, `export-age`).

```mermaid
flowchart TB
    subgraph Untrusted["Untrusted / Semi-Trusted Remote Boundary"]
        Remote["Remote Git Server / Hosting (GitHub, GitLab, Bare Repo)"]
        GHKeys["https://github.com/<user>.keys (Untrusted Network Transport)"]
    end

    subgraph LocalHost["Trusted Local Developer / CI Host (Same-UID Boundary)"]
        Worktree["Working Tree (Plaintext when Unlocked, Ciphertext when Locked)"]
        GitIndex["Git Index & Object DB (Always Binary age v1 Ciphertext)"]
        CommittedMeta[".git-agecrypt/ (repo.pub + keys/*.age Envelopes)"]
        LocalState[".git/git-agecrypt/ (repo.key 0600/ACL, recovery.lock, lock.journal, cache/)"]
        UserKey["User SSH / age Private Key (~/.ssh/id_ed25519 or key.txt)"]
    end

    UserKey -->|"Unwraps via age"| CommittedMeta
    CommittedMeta -->|"Persists Master Key"| LocalState
    Worktree <-->|"clean / smudge / merge"| GitIndex
    LocalState -->|"Provides Master Key & Cache"| GitIndex
    GitIndex <-->|"git push / git fetch"| Remote
    GHKeys -.->|"TOFU Enrollment (add-recipient --github)"| CommittedMeta
```

### Trust Assumptions
1. **Remote Git Server (Untrusted for Confidentiality):** Receives only binary `age` v1 ciphertexts, public X25519 keys (`repo.pub`), and ASCII-armored `age` recipient envelopes (`keys/*.age`). Never receives `repo.key`, user private keys, or HMAC cache filenames.
2. **Local Host OS & Same-UID Boundary:** The local kernel and processes running under the developer's UID are trusted during unlocked editing, except where explicitly hardened:
   - Other local UIDs are blocked via `0700` directory / `0600` file modes on Unix and explicit `icacls /inheritance:r /grant:r <USERNAME>:(R,W)` ACLs on Windows.
   - Under `git-agecrypt run --fd` on Linux, same-UID unprivileged process inspection (`/proc/<pid>/fd`, `ptrace`) is mitigated via `prctl(PR_SET_DUMPABLE, 0)` before fork and in `pre_exec`.
3. **Git Attributes & Repository Metadata Integrity:** `.gitattributes` and `.git-agecrypt/` are tracked in Git. To defend against malicious repository changes (e.g., removing filter rules, renaming secrets to unprotected paths, or injecting shell metacharacters into filenames), `git-agecrypt check` (client hooks) and `git-agecrypt check --pre-receive` / `--commit-range` (server/CI enforcement) validate paths, headers, and metadata.

---

## 2. Cryptographic Architecture and Key Hierarchy

```mermaid
flowchart LR
    Id["Collaborator Private Key\n(age X25519 / ssh-ed25519 / ssh-rsa)"]
    Env[".git-agecrypt/keys/<name>.age\n(ASCII-Armored age v1 Envelope)"]
    MK["Ring Master Identity (repo.key)\n(AGE-SECRET-KEY-1... X25519)"]
    MP[".git-agecrypt/repo.pub\n(age1... X25519 Public Key)"]
    Blob["Tracked Secret Blob in Git\n(Binary age v1: X25519 + ChaCha20-Poly1305)"]
    Cache["Convergence Cache Key\nHMAC-SHA256(key=repo.key, msg=plaintext)"]

    Id -->|"Decrypts Envelope"| Env
    Env -->|"Yields"| MK
    MK -->|"Derives"| MP
    MP -->|"Encrypts (clean)"| Blob
    MK -->|"Decrypts (smudge/merge/textconv)"| Blob
    MK -->|"Keys HMAC"| Cache
```

- **No Custom Cryptography:** All encryption and decryption are delegated to the upstream `age` crate (`X25519`, `HKDF-SHA256`, `ChaCha20-Poly1305` STREAM construction).
- **Per-Ring Key Isolation:** Each ring (`default` or `.git-agecrypt/rings/<ring>/`) generates an independent 256-bit `age::x25519::Identity`.
- **Memory Zeroization:** Unwrapped master key strings and export buffers are wrapped in `zeroize::Zeroizing<String>` / `Zeroizing<Vec<u8>>` and `age::secrecy::SecretString`.

---

## 3. Data-Flow Diagrams for Core Operations

### 3.1 `init`, `add-recipient`, and `unlock`
```mermaid
sequenceDiagram
    participant User
    participant CLI as git-agecrypt
    participant Meta as .git-agecrypt/
    participant State as .git/git-agecrypt/
    participant Git as Git Worktrees

    User->>CLI: git-agecrypt init
    CLI->>State: Acquire recovery.lock + recover pending tx
    CLI->>Meta: Write repo.pub (age1...)
    CLI->>State: Write repo.key.tmp (0600/ACL) -> fsync -> atomic rename to repo.key
    CLI->>Meta: Wrap repo.key to keys/initial_user.age (if ~/.ssh/id_*.pub found)
    CLI->>Git: Configure filter/diff/merge.agecrypt & install hooks

    User->>CLI: git-agecrypt unlock [KEY_FILE]
    CLI->>State: Acquire recovery.lock + recover pending tx
    CLI->>Meta: Read keys/*.age & unwrap with user Identity
    CLI->>State: Save unwrapped master key to repo.key atomically
    CLI->>Git: Refresh tracked secrets across all worktrees (git checkout-index -f -u)
```

### 3.2 `clean`, `smudge`, and `merge`
```mermaid
sequenceDiagram
    participant Git as Git Process
    participant Filter as git-agecrypt (clean/smudge/merge)
    participant State as .git/git-agecrypt/
    participant Index as Git Object DB

    Git->>Filter: clean "%f" (stdin = plaintext)
    Filter->>Filter: Buffer <=1 MiB in RAM or spill >1 MiB to temp file, compute HMAC-SHA256
    Filter->>Index: Check :0:%f staged blob (decrypts with repo.key == plaintext?)
    alt Staged blob matches plaintext
        Filter-->>Git: Emit existing staged ciphertext (zero churn)
    else Check local HMAC cache
        Filter->>State: Lookup cache/<sha256(repo.pub)[..16]>/<hmac>.age
        alt Cache hit & decrypts to identical plaintext
            Filter-->>Git: Emit cached ciphertext
        else Cache miss
            Filter->>State: Encrypt to repo.pub, atomically write cache file
            Filter-->>Git: Emit new age v1 ciphertext
        end
    end
```

### 3.3 `rekey`, `rewrap`, and `lock`
```mermaid
sequenceDiagram
    participant User
    participant CLI as git-agecrypt
    participant State as .git/git-agecrypt/
    participant Meta as .git-agecrypt/
    participant Git as Git Worktrees

    User->>CLI: git-agecrypt lock
    CLI->>State: Acquire recovery.lock + verify no active Git op / dirty secrets / unreachable worktrees
    CLI->>State: Preflight writable check on all tracked secrets
    CLI->>State: Write & fsync lock.journal (WAL)
    CLI->>State: Rename repo.key -> repo.key.locking + sync_dir
    CLI->>Git: Re-checkout tracked secrets across worktrees (smudge passes through ciphertext)
    CLI->>State: Remove repo.key.locking, lock.journal, and cache/
```

---

## 4. Complete Inventory of `unsafe` Blocks and OS Syscalls

Every `unsafe` block in the workspace is compiler-isolated to **3 small OS FFI files**: `src/git/fs_security.rs`, `src/git/lock.rs`, and `src/commands/runtime.rs`. Every other module in the crate (`src/crypto.rs`, `src/merge.rs`, `src/shield.rs`, `src/github.rs`, `src/cli.rs`, all of `src/format/`, `src/git/{attrs,checks,recovery,worktree}.rs`, and `src/commands/{admin,filters,lifecycle,recipients,rotation}.rs`) enforces `#![forbid(unsafe_code)]` at compile time, and `src/lib.rs`, `src/main.rs`, and `src/git/mod.rs` enforce `#![deny(unsafe_code)]`.

| File & Location | Platform | Syscall / FFI API | Purpose | Safety Invariants & Failure Handling |
| :--- | :--- | :--- | :--- | :--- |
| [`src/git/fs_security.rs` (`crash_point`)](../src/git/fs_security.rs#L80-L103) | Unix / Windows | `libc::raise(SIGKILL)` / `TerminateProcess(GetCurrentProcess(), 137)` | Deterministic crash injection for test suite (`test_concurrency_crash_matrix.rs`). | Gated behind **both** `GIT_AGECRYPT_CRASH_HOOKS_ARMED=1` AND `GIT_AGECRYPT_CRASH_POINT=<name>`. Never active in normal execution. |
| [`src/git/fs_security.rs` (`open_pinned_secret_file`)](../src/git/fs_security.rs#L108-L133) | Unix | `libc::openat`, `libc::close`, `File::from_raw_fd` | Opens secret/lock files relative to an open directory FD with `O_RDWR \| O_CLOEXEC \| O_NOFOLLOW` (and `O_CREAT \| O_EXCL` for temp keys) with mode `0600`. | `c_name` is validated by `CString::new` (no interior NUL). `dir_fd` is always closed before checking `fd < 0`. `File::from_raw_fd` is only called when `fd >= 0`. |
| [`src/git/fs_security.rs` (`save_local_master_key_for_ring`)](../src/git/fs_security.rs#L413-L435) | Windows | `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING \| MOVEFILE_WRITE_THROUGH)` | Atomic replacement of `repo.key` from ACL-restricted temp file on NTFS. | UTF-16 paths are explicitly NUL-terminated (`chain(Some(0))`). Retries up to 5 times; on failure, preserves existing `repo.key` and returns error. |
| [`src/git/lock.rs` (`is_pid_alive`)](../src/git/lock.rs#L18-L62) | Windows / Unix | `OpenProcess`, `GetExitCodeProcess`, `CloseHandle`, `GetLastError` / `libc::kill(pid, 0)` | Checks liveness of the PID recorded in auxiliary `refresh.lock`. | On Windows, `CloseHandle` is always called on non-null handles; `ERROR_ACCESS_DENIED` is treated as alive. Never used on `recovery.lock`. |
| [`src/commands/runtime.rs` (`enforce_non_dumpable_if_requested`)](../src/commands/runtime.rs#L51-L60) | Linux | `libc::prctl(PR_SET_DUMPABLE, 0)` | Restores non-dumpability in child `git-agecrypt` processes when `GIT_AGECRYPT_RUN_NON_DUMPABLE` is set. | Pure process-attribute syscall with integer constants; takes no pointers. |
| [`src/commands/runtime.rs` (`cmd_test_dumpable`)](../src/commands/runtime.rs#L62-L79) | Linux | `libc::prctl(PR_GET_DUMPABLE)` | Hidden test probe (`__test-dumpable`) verifying `PR_SET_DUMPABLE == 0` inheritance in security tests. | Checks `dumpable < 0` for OS errors; takes no pointers. |
| [`src/commands/runtime.rs` (`pass_via_memfd`)](../src/commands/runtime.rs#L82-L152) | Linux | `syscall(SYS_memfd_create, ..., MFD_CLOEXEC)`, `File::from_raw_fd`, `prctl(PR_SET_DUMPABLE, 0)`, `CommandExt::pre_exec` (`fcntl`), `libc::close` | Creates an anonymous in-memory file descriptor for `git-agecrypt run --fd`, clears `FD_CLOEXEC` only for the target FD in the child before `exec`, and disables core dumps / ptrace. | `fd < 0` is checked before `File::from_raw_fd`. `pre_exec` closure executes only async-signal-safe `fcntl` and `prctl` calls without heap allocation. |

---

## 5. Dependency Rationale

| Crate | Version | Security & Architectural Role |
| :--- | :--- | :--- |
| `age` | `0.12.1` (`armor`, `ssh`, `cli-common`, `plugin`) | Core cryptographic implementation of the age v1 specification (`X25519`, `ssh-ed25519`, `ssh-rsa`, `ChaCha20-Poly1305` STREAM, ASCII armor). |
| `zeroize` | `1.9` | Deterministic memory scrubbing (`Zeroizing<T>`) for unwrapped master keys and decrypted secret buffers on drop. |
| `sha2` | `0.10` | RustCrypto SHA-256 for cache namespace derivation (`SHA256(repo.pub)`) and streaming plaintext hashing. |
| `hmac` | `0.12` | RustCrypto HMAC-SHA256 keyed by `repo.key` for convergence cache filenames (prevents offline plaintext dictionary attacks against `.git/git-agecrypt/cache/`). |
| `fs2` | `0.4` | Cross-platform OS-level file locking (`flock` on Unix, `LockFileEx` on Windows) for `recovery.lock`. |
| `tempfile` | `3.27` | Secure `O_EXCL` temporary file creation for streaming spools (`>1 MiB`) and same-filesystem atomic persistence. |
| `ureq` | `2.12` (`tls`) | Memory-safe TLS HTTP client (using `rustls`, no OpenSSL) solely for `add-recipient --github <user>`. |
| `libc` | `0.2` | POSIX syscall bindings (`openat`, `fcntl`, `prctl`, `SYS_memfd_create`). |
| `content_inspector` | `0.2` | Fast whole-file binary inspection guarding 3-way merge drivers against binary corruption. |
| `filetime` | `0.2.29` | Cross-platform file modification time manipulation for true LRU cache eviction ordering. |
| `ctrlc` | `3.5` | Clean `SIGINT`/`Ctrl+C` exit handler (`exit(130)`), delegating rollback to startup WAL recovery. |
| `clap` / `anyhow` / `glob` / `dirs` | Standard | CLI argument parsing, error context propagation, `.gitattributes` glob matching, and user home directory lookup. |

---

## 6. Crash and Durability Model

1. **Master Key Write Durability (`save_local_master_key_for_ring`):**
   - Writes to `repo.key.tmp.<pid>.<nonce>` with mode `0600` / restricted ACL established prior to writing key bytes.
   - Calls `File::sync_all()`, then atomically renames over `repo.key` (`rename` / `MoveFileExW` with `MOVEFILE_WRITE_THROUGH`), followed by `sync_dir` on the parent directory.
   - Tested at 4 deterministic crash points (`after_tmp_create`, `after_plaintext_write`, `after_key_rename`, `after_dir_fsync`).
2. **Lock Transaction Durability (`transactional_lock_for_ring`):**
   - Records all target `<worktree>\t<rel_path>` entries into `lock.journal`, calls `sync_all()` + `sync_dir()`.
   - Renames `repo.key` -> `repo.key.locking` + `sync_dir()`.
   - Refreshes worktrees.
   - On completion, removes `repo.key.locking` and `lock.journal`.
   - On crash at any point (`before_tx_begin`, `after_journal_create`, `after_journal_transition`, `after_journal_fsync`, `after_key_rename`, `after_dir_fsync`, `before_cleanup`, `after_cleanup`), the next command's `acquire_recovery_lock()` atomically restores `repo.key` from `repo.key.locking` and replays `lock.journal` without overwriting uncommitted user plaintext edits.

---

## 7. Concurrency and Locking Model

1. **Primary Coordinator (`recovery.lock`):**
   - Located at `<git-common-dir>/git-agecrypt/recovery.lock`.
   - Acquired via `GitRepo::acquire_recovery_lock()`, which uses bounded retries (`DEFAULT_RECOVERY_LOCK_TIMEOUT_MS = 30_000`, configurable via `GIT_AGECRYPT_LOCK_TIMEOUT_MS`), rejects symlinks/reparse points, disables `FILE_SHARE_DELETE` on Windows, verifies `(st_dev, st_ino)` path identity on Unix after lock acquisition, and executes `recover_interrupted_transaction_locked()` under the same held lock guard before returning to the caller.
   - Held continuously across `init`, `add-recipient`, `remove-recipient`, `rekey`, `rewrap`, `unlock`, `lock`, `migrate-from-git-crypt`, `shield`, and `install-hooks`, as well as during `save_local_master_key_for_ring` in background `smudge` auto-refresh.
2. **Auxiliary Filter Refresh Coordinator (`refresh.lock`):**
   - Located at `<state_dir>/refresh.lock`.
   - Used by parallel `smudge` filter workers when an upstream `rekey` is detected (`repo.pub` does not match `repo.key`) so only one worker unwraps `keys/*.age` while sibling workers wait and adopt the refreshed key.
   - Actual replacement of `repo.key` inside `try_auto_refresh_master_key_for_ring` still acquires `recovery.lock`.
3. **Git Index Lock (`index.lock`):**
   - Managed by Git subcommands (`git add`, `git checkout-index`, `git update-index`); `run_git_cmd_with_index_retry` applies bounded backoff on transient `index.lock` contention.

---

## 8. Priority Questions and Focus Areas for Security Reviewers

External auditors and reviewers are encouraged to prioritize the following high-impact areas:
1. **Cross-Platform Atomic File Replacement & Permissions (`src/git/fs_security.rs`):** Verify that `open_pinned_secret_file`, `write_restricted_secret_file`, and `save_local_master_key_for_ring` leave no window on Linux, macOS, or Windows where `repo.key.tmp.*`, `rekey.backup/repo.key`, or `merge-spool` files are readable by another local user or redirectable via symlink/junction swaps.
2. **Transactional Lock Journal & Worktree Recovery (`src/git/recovery.rs`, `src/format/parser.rs`):** Verify that no sequence of crashes during `lock`, `unlock`, or `rekey` across multiple linked worktrees can either (a) destroy uncommitted plaintext edits in a worktree or (b) leave a worktree with raw ciphertext while reporting the repository as unlocked.
3. **Git Filter Command-Line & Attribute Injection (`src/git/attrs.rs`, `src/git/checks.rs`, `src/commands/runtime.rs`):** Verify that `is_shell_safe_repo_path`, `validate_ring_name`, and `FORBIDDEN_ENV_VARS` block all avenues for a malicious repository commit to achieve code execution during `git checkout`, `git merge`, or `git-agecrypt run`.
4. **Server-Side Pre-Receive & Bare-Repository Verification (`src/format/enforce.rs`):** Verify that `check_pre_receive_lines` cannot be bypassed via multi-ref pushes, annotated tags, rename diffs, or malformed `age` headers.
