use crate::crypto::MasterIdentity;
use std::fs::{self, File};
use std::io::Read;
use std::str::FromStr;

use anyhow::Result;

use super::FORMAT_VERSION;
use super::parser::{
    parse_and_validate_lock_journal, parse_and_validate_repo_pub, parse_format_file_content,
    validate_wrapped_key_envelope,
};
use crate::crypto::{AGE_HEADER_MAGIC, is_age_ciphertext};
use crate::git::{GitRepo, validate_ring_name};

/// Source from which the repository format version was determined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatVersionSource {
    ImplicitV1,
    ExplicitFile,
    HeaderComment,
}

impl FormatVersionSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ImplicitV1 => "implicit-v1",
            Self::ExplicitFile => "explicit-file",
            Self::HeaderComment => "header-comment",
        }
    }
}

/// Inspection result for a single enrolled recipient envelope (`.git-agecrypt/keys/*.age`).
#[derive(Debug, Clone)]
pub struct RecipientInspection {
    pub name: String,
    pub relative_path: String,
    pub public_key: Option<String>,
    pub recipient_type: String,
    pub armor_valid: bool,
    pub format_version: Option<u32>,
    pub issues: Vec<String>,
}

/// Inspection result for a tracked secret file across working tree and Git index.
#[derive(Debug, Clone)]
pub struct TrackedFileInspection {
    pub path: String,
    pub ring: String,
    pub worktree_state: String,
    pub index_state: String,
    pub matches_active_master_key: Option<bool>,
}

/// Inspection result for a single encryption ring (`default` or named ring).
#[derive(Debug, Clone)]
pub struct RingInspection {
    pub name: String,
    pub format_version: u32,
    pub public_key: Option<String>,
    pub public_key_valid: bool,
    pub local_master_key_present: bool,
    pub local_master_key_valid: bool,
    pub local_master_key_matches_pub: bool,
    pub unlocked: bool,
    pub locking_marker_present: bool,
    pub recipients: Vec<RecipientInspection>,
    pub tracked_patterns: Vec<String>,
    pub tracked_files: Vec<TrackedFileInspection>,
    pub issues: Vec<String>,
}

/// Transaction durability and lock recovery state.
#[derive(Debug, Clone)]
pub struct TransactionStateReport {
    pub status: String,
    pub locking_files: Vec<String>,
    pub journal_present: bool,
    pub journal_entries: usize,
    pub journal_valid: bool,
}

/// Complete read-only diagnostic and recovery inspection report for a repository.
#[derive(Debug, Clone)]
pub struct RepositoryInspection {
    pub format_version: Option<u32>,
    pub format_source: FormatVersionSource,
    pub supported: bool,
    pub unsupported_fields: Vec<String>,
    pub repository_root: String,
    pub git_dir: String,
    pub common_dir: String,
    pub is_bare: bool,
    pub transaction_state: TransactionStateReport,
    pub rings: Vec<RingInspection>,
    pub issues: Vec<String>,
    pub recommended_actions: Vec<String>,
}

fn classify_recipient_type(pub_key: &str) -> &'static str {
    let trimmed = pub_key.trim();
    if trimmed.starts_with("age1pq1") {
        "mlkem768x25519"
    } else if trimmed.starts_with("age1") {
        "x25519"
    } else if trimmed.starts_with("ssh-ed25519") {
        "ssh-ed25519"
    } else if trimmed.starts_with("ssh-rsa") {
        "ssh-rsa"
    } else {
        "unknown"
    }
}

/// Performs a comprehensive read-only diagnostic and recovery inspection of a repository.
/// Does not mutate any repository or local state.
pub fn inspect_repository(
    repo: &GitRepo,
    ring_filter: Option<&str>,
) -> Result<RepositoryInspection> {
    if let Some(r) = ring_filter
        && !r.is_empty()
        && r != "default"
    {
        validate_ring_name(r)?;
    }

    let mut issues = Vec::new();
    let mut unsupported_fields = Vec::new();
    let mut recommended_actions = Vec::new();
    let mut format_version = Some(FORMAT_VERSION);
    let mut format_source = FormatVersionSource::ImplicitV1;
    let mut supported = true;

    let meta_dir = repo.agecrypt_metadata_dir();
    if meta_dir.exists() {
        let format_file = meta_dir.join("format");
        if format_file.exists() {
            format_source = FormatVersionSource::ExplicitFile;
            match fs::read_to_string(&format_file)
                .and_then(|c| parse_format_file_content(&c).map_err(std::io::Error::other))
            {
                Ok(v) => {
                    format_version = Some(v);
                }
                Err(e) => {
                    format_version = None;
                    supported = false;
                    let msg = format!(".git-agecrypt/format: {e}");
                    unsupported_fields.push(msg.clone());
                    issues.push(msg);
                }
            }
        }

        // Check for unknown top-level entries in .git-agecrypt
        if let Ok(entries) = fs::read_dir(&meta_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if !matches!(name.as_str(), "repo.pub" | "keys" | "rings" | "format") {
                    unsupported_fields.push(format!(".git-agecrypt/{name}"));
                    issues.push(format!(
                        "Unknown metadata entry '.git-agecrypt/{name}' detected"
                    ));
                }
            }
        }
    } else {
        issues.push(
            "Repository metadata directory '.git-agecrypt' does not exist (not initialized)"
                .to_string(),
        );
        recommended_actions
            .push("Run 'git-agecrypt init' to initialize the repository.".to_string());
    }

    // Inspect transaction & recovery state
    let mut locking_files = Vec::new();
    let default_locking = repo.local_state_dir().join("repo.key.locking");
    if default_locking.exists() {
        locking_files.push(".git/git-agecrypt/repo.key.locking".to_string());
    }
    let local_rings_dir = repo.local_state_dir().join("rings");
    if local_rings_dir.exists()
        && let Ok(entries) = fs::read_dir(&local_rings_dir)
    {
        for entry in entries.flatten() {
            let p = entry.path().join("repo.key.locking");
            if p.exists() {
                let rname = entry.file_name().to_string_lossy().to_string();
                locking_files.push(format!(".git/git-agecrypt/rings/{rname}/repo.key.locking"));
            }
        }
    }

    let journal_file = repo.lock_journal_file();
    let journal_present = journal_file.exists();
    let mut journal_entries = 0usize;
    let mut journal_valid = true;

    if journal_present {
        match fs::read_to_string(&journal_file) {
            Ok(content) => match parse_and_validate_lock_journal(&content) {
                Ok(parsed) => {
                    journal_entries = parsed.len();
                }
                Err(e) => {
                    journal_valid = false;
                    issues.push(format!("Corrupted lock.journal: {e}"));
                }
            },
            Err(e) => {
                journal_valid = false;
                issues.push(format!("Failed to read lock.journal: {e}"));
            }
        }
    }

    let tx_status = if !locking_files.is_empty() {
        if repo.local_master_key_file().exists() {
            recommended_actions.push(
                "Run any git-agecrypt management command (e.g. 'git-agecrypt status') to clean up the stale repo.key.locking marker.".to_string(),
            );
            "completed_lock_stale_marker".to_string()
        } else {
            issues.push(
                "Interrupted lock transaction detected (repo.key.locking is present without repo.key)".to_string(),
            );
            recommended_actions.push(
                "Run 'git-agecrypt unlock' or any management command to automatically replay the lock recovery journal and restore repo.key.".to_string(),
            );
            "interrupted_lock_pending_recovery".to_string()
        }
    } else if journal_present {
        if !journal_valid {
            "corrupted_journal".to_string()
        } else if repo.local_master_key_file().exists() {
            "pre_transaction_journal_present".to_string()
        } else {
            issues.push(
                "Ambiguous recovery state: lock.journal exists without repo.key or repo.key.locking".to_string(),
            );
            recommended_actions.push(
                "Inspect .git/git-agecrypt/lock.journal and run 'git-agecrypt unlock <KEY_FILE>' to restore the master key.".to_string(),
            );
            "ambiguous_journal_without_key".to_string()
        }
    } else {
        "clean".to_string()
    };

    let transaction_state = TransactionStateReport {
        status: tx_status,
        locking_files,
        journal_present,
        journal_entries,
        journal_valid,
    };

    // Determine rings to inspect
    let mut ring_names = repo.list_rings().unwrap_or_default();
    if ring_names.is_empty() {
        ring_names.push("default".to_string());
    }
    if let Some(filter) = ring_filter {
        let target = if filter.is_empty() { "default" } else { filter };
        ring_names.retain(|r| r == target);
        if ring_names.is_empty() {
            ring_names.push(target.to_string());
        }
    }

    let is_bare = repo.is_bare();
    let mut rings = Vec::new();

    for ring_name in ring_names {
        let ring_opt = if ring_name == "default" {
            None
        } else {
            Some(ring_name.as_str())
        };
        let mut ring_issues = Vec::new();
        let mut ring_format_ver = FORMAT_VERSION;

        let ring_dir = repo.ring_metadata_dir(ring_opt);
        let ring_format_path = ring_dir.join("format");
        if ring_format_path.exists() {
            match fs::read_to_string(&ring_format_path)
                .and_then(|c| parse_format_file_content(&c).map_err(std::io::Error::other))
            {
                Ok(v) => ring_format_ver = v,
                Err(e) => {
                    supported = false;
                    let msg = format!("ring '{ring_name}' format file: {e}");
                    unsupported_fields.push(msg.clone());
                    ring_issues.push(msg.clone());
                    issues.push(msg);
                }
            }
        }

        let pub_file = repo.public_key_file_for_ring(ring_opt);
        let mut public_key = None;
        let mut public_key_valid = false;
        if pub_file.exists() {
            match fs::read_to_string(&pub_file) {
                Ok(content) => match parse_and_validate_repo_pub(&content) {
                    Ok((pk, header_ver)) => {
                        if let Some(v) = header_ver {
                            ring_format_ver = v;
                            if format_source == FormatVersionSource::ImplicitV1 {
                                format_source = FormatVersionSource::HeaderComment;
                            }
                        }
                        public_key = Some(pk);
                        public_key_valid = true;
                    }
                    Err(e) => {
                        let msg = format!("ring '{ring_name}' repo.pub invalid: {e}");
                        if msg.contains("Unsupported") {
                            supported = false;
                            unsupported_fields.push(msg.clone());
                        }
                        ring_issues.push(msg.clone());
                        issues.push(msg);
                    }
                },
                Err(e) => {
                    let msg = format!("Failed to read {}: {e}", pub_file.display());
                    ring_issues.push(msg.clone());
                    issues.push(msg);
                }
            }
        } else {
            ring_issues.push(format!(
                "Ring '{ring_name}' is missing repo.pub ({})",
                pub_file.display()
            ));
        }

        // Local master key state
        let key_path = repo.local_master_key_file_for_ring(ring_opt);
        let locking_path = repo
            .local_state_dir_for_ring(ring_opt)
            .join("repo.key.locking");
        let locking_marker_present = locking_path.exists();
        let local_master_key_present = key_path.exists();
        let mut local_master_key_valid = false;
        let mut local_master_key_matches_pub = false;
        let mut active_identity: Option<MasterIdentity> = None;

        if local_master_key_present {
            match repo.read_local_master_key_for_ring(ring_opt) {
                Ok(Some(k)) => match MasterIdentity::from_str(&k) {
                    Ok(id) => {
                        local_master_key_valid = true;
                        let derived_pub = id.to_public();
                        if let Some(ref exp_pub) = public_key {
                            if &derived_pub == exp_pub {
                                local_master_key_matches_pub = true;
                            } else {
                                let msg = format!(
                                    "Ring '{ring_name}' local master key is stale (does not match committed repo.pub)"
                                );
                                ring_issues.push(msg.clone());
                                issues.push(msg);
                                recommended_actions.push(format!(
                                    "Run 'git-agecrypt unlock{}' to synchronize local master key with rotated repo.pub.",
                                    if ring_name == "default" {
                                        "".to_string()
                                    } else {
                                        format!(" --ring {ring_name}")
                                    }
                                ));
                            }
                        }
                        active_identity = Some(id);
                    }
                    Err(e) => {
                        let msg = format!(
                            "Ring '{ring_name}' local master key (repo.key) is corrupted: {e}"
                        );
                        ring_issues.push(msg.clone());
                        issues.push(msg);
                    }
                },
                Ok(None) => {}
                Err(e) => {
                    let msg = format!("Ring '{ring_name}' failed to read local master key: {e}");
                    ring_issues.push(msg.clone());
                    issues.push(msg);
                }
            }
        }

        // Inspect recipient envelopes
        let keys_dir = repo.keys_dir_for_ring(ring_opt);
        let mut recipients = Vec::new();
        if keys_dir.exists()
            && let Ok(entries) = fs::read_dir(&keys_dir)
        {
            let mut sorted_entries: Vec<_> = entries.flatten().collect();
            sorted_entries.sort_by_key(|e| e.file_name());
            for entry in sorted_entries {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("age") {
                    continue;
                }
                let file_name = path
                    .file_stem()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_string();
                let rel_path = path
                    .strip_prefix(&repo.root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");

                let mut rec_issues = Vec::new();
                let mut rec_pub = None;
                let mut rec_type = "unknown".to_string();
                let mut armor_valid = false;
                let mut rec_ver = None;

                match fs::read_to_string(&path) {
                    Ok(content) => match validate_wrapped_key_envelope(&content) {
                        Ok((pk, ver)) => {
                            rec_type = classify_recipient_type(&pk).to_string();
                            rec_pub = Some(pk);
                            armor_valid = true;
                            rec_ver = ver;
                        }
                        Err(e) => {
                            let err_str = e.to_string();
                            if err_str.contains("Unsupported") {
                                supported = false;
                                unsupported_fields.push(format!("{rel_path}: {err_str}"));
                            }
                            rec_issues.push(err_str.clone());
                            ring_issues.push(format!("Recipient '{file_name}': {err_str}"));
                            issues.push(format!("Recipient '{rel_path}': {err_str}"));
                        }
                    },
                    Err(e) => {
                        let err_str = format!("Failed to read recipient file: {e}");
                        rec_issues.push(err_str.clone());
                        ring_issues.push(err_str);
                    }
                }

                recipients.push(RecipientInspection {
                    name: file_name,
                    relative_path: rel_path,
                    public_key: rec_pub,
                    recipient_type: rec_type,
                    armor_valid,
                    format_version: rec_ver,
                    issues: rec_issues,
                });
            }
        }

        if public_key_valid && recipients.is_empty() {
            let msg = format!("Ring '{ring_name}' has no enrolled recipient key files in keys/");
            ring_issues.push(msg.clone());
            issues.push(msg);
            recommended_actions.push(format!(
                "Enroll at least one recipient with 'git-agecrypt add-recipient -i <PUBKEY>{}'.",
                if ring_name == "default" {
                    "".to_string()
                } else {
                    format!(" --ring {ring_name}")
                }
            ));
        }

        let tracked_patterns = repo
            .get_tracked_patterns_for_ring(ring_opt)
            .unwrap_or_default();
        let mut tracked_files = Vec::new();

        if !is_bare
            && let Ok(ls_out) = crate::git::git_cmd_with_path(&repo.root)
                .args(["ls-files", "-z"])
                .output()
            && ls_out.status.success()
        {
            let all_paths: Vec<String> = ls_out
                .stdout
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).to_string())
                .collect();
            let ring_tracked_paths = repo.filter_tracked_paths_for_ring(&all_paths, ring_opt);
            for rel_path in ring_tracked_paths {
                let full_path = repo.root.join(&rel_path);
                let worktree_state = if !full_path.exists() {
                    "missing".to_string()
                } else if let Ok(mut f) = File::open(&full_path) {
                    let mut buf = [0u8; AGE_HEADER_MAGIC.len()];
                    match f.read(&mut buf) {
                        Ok(0) => "empty".to_string(),
                        Ok(n) if is_age_ciphertext(&buf[..n]) => "ciphertext".to_string(),
                        Ok(_) => "plaintext".to_string(),
                        Err(_) => "unreadable".to_string(),
                    }
                } else {
                    "unreadable".to_string()
                };

                let mut index_state = "missing".to_string();
                let mut matches_active = None;
                let blob_ref = format!(":0:{rel_path}");
                if let Some(header) = repo.read_blob_header(&blob_ref, 64 * 1024) {
                    let prefix_len = std::cmp::min(header.len(), AGE_HEADER_MAGIC.len());
                    if !is_age_ciphertext(&header[..prefix_len]) {
                        index_state = "plaintext".to_string();
                        let msg = format!(
                            "Tracked secret '{rel_path}' is staged as unencrypted plaintext in the Git index!"
                        );
                        ring_issues.push(msg.clone());
                        issues.push(msg);
                        recommended_actions.push(format!(
                                "Re-stage '{rel_path}' through the clean filter: 'git reset HEAD \"{rel_path}\" && git add \"{rel_path}\"'"
                            ));
                    } else {
                        match age::Decryptor::new(&header[..]) {
                            Ok(decryptor) => {
                                index_state = "ciphertext".to_string();
                                if let Some(ref id) = active_identity {
                                    let ok = decryptor
                                        .decrypt(std::iter::once(id as &dyn age::Identity))
                                        .is_ok();
                                    matches_active = Some(ok);
                                    if !ok {
                                        let msg = format!(
                                            "Tracked secret '{rel_path}' in Git index is encrypted under a historical or foreign key"
                                        );
                                        ring_issues.push(msg.clone());
                                        issues.push(msg);
                                        recommended_actions.push(format!(
                                                "Run 'git-agecrypt rewrap \"{rel_path}\"' to re-encrypt under the active master key."
                                            ));
                                    }
                                }
                            }
                            Err(_) => {
                                index_state = "corrupted".to_string();
                                let msg = format!(
                                    "Tracked secret '{rel_path}' has a corrupted age header in the Git index"
                                );
                                ring_issues.push(msg.clone());
                                issues.push(msg);
                            }
                        }
                    }
                }

                tracked_files.push(TrackedFileInspection {
                    path: rel_path,
                    ring: ring_name.clone(),
                    worktree_state,
                    index_state,
                    matches_active_master_key: matches_active,
                });
            }
        }

        let unlocked = local_master_key_valid && local_master_key_matches_pub;
        rings.push(RingInspection {
            name: ring_name,
            format_version: ring_format_ver,
            public_key,
            public_key_valid,
            local_master_key_present,
            local_master_key_valid,
            local_master_key_matches_pub,
            unlocked,
            locking_marker_present,
            recipients,
            tracked_patterns,
            tracked_files,
            issues: ring_issues,
        });
    }

    if issues.is_empty() && recommended_actions.is_empty() {
        recommended_actions.push("Repository metadata and secret states are healthy.".to_string());
    }

    Ok(RepositoryInspection {
        format_version,
        format_source,
        supported,
        unsupported_fields,
        repository_root: repo.root.display().to_string(),
        git_dir: repo.git_dir.display().to_string(),
        common_dir: repo.common_dir.display().to_string(),
        is_bare,
        transaction_state,
        rings,
        issues,
        recommended_actions,
    })
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_opt_str(opt: &Option<String>) -> String {
    match opt {
        Some(s) => json_escape(s),
        None => "null".to_string(),
    }
}

fn json_opt_u32(opt: Option<u32>) -> String {
    match opt {
        Some(v) => v.to_string(),
        None => "null".to_string(),
    }
}

fn json_opt_bool(opt: Option<bool>) -> String {
    match opt {
        Some(b) => b.to_string(),
        None => "null".to_string(),
    }
}

fn json_str_array(items: &[String]) -> String {
    let joined: Vec<String> = items.iter().map(|s| json_escape(s)).collect();
    format!("[{}]", joined.join(", "))
}

impl RepositoryInspection {
    /// Renders the inspection report as deterministic, human-readable text.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str("git-agecrypt Repository Inspection Report\n");
        out.push_str("=========================================\n");
        out.push_str(&format!("Repository root:   {}\n", self.repository_root));
        out.push_str(&format!("Git directory:     {}\n", self.git_dir));
        out.push_str(&format!("Common directory:  {}\n", self.common_dir));
        out.push_str(&format!("Bare repository:   {}\n", self.is_bare));
        out.push_str(&format!(
            "Format version:    {} (source: {}, supported: {})\n",
            self.format_version
                .map(|v| v.to_string())
                .unwrap_or_else(|| "INVALID/UNSUPPORTED".to_string()),
            self.format_source.as_str(),
            self.supported
        ));
        if !self.unsupported_fields.is_empty() {
            out.push_str(&format!(
                "Unsupported:       {}\n",
                self.unsupported_fields.join("; ")
            ));
        }
        out.push_str(&format!(
            "Transaction state: {} (journal present: {}, entries: {}, valid: {})\n",
            self.transaction_state.status,
            self.transaction_state.journal_present,
            self.transaction_state.journal_entries,
            self.transaction_state.journal_valid
        ));

        for ring in &self.rings {
            out.push_str(&format!("\nRing '{}':\n", ring.name));
            out.push_str(&format!("  Format version:  {}\n", ring.format_version));
            out.push_str(&format!(
                "  Public key:      {} (valid: {})\n",
                ring.public_key.as_deref().unwrap_or("<missing>"),
                ring.public_key_valid
            ));
            out.push_str(&format!(
                "  Unlocked:        {} (key present: {}, valid: {}, matches pub: {})\n",
                ring.unlocked,
                ring.local_master_key_present,
                ring.local_master_key_valid,
                ring.local_master_key_matches_pub
            ));
            out.push_str(&format!("  Recipients ({}):\n", ring.recipients.len()));
            for rec in &ring.recipients {
                out.push_str(&format!(
                    "    - {} [{}] ({}) armor_valid={}\n",
                    rec.name, rec.recipient_type, rec.relative_path, rec.armor_valid
                ));
            }
            out.push_str(&format!(
                "  Tracked files ({}):\n",
                ring.tracked_files.len()
            ));
            for tf in &ring.tracked_files {
                out.push_str(&format!(
                    "    - {}: worktree={}, index={}, active_key_match={}\n",
                    tf.path,
                    tf.worktree_state,
                    tf.index_state,
                    tf.matches_active_master_key
                        .map(|b| b.to_string())
                        .unwrap_or_else(|| "unknown".to_string())
                ));
            }
        }

        if !self.issues.is_empty() {
            out.push_str("\nDetected Issues:\n");
            for issue in &self.issues {
                out.push_str(&format!("  ! {issue}\n"));
            }
        }

        out.push_str("\nRecommended Actions:\n");
        for action in &self.recommended_actions {
            out.push_str(&format!("  -> {action}\n"));
        }

        out
    }

    /// Renders the inspection report as RFC 8259 JSON.
    pub fn to_json(&self) -> String {
        let mut rings_json = Vec::new();
        for r in &self.rings {
            let mut recs_json = Vec::new();
            for rec in &r.recipients {
                recs_json.push(format!(
                    "{{\"name\": {}, \"relative_path\": {}, \"public_key\": {}, \"recipient_type\": {}, \"armor_valid\": {}, \"format_version\": {}, \"issues\": {}}}",
                    json_escape(&rec.name),
                    json_escape(&rec.relative_path),
                    json_opt_str(&rec.public_key),
                    json_escape(&rec.recipient_type),
                    rec.armor_valid,
                    json_opt_u32(rec.format_version),
                    json_str_array(&rec.issues)
                ));
            }

            let mut files_json = Vec::new();
            for f in &r.tracked_files {
                files_json.push(format!(
                    "{{\"path\": {}, \"ring\": {}, \"worktree_state\": {}, \"index_state\": {}, \"matches_active_master_key\": {}}}",
                    json_escape(&f.path),
                    json_escape(&f.ring),
                    json_escape(&f.worktree_state),
                    json_escape(&f.index_state),
                    json_opt_bool(f.matches_active_master_key)
                ));
            }

            rings_json.push(format!(
                "{{\"name\": {}, \"format_version\": {}, \"public_key\": {}, \"public_key_valid\": {}, \"local_master_key_present\": {}, \"local_master_key_valid\": {}, \"local_master_key_matches_pub\": {}, \"unlocked\": {}, \"locking_marker_present\": {}, \"recipients\": [{}], \"tracked_patterns\": {}, \"tracked_files\": [{}], \"issues\": {}}}",
                json_escape(&r.name),
                r.format_version,
                json_opt_str(&r.public_key),
                r.public_key_valid,
                r.local_master_key_present,
                r.local_master_key_valid,
                r.local_master_key_matches_pub,
                r.unlocked,
                r.locking_marker_present,
                recs_json.join(", "),
                json_str_array(&r.tracked_patterns),
                files_json.join(", "),
                json_str_array(&r.issues)
            ));
        }

        format!(
            "{{\n  \"format_version\": {},\n  \"format_source\": {},\n  \"supported\": {},\n  \"unsupported_fields\": {},\n  \"repository_root\": {},\n  \"git_dir\": {},\n  \"common_dir\": {},\n  \"is_bare\": {},\n  \"transaction_state\": {{\n    \"status\": {},\n    \"locking_files\": {},\n    \"journal_present\": {},\n    \"journal_entries\": {},\n    \"journal_valid\": {}\n  }},\n  \"rings\": [{}],\n  \"issues\": {},\n  \"recommended_actions\": {}\n}}\n",
            json_opt_u32(self.format_version),
            json_escape(self.format_source.as_str()),
            self.supported,
            json_str_array(&self.unsupported_fields),
            json_escape(&self.repository_root),
            json_escape(&self.git_dir),
            json_escape(&self.common_dir),
            self.is_bare,
            json_escape(&self.transaction_state.status),
            json_str_array(&self.transaction_state.locking_files),
            self.transaction_state.journal_present,
            self.transaction_state.journal_entries,
            self.transaction_state.journal_valid,
            rings_json.join(", "),
            json_str_array(&self.issues),
            json_str_array(&self.recommended_actions)
        )
    }
}
