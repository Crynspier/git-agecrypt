use std::fs;
use std::str::FromStr;

use anyhow::{Context, Result, anyhow};

use super::parser::{
    match_path_to_ring, parse_and_validate_repo_pub, parse_format_file_content,
    parse_gitattributes_rules, validate_wrapped_key_envelope,
};
use crate::crypto::{AGE_HEADER_MAGIC, is_age_ciphertext};
use crate::git::{GitRepo, validate_ring_name};

impl GitRepo {
    /// Reads a blob at `<commit>:<tree_path>` from the Git object database (works in bare repos).
    pub fn read_commit_tree_blob(
        &self,
        commit: &str,
        tree_path: &str,
        max_bytes: usize,
    ) -> Option<Vec<u8>> {
        let clean = tree_path.trim_start_matches('/').replace('\\', "/");
        self.read_blob_header(&format!("{commit}:{clean}"), max_bytes)
    }

    /// Inspects incoming ref updates (`<old_oid> <new_oid> <refname>`) read from stdin
    /// during a server-side `pre-receive` hook invocation.
    pub fn check_pre_receive(
        &self,
        report_only: bool,
        allow_untracked_secrets: bool,
    ) -> Result<()> {
        use std::io::{BufRead, IsTerminal};
        if std::io::stdin().is_terminal() {
            eprintln!(
                "git-agecrypt: 'check --pre-receive' reads '<old_oid> <new_oid> <refname>' lines from stdin."
            );
            return Ok(());
        }
        let stdin = std::io::stdin();
        let mut lines = Vec::new();
        for line in stdin.lock().lines() {
            let l = line?;
            let trimmed = l.trim().to_string();
            if !trimmed.is_empty() {
                lines.push(trimmed);
            }
        }
        self.check_pre_receive_lines(&lines, report_only, allow_untracked_secrets)
    }

    /// Inspects a list of `<old_oid> <new_oid> <refname>` pre-receive update lines.
    pub fn check_pre_receive_lines(
        &self,
        lines: &[String],
        report_only: bool,
        allow_untracked_secrets: bool,
    ) -> Result<()> {
        if lines.is_empty() {
            return Ok(());
        }

        let zero_sha = "0000000000000000000000000000000000000000";
        let mut violations: Vec<String> = Vec::new();
        let mut inspected_commits = std::collections::HashSet::new();

        for line in lines {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 3 {
                violations.push(format!("Malformed pre-receive input line: '{line}'"));
                continue;
            }
            let old_oid = parts[0];
            let new_oid = parts[1];
            let refname = parts[2];

            // Branch/tag deletion: no new commits or trees to inspect
            if new_oid.starts_with(zero_sha) || new_oid.chars().all(|c| c == '0') {
                continue;
            }

            let Some(new_commit) = crate::git::peel_to_commit(&self.root, new_oid) else {
                // Non-commit ref (e.g. tag pointing directly to a blob/tree): skip if not a commit
                continue;
            };

            let commits = if old_oid.starts_with(zero_sha) || old_oid.chars().all(|c| c == '0') {
                // New branch or initial push: find commits not reachable from existing refs
                let out = crate::git::git_cmd_with_path(&self.root)
                    .args(["rev-list", &new_commit, "--not", "--all"])
                    .output();
                match out {
                    Ok(o) if o.status.success() && !o.stdout.is_empty() => {
                        let mut list: Vec<String> = String::from_utf8_lossy(&o.stdout)
                            .lines()
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                        if !list.contains(&new_commit) {
                            list.push(new_commit.clone());
                        }
                        list
                    }
                    _ => {
                        let out2 = crate::git::git_cmd_with_path(&self.root)
                            .args(["rev-list", &new_commit])
                            .output();
                        match out2 {
                            Ok(o2) if o2.status.success() => {
                                let mut list: Vec<String> = String::from_utf8_lossy(&o2.stdout)
                                    .lines()
                                    .map(|s| s.trim().to_string())
                                    .filter(|s| !s.is_empty())
                                    .collect();
                                if !list.contains(&new_commit) {
                                    list.push(new_commit.clone());
                                }
                                list
                            }
                            Ok(o2) => {
                                violations.push(format!(
                                    "[{refname}] Inspection failed: git rev-list {new_commit} failed: {}",
                                    String::from_utf8_lossy(&o2.stderr).trim()
                                ));
                                continue;
                            }
                            Err(e) => {
                                violations.push(format!(
                                    "[{refname}] Inspection failed: failed to execute git rev-list for {new_commit}: {e}"
                                ));
                                continue;
                            }
                        }
                    }
                }
            } else {
                let old_commit = crate::git::peel_to_commit(&self.root, old_oid)
                    .unwrap_or_else(|| old_oid.to_string());
                let range = format!("{old_commit}..{new_commit}");
                let out = crate::git::git_cmd_with_path(&self.root)
                    .args(["rev-list", &range])
                    .output();
                match out {
                    Ok(o) if o.status.success() => {
                        let mut list: Vec<String> = String::from_utf8_lossy(&o.stdout)
                            .lines()
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                        if !list.contains(&new_commit) {
                            list.push(new_commit.clone());
                        }
                        list
                    }
                    Ok(o) => {
                        violations.push(format!(
                            "[{refname}] Inspection failed: git rev-list {range} failed: {}",
                            String::from_utf8_lossy(&o.stderr).trim()
                        ));
                        continue;
                    }
                    Err(e) => {
                        violations.push(format!(
                            "[{refname}] Inspection failed: failed to execute git rev-list for {range}: {e}"
                        ));
                        continue;
                    }
                }
            };

            for commit in &commits {
                if inspected_commits.insert(commit.clone()) {
                    self.inspect_commit_for_enforcement(
                        commit,
                        refname,
                        allow_untracked_secrets,
                        &mut violations,
                    );
                }
            }

            // Always inspect full target tip tree of `new_commit` to verify metadata consistency
            // and ensure no unencrypted secret exists in the tip tree.
            self.inspect_tip_tree_for_enforcement(
                &new_commit,
                refname,
                allow_untracked_secrets,
                &mut violations,
            );
        }

        self.finalize_enforcement_result(&violations, report_only)
    }

    /// Inspects a commit or commit range (e.g., `HEAD` or `origin/main..HEAD`) for CI enforcement.
    pub fn check_commit_range(
        &self,
        range_spec: &str,
        report_only: bool,
        allow_untracked_secrets: bool,
    ) -> Result<()> {
        let mut violations = Vec::new();
        let commits: Vec<String> = if range_spec.contains("..") {
            let out = crate::git::git_cmd_with_path(&self.root)
                .args(["rev-list", range_spec])
                .output()
                .with_context(|| format!("Failed to resolve commit range '{range_spec}'"))?;
            if !out.status.success() {
                return Err(anyhow!(
                    "Invalid commit range '{}': {}",
                    range_spec,
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        } else {
            let commit = crate::git::peel_to_commit(&self.root, range_spec)
                .ok_or_else(|| anyhow!("Cannot resolve commit '{range_spec}'"))?;
            vec![commit]
        };

        for commit in &commits {
            self.inspect_commit_for_enforcement(
                commit,
                range_spec,
                allow_untracked_secrets,
                &mut violations,
            );
        }

        if let Some(tip) = commits.first() {
            self.inspect_tip_tree_for_enforcement(
                tip,
                range_spec,
                allow_untracked_secrets,
                &mut violations,
            );
        }

        self.finalize_enforcement_result(&violations, report_only)
    }

    fn finalize_enforcement_result(&self, violations: &[String], report_only: bool) -> Result<()> {
        if violations.is_empty() {
            return Ok(());
        }

        eprintln!();
        eprintln!(
            "================================================================================"
        );
        if report_only {
            eprintln!(
                "  git-agecrypt POLICY AUDIT REPORT (REPORT-ONLY MODE - {} VIOLATION(S))",
                violations.len()
            );
        } else {
            eprintln!(
                "  CRITICAL SECURITY ALERT: git-agecrypt POLICY ENFORCEMENT FAILED ({} VIOLATION(S))",
                violations.len()
            );
        }
        eprintln!(
            "================================================================================"
        );
        for v in violations {
            eprintln!("  - {v}");
        }
        eprintln!(
            "================================================================================"
        );

        if report_only {
            eprintln!(
                "git-agecrypt check [REPORT-ONLY]: {} violation(s) logged without blocking.",
                violations.len()
            );
            Ok(())
        } else {
            Err(anyhow!(
                "git-agecrypt policy enforcement rejected {} violation(s)",
                violations.len()
            ))
        }
    }

    pub(crate) fn load_commit_rules(
        &self,
        commit: &str,
        ref_label: &str,
        violations: &mut Vec<String>,
    ) -> Vec<(String, String)> {
        let mut rules = Vec::new();
        let tree_out = crate::git::git_cmd_with_path(&self.root)
            .args(["ls-tree", "-r", "-z", commit])
            .output();
        match tree_out {
            Ok(to) if to.status.success() => {
                for slice in to.stdout.split(|&b| b == 0) {
                    if slice.is_empty() {
                        continue;
                    }
                    let line_str = String::from_utf8_lossy(slice);
                    if let Some((meta, path)) = line_str.split_once('\t') {
                        let parts: Vec<&str> = meta.split_whitespace().collect();
                        let norm = path.replace('\\', "/");
                        if parts.len() >= 3
                            && parts[1] == "blob"
                            && (norm == ".gitattributes" || norm.ends_with("/.gitattributes"))
                        {
                            if let Some(attr_bytes) = self.read_blob_header(parts[2], 256 * 1024) {
                                let attr_str = String::from_utf8_lossy(&attr_bytes);
                                let dir_prefix = norm
                                    .strip_suffix(".gitattributes")
                                    .unwrap_or("")
                                    .trim_end_matches('/');
                                match parse_gitattributes_rules(&attr_str) {
                                    Ok(parsed) => {
                                        for (pat, ring) in parsed {
                                            let scoped_pat = if dir_prefix.is_empty() {
                                                pat
                                            } else {
                                                format!(
                                                    "{dir_prefix}/{}",
                                                    pat.trim_start_matches('/')
                                                )
                                            };
                                            rules.push((scoped_pat, ring));
                                        }
                                    }
                                    Err(e) => {
                                        violations.push(format!(
                                            "[{ref_label} @ {commit}] Invalid {norm} agecrypt rule: {e}"
                                        ));
                                    }
                                }
                            } else {
                                violations.push(format!(
                                    "[{ref_label} @ {commit}] Inspection failed: unreadable .gitattributes blob: {norm}"
                                ));
                            }
                        }
                    }
                }
            }
            Ok(to) => {
                violations.push(format!(
                    "[{ref_label} @ {commit}] Inspection failed: git ls-tree exited with error: {}",
                    String::from_utf8_lossy(&to.stderr).trim()
                ));
            }
            Err(e) => {
                violations.push(format!(
                    "[{ref_label} @ {commit}] Inspection failed: failed to execute git ls-tree: {e}"
                ));
            }
        }
        if rules.is_empty()
            && !self.is_bare()
            && self.root.join(".gitattributes").exists()
            && let Ok(attr_str) = fs::read_to_string(self.root.join(".gitattributes"))
            && let Ok(parsed) = parse_gitattributes_rules(&attr_str)
        {
            rules.extend(parsed);
        }
        rules
    }

    fn inspect_commit_for_enforcement(
        &self,
        commit: &str,
        ref_label: &str,
        allow_untracked_secrets: bool,
        violations: &mut Vec<String>,
    ) {
        let rules = self.load_commit_rules(commit, ref_label, violations);
        let zero_sha = "0000000000000000000000000000000000000000";

        let diff_out = crate::git::git_cmd_with_path(&self.root)
            .args([
                "diff-tree",
                "--root",
                "--no-commit-id",
                "-r",
                "--raw",
                "-z",
                commit,
            ])
            .output();

        let out = match diff_out {
            Ok(o) if o.status.success() => o,
            Ok(o) => {
                violations.push(format!(
                    "[{ref_label} @ {commit}] Inspection failed: git diff-tree exited with error: {}",
                    String::from_utf8_lossy(&o.stderr).trim()
                ));
                return;
            }
            Err(e) => {
                violations.push(format!(
                    "[{ref_label} @ {commit}] Inspection failed: failed to execute git diff-tree: {e}"
                ));
                return;
            }
        };

        let slices: Vec<&[u8]> = out
            .stdout
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .collect();
        let mut idx = 0;
        while idx < slices.len() {
            let meta_str = String::from_utf8_lossy(slices[idx]);
            if !meta_str.starts_with(':') {
                idx += 1;
                continue;
            }
            let meta_parts: Vec<&str> = meta_str.split_whitespace().collect();
            if meta_parts.len() < 5 {
                idx += 1;
                continue;
            }
            let new_mode = meta_parts[1];
            let new_sha = meta_parts[3];
            let status = meta_parts[4];

            let is_rename = status.starts_with('R') || status.starts_with('C');
            let (old_path_opt, path_str) = if is_rename {
                if idx + 2 < slices.len() {
                    let old_p = String::from_utf8_lossy(slices[idx + 1]).to_string();
                    let new_p = String::from_utf8_lossy(slices[idx + 2]).to_string();
                    idx += 3;
                    (Some(old_p), new_p)
                } else {
                    idx += 1;
                    continue;
                }
            } else if idx + 1 < slices.len() {
                let p = String::from_utf8_lossy(slices[idx + 1]).to_string();
                idx += 2;
                (None, p)
            } else {
                idx += 1;
                continue;
            };

            if status.starts_with('D')
                || new_mode == "000000"
                || new_sha.starts_with(zero_sha)
                || new_sha.chars().all(|c| c == '0')
            {
                continue;
            }
            if new_mode == "120000" || new_mode == "160000" {
                continue;
            }

            let norm_path = path_str.replace('\\', "/");

            if !crate::git::is_shell_safe_repo_path(&norm_path) {
                violations.push(format!(
                    "[{ref_label} @ {commit}] Unsafe filename '{norm_path}' for Git driver shell expansion"
                ));
            }

            if let Some(old_p) = old_path_opt {
                let norm_old = old_p.replace('\\', "/");
                if match_path_to_ring(&norm_old, &rules).is_some()
                    && match_path_to_ring(&norm_path, &rules).is_none()
                {
                    violations.push(format!(
                        "[{ref_label} @ {commit}] Protected secret '{norm_old}' renamed to unprotected path '{norm_path}'"
                    ));
                }
            }

            if let Some(_ring) = match_path_to_ring(&norm_path, &rules) {
                if let Some(header) = self.read_blob_header(new_sha, 64 * 1024) {
                    let prefix_len = std::cmp::min(header.len(), AGE_HEADER_MAGIC.len());
                    if !is_age_ciphertext(&header[..prefix_len]) {
                        violations.push(format!(
                            "[{ref_label} @ {commit}] Plaintext secret committed to protected path '{norm_path}'"
                        ));
                    } else if let Err(e) = age::Decryptor::new(&header[..]) {
                        violations.push(format!(
                            "[{ref_label} @ {commit}] Malformed or corrupted age ciphertext header in '{norm_path}': {e}"
                        ));
                    }
                } else {
                    violations.push(format!(
                        "[{ref_label} @ {commit}] Empty or unreadable blob on protected secret path '{norm_path}'"
                    ));
                }
            } else if !allow_untracked_secrets
                && !norm_path.starts_with(".git-agecrypt/")
                && norm_path != ".gitattributes"
                && let Some(header) = self.read_blob_header(new_sha, 64 * 1024)
            {
                let prefix_len = std::cmp::min(header.len(), AGE_HEADER_MAGIC.len());
                if !is_age_ciphertext(&header[..prefix_len]) {
                    if Self::is_candidate_secret_filename(&norm_path) {
                        violations.push(format!(
                            "[{ref_label} @ {commit}] Untracked plaintext secret filename '{norm_path}' not covered by .gitattributes"
                        ));
                    } else if Self::contains_secret_content_markers(&header) {
                        violations.push(format!(
                            "[{ref_label} @ {commit}] Untracked file '{norm_path}' contains plaintext private key or credential marker"
                        ));
                    }
                }
            }
        }
    }

    fn inspect_tip_tree_for_enforcement(
        &self,
        tip_commit: &str,
        ref_label: &str,
        allow_untracked_secrets: bool,
        violations: &mut Vec<String>,
    ) {
        let rules = self.load_commit_rules(tip_commit, ref_label, violations);

        // Validate .git-agecrypt/format if present in tip tree
        if let Some(fmt_bytes) =
            self.read_commit_tree_blob(tip_commit, ".git-agecrypt/format", 4096)
        {
            let fmt_str = String::from_utf8_lossy(&fmt_bytes);
            if let Err(e) = parse_format_file_content(&fmt_str) {
                violations.push(format!(
                    "[{ref_label} @ {tip_commit}] Invalid .git-agecrypt/format: {e}"
                ));
            }
        }

        // List all blobs in tip commit tree
        let tree_out = crate::git::git_cmd_with_path(&self.root)
            .args(["ls-tree", "-r", "-z", tip_commit])
            .output();
        let to = match tree_out {
            Ok(o) if o.status.success() => o,
            Ok(o) => {
                violations.push(format!(
                    "[{ref_label} @ {tip_commit}] Inspection failed: git ls-tree exited with error: {}",
                    String::from_utf8_lossy(&o.stderr).trim()
                ));
                return;
            }
            Err(e) => {
                violations.push(format!(
                    "[{ref_label} @ {tip_commit}] Inspection failed: failed to execute git ls-tree: {e}"
                ));
                return;
            }
        };

        let mut tree_blobs: Vec<(String, String, String)> = Vec::new();
        for slice in to.stdout.split(|&b| b == 0) {
            if slice.is_empty() {
                continue;
            }
            let line_str = String::from_utf8_lossy(slice);
            if let Some((meta, path)) = line_str.split_once('\t') {
                let parts: Vec<&str> = meta.split_whitespace().collect();
                if parts.len() >= 3 && parts[1] == "blob" {
                    tree_blobs.push((
                        parts[0].to_string(),
                        parts[2].to_string(),
                        path.replace('\\', "/"),
                    ));
                }
            }
        }

        // Validate .git-agecrypt metadata blobs in tip tree
        let mut rings_with_pub = std::collections::HashSet::new();
        let mut ring_pub_keys: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        let mut rings_with_keys: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();

        for (_mode, sha, path) in &tree_blobs {
            if path == ".git-agecrypt/repo.pub" {
                if let Some(bytes) = self.read_blob_header(sha, 16 * 1024) {
                    let content = String::from_utf8_lossy(&bytes);
                    match parse_and_validate_repo_pub(&content) {
                        Ok((pk, _)) => {
                            rings_with_pub.insert("default".to_string());
                            ring_pub_keys.insert("default".to_string(), pk);
                        }
                        Err(e) => violations.push(format!(
                            "[{ref_label} @ {tip_commit}] Invalid .git-agecrypt/repo.pub: {e}"
                        )),
                    }
                }
            } else if let Some(rest) = path.strip_prefix(".git-agecrypt/keys/") {
                if rest.ends_with(".age")
                    && !rest.contains('/')
                    && let Some(bytes) = self.read_blob_header(sha, 64 * 1024)
                {
                    let content = String::from_utf8_lossy(&bytes);
                    match validate_wrapped_key_envelope(&content) {
                        Ok(_) => {
                            *rings_with_keys.entry("default".to_string()).or_insert(0) += 1;
                        }
                        Err(e) => violations.push(format!(
                            "[{ref_label} @ {tip_commit}] Invalid recipient envelope '{path}': {e}"
                        )),
                    }
                }
            } else if let Some(rest) = path.strip_prefix(".git-agecrypt/rings/") {
                let parts: Vec<&str> = rest.split('/').collect();
                if let Some(ring_name) = parts.first() {
                    if let Err(e) = validate_ring_name(ring_name) {
                        violations.push(format!(
                            "[{ref_label} @ {tip_commit}] Invalid ring directory name '{ring_name}': {e}"
                        ));
                    } else if parts.len() == 2 && parts[1] == "repo.pub" {
                        if let Some(bytes) = self.read_blob_header(sha, 16 * 1024) {
                            let content = String::from_utf8_lossy(&bytes);
                            match parse_and_validate_repo_pub(&content) {
                                Ok((pk, _)) => {
                                    rings_with_pub.insert((*ring_name).to_string());
                                    ring_pub_keys.insert((*ring_name).to_string(), pk);
                                }
                                Err(e) => violations.push(format!(
                                    "[{ref_label} @ {tip_commit}] Invalid '{path}': {e}"
                                )),
                            }
                        }
                    } else if parts.len() == 2 && parts[1] == "format" {
                        if let Some(bytes) = self.read_blob_header(sha, 4096) {
                            let content = String::from_utf8_lossy(&bytes);
                            if let Err(e) = parse_format_file_content(&content) {
                                violations.push(format!(
                                    "[{ref_label} @ {tip_commit}] Invalid '{path}': {e}"
                                ));
                            }
                        }
                    } else if parts.len() == 3
                        && parts[1] == "keys"
                        && parts[2].ends_with(".age")
                        && let Some(bytes) = self.read_blob_header(sha, 64 * 1024)
                    {
                        let content = String::from_utf8_lossy(&bytes);
                        match validate_wrapped_key_envelope(&content) {
                            Ok(_) => {
                                *rings_with_keys
                                    .entry((*ring_name).to_string())
                                    .or_insert(0) += 1;
                            }
                            Err(e) => violations.push(format!(
                                "[{ref_label} @ {tip_commit}] Invalid recipient envelope '{path}': {e}"
                            )),
                        }
                    }
                }
            }
        }

        // Verify all blobs in tip tree against rules
        let mut used_rings = std::collections::HashSet::new();
        for (mode, sha, norm_path) in &tree_blobs {
            if mode == "120000" || mode == "160000" {
                continue;
            }
            if let Some(ring) = match_path_to_ring(norm_path, &rules) {
                used_rings.insert(ring.clone());
                if let Some(header) = self.read_blob_header(sha, 64 * 1024) {
                    let prefix_len = std::cmp::min(header.len(), AGE_HEADER_MAGIC.len());
                    if !is_age_ciphertext(&header[..prefix_len]) {
                        let msg = format!(
                            "[{ref_label} @ {tip_commit}] Plaintext secret committed to protected path '{norm_path}'"
                        );
                        if !violations.contains(&msg) {
                            violations.push(msg);
                        }
                    } else {
                        match age::Decryptor::new(&header[..]) {
                            Ok(decryptor) => {
                                // When a local master key is present and matches the tip commit's
                                // repo.pub for this ring, also verify that the tip blob decrypts
                                // with that active master key (rejecting historical/revoked or
                                // foreign key ciphertext).
                                let ring_opt = if ring == "default" {
                                    None
                                } else {
                                    Some(ring.as_str())
                                };
                                if let Some(exp_pub) = ring_pub_keys.get(&ring)
                                    && let Ok(Some(local_key)) =
                                        self.read_local_master_key_for_ring(ring_opt)
                                    && let Ok(active_id) =
                                        age::x25519::Identity::from_str(&local_key)
                                    && &active_id.to_public().to_string() == exp_pub
                                    && let Err(age::DecryptError::NoMatchingKeys) = decryptor
                                        .decrypt(std::iter::once(&active_id as &dyn age::Identity))
                                {
                                    let msg = format!(
                                        "[{ref_label} @ {tip_commit}] Protected secret '{norm_path}' in ring '{ring}' is encrypted under a historical or foreign key"
                                    );
                                    if !violations.contains(&msg) {
                                        violations.push(msg);
                                    }
                                }
                            }
                            Err(e) => {
                                let msg = format!(
                                    "[{ref_label} @ {tip_commit}] Malformed or corrupted age ciphertext header in '{norm_path}': {e}"
                                );
                                if !violations.contains(&msg) {
                                    violations.push(msg);
                                }
                            }
                        }
                    }
                }
            } else if !allow_untracked_secrets
                && !norm_path.starts_with(".git-agecrypt/")
                && norm_path != ".gitattributes"
                && let Some(header) = self.read_blob_header(sha, 64 * 1024)
            {
                let prefix_len = std::cmp::min(header.len(), AGE_HEADER_MAGIC.len());
                if !is_age_ciphertext(&header[..prefix_len])
                    && (Self::is_candidate_secret_filename(norm_path)
                        || Self::contains_secret_content_markers(&header))
                {
                    let msg = format!(
                        "[{ref_label} @ {tip_commit}] Untracked plaintext secret '{norm_path}' in tip tree"
                    );
                    if !violations.contains(&msg) {
                        violations.push(msg);
                    }
                }
            }
        }

        // Ensure every ring that has protected secret files in the tree also has valid repo.pub and >=1 recipient
        for ring in used_rings {
            if !rings_with_pub.contains(&ring) {
                violations.push(format!(
                    "[{ref_label} @ {tip_commit}] Ring '{ring}' protects tracked secrets in .gitattributes but is missing a valid repo.pub"
                ));
            }
            if rings_with_keys.get(&ring).copied().unwrap_or(0) == 0 {
                violations.push(format!(
                    "[{ref_label} @ {tip_commit}] Ring '{ring}' protects tracked secrets in .gitattributes but has no valid recipient envelopes in keys/*.age"
                ));
            }
        }
    }
}
