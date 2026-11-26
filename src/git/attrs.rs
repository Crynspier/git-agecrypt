#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::process::Stdio;

use anyhow::{Result, anyhow};
use glob::Pattern;

use super::GitRepo;
use super::worktree::git_cmd_with_path;

/// Validates that a ring name conforms to strict security grammar:
/// - Must match ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$
/// - Length must be between 1 and 64 characters
/// - First character must be ASCII alphanumeric
/// - Subsequent characters may only be ASCII alphanumeric, '_', '.', or '-'
/// - Cannot equal "default", ".", or ".."
/// - Cannot match Windows reserved device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9)
pub fn validate_ring_name(ring: &str) -> Result<()> {
    if ring.is_empty() {
        return Err(anyhow!("Ring name cannot be empty"));
    }
    if ring.len() > 64 {
        return Err(anyhow!(
            "Ring name '{}' exceeds maximum allowed length of 64 characters",
            ring
        ));
    }
    if ring == "default" {
        return Err(anyhow!(
            "Ring name cannot be 'default' (the default ring is represented by omitting --ring)"
        ));
    }
    if ring == "." || ring == ".." {
        return Err(anyhow!("Ring name cannot be '.' or '..'"));
    }

    let first = ring.chars().next().unwrap();
    if !first.is_ascii_alphanumeric() {
        return Err(anyhow!(
            "Ring name '{}' must start with an alphanumeric character [a-zA-Z0-9]",
            ring
        ));
    }

    for c in ring.chars() {
        if !c.is_ascii_alphanumeric() && c != '_' && c != '.' && c != '-' {
            return Err(anyhow!(
                "Ring name '{}' contains invalid character '{}'. Only ASCII alphanumeric, '_', '.', and '-' are allowed",
                ring,
                c
            ));
        }
    }

    // Windows reserved device names check (case-insensitive)
    let stem = ring.split('.').next().unwrap_or(ring).to_ascii_uppercase();
    const RESERVED_NAMES: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if RESERVED_NAMES.contains(&stem.as_str()) {
        return Err(anyhow!(
            "Ring name '{}' matches reserved system device name '{}'",
            ring,
            stem
        ));
    }

    Ok(())
}

/// Returns true if a repository-relative path is safe to embed in Git filter/merge driver
/// command strings. Git expands `%f` / `%O` / `%A` / `%B` / `%P` in driver commands *through
/// the shell* without quoting, so characters such as `"`, backtick, `$`, or `\` in a tracked
/// filename would allow shell command injection in every clone of the repository (C2).
/// Control characters are rejected as well because NUL would panic `std::process::Command`
/// and newlines can corrupt `.gitattributes`.
pub fn is_shell_safe_repo_path(path: &str) -> bool {
    !path
        .bytes()
        .any(|b| matches!(b, b'"' | b'`' | b'$' | b'\\' | 0x00..=0x1f | 0x7f))
}

impl GitRepo {
    /// Reads patterns configured for agecrypt from `.gitattributes` and validates attributes.
    pub fn get_tracked_patterns(&self) -> Result<Vec<String>> {
        self.get_tracked_patterns_for_ring(None)
    }

    /// Reads patterns configured for any agecrypt ring from `.gitattributes`.
    pub fn get_tracked_patterns_all_rings(&self) -> Result<Vec<String>> {
        let gitattributes_path = self.root.join(".gitattributes");
        if !gitattributes_path.exists() {
            return Ok(Vec::new());
        }
        let content = fs::read_to_string(&gitattributes_path)?;
        let mut patterns = Vec::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.contains("filter=agecrypt") {
                let parts: Vec<&str> = trimmed.split_whitespace().collect();
                if let Some(pat) = parts.first() {
                    patterns.push(pat.to_string());
                }
            }
        }
        Ok(patterns)
    }

    /// Reads patterns configured for agecrypt (or a specific ring) from `.gitattributes`.
    pub fn get_tracked_patterns_for_ring(&self, ring: Option<&str>) -> Result<Vec<String>> {
        let gitattributes_path = self.root.join(".gitattributes");
        if !gitattributes_path.exists() {
            return Ok(Vec::new());
        }

        let is_default = matches!(ring, None | Some("default") | Some(""));
        let target_ring = if is_default { "default" } else { ring.unwrap() };

        let content = fs::read_to_string(&gitattributes_path)?;
        let mut patterns = Vec::new();

        if let Ok(rules) = crate::format::parse_gitattributes_rules(&content) {
            for (pat, r) in rules {
                if r == target_ring {
                    patterns.push(pat);
                }
            }
        }

        // Warnings for driver collisions or missing binary flags
        let filter_needle = if is_default {
            "filter=agecrypt".to_string()
        } else {
            format!("filter=agecrypt-{}", ring.unwrap())
        };
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.contains(&filter_needle) {
                if trimmed.contains("filter=lfs") {
                    eprintln!(
                        "git-agecrypt [WARNING]: Rule in .gitattributes specifies both '{filter_needle}' and 'filter=lfs'. \
                         Git does not support filter chaining; one driver will silently override the other!"
                    );
                }
                if !trimmed.contains("-text") && !trimmed.contains("binary") {
                    eprintln!(
                        "git-agecrypt [WARNING]: Rule in .gitattributes does not specify '-text'. \
                         Add '-text' to ensure Git never corrupts binary Age ciphertexts with Windows CRLF conversion."
                    );
                }
            }
        }

        Ok(patterns)
    }

    /// Checks if a file path matches any tracked agecrypt pattern.
    pub fn matches_tracked_pattern(&self, file_path: &str, patterns: &[String]) -> bool {
        let normalized = file_path.replace('\\', "/");
        for pat in patterns {
            if let Ok(matcher) = Pattern::new(pat) {
                if matcher.matches(&normalized) {
                    return true;
                }
                // Handle patterns like "secrets/**" matching "secrets/sub/file.env"
                if pat.ends_with("/**") {
                    let prefix = pat.trim_end_matches("/**");
                    if prefix.is_empty()
                        || normalized == prefix
                        || normalized.starts_with(&format!("{prefix}/"))
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Batch-queries Git's `filter` attribute for many paths in a single `git check-attr --stdin -z`
    /// subprocess instead of spawning one process per file (eliminates O(N) subprocess overhead).
    pub fn get_file_filters_batch(
        &self,
        paths: &[String],
    ) -> std::collections::HashMap<String, String> {
        let mut results = std::collections::HashMap::new();
        if paths.is_empty() {
            return results;
        }

        let normalized_paths: Vec<String> = paths
            .iter()
            .map(|p| p.trim_matches('"').trim_matches('\'').replace('\\', "/"))
            .collect();

        let mut child = match git_cmd_with_path(&self.root)
            .args(["check-attr", "--stdin", "-z", "filter"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => return results,
        };

        // Write stdin on a scoped thread so large path lists never deadlock against stdout pipe buffering.
        let stdin_opt = child.stdin.take();
        let output_res = std::thread::scope(|s| {
            let writer_handle = s.spawn(move || {
                if let Some(mut stdin) = stdin_opt {
                    let mut buf = Vec::with_capacity(normalized_paths.len() * 32);
                    for p in &normalized_paths {
                        buf.extend_from_slice(p.as_bytes());
                        buf.push(0);
                    }
                    let _ = stdin.write_all(&buf);
                }
            });
            let out = child.wait_with_output();
            let _ = writer_handle.join();
            out
        });

        if let Ok(output) = output_res
            && output.status.success()
        {
            // Output format with `-z`: <path>\0<attribute>\0<value>\0 repeated
            let mut fields = output.stdout.split(|&b| b == 0);
            while let (Some(path_bytes), Some(_attr_bytes), Some(val_bytes)) =
                (fields.next(), fields.next(), fields.next())
            {
                if path_bytes.is_empty() {
                    continue;
                }
                let path = String::from_utf8_lossy(path_bytes).replace('\\', "/");
                let val = String::from_utf8_lossy(val_bytes).trim().to_string();
                if val != "unspecified" && val != "unset" {
                    results.insert(path, val);
                }
            }
        }
        results
    }

    /// Batch version of `is_file_tracked`: returns only paths governed by any `agecrypt` ring filter.
    pub fn filter_tracked_paths(&self, paths: &[String]) -> Vec<String> {
        if paths.is_empty() {
            return Vec::new();
        }
        let filters = self.get_file_filters_batch(paths);
        let fallback_patterns = self.get_tracked_patterns().unwrap_or_default();
        paths
            .iter()
            .filter(|p| {
                let norm = p.trim_matches('"').trim_matches('\'').replace('\\', "/");
                if let Some(actual) = filters.get(&norm) {
                    if actual == "agecrypt" {
                        return true;
                    }
                    if let Some(ring_suffix) = actual.strip_prefix("agecrypt-")
                        && !ring_suffix.is_empty()
                        && validate_ring_name(ring_suffix).is_ok()
                    {
                        return true;
                    }
                }
                self.matches_tracked_pattern(&norm, &fallback_patterns)
            })
            .cloned()
            .collect()
    }

    /// Batch version of `is_file_tracked_for_ring`: returns only paths governed by the specified ring.
    pub fn filter_tracked_paths_for_ring(
        &self,
        paths: &[String],
        ring: Option<&str>,
    ) -> Vec<String> {
        if paths.is_empty() {
            return Vec::new();
        }
        let is_default = matches!(ring, None | Some("default") | Some(""));
        let expected_filter = if is_default {
            "agecrypt".to_string()
        } else {
            let r = ring.unwrap();
            if validate_ring_name(r).is_err() {
                return Vec::new();
            }
            format!("agecrypt-{r}")
        };

        let filters = self.get_file_filters_batch(paths);
        let fallback_patterns = self.get_tracked_patterns_for_ring(ring).unwrap_or_default();

        paths
            .iter()
            .filter(|p| {
                let norm = p.trim_matches('"').trim_matches('\'').replace('\\', "/");
                if let Some(actual) = filters.get(&norm) {
                    if actual == &expected_filter {
                        return true;
                    }
                    if actual == "agecrypt" || actual.starts_with("agecrypt-") {
                        return false;
                    }
                }
                self.matches_tracked_pattern(&norm, &fallback_patterns)
            })
            .cloned()
            .collect()
    }

    /// Gets the filter attribute value configured for `file_path`.
    pub fn get_file_filter(&self, file_path: &str) -> Option<String> {
        let clean = file_path.trim_matches('"').trim_matches('\'');
        let normalized = clean.replace('\\', "/");
        let output = git_cmd_with_path(&self.root)
            .args(["check-attr", "filter", "--", &normalized])
            .output()
            .ok()?;
        if output.status.success() {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                if let Some((_, val)) = line.split_once(": filter: ") {
                    let v = val.trim();
                    if v != "unspecified" && v != "unset" {
                        return Some(v.to_string());
                    }
                }
            }
        }
        None
    }

    /// Checks whether Git assigns the `agecrypt` filter (default or any ring) to a file path.
    pub fn is_file_tracked(&self, file_path: &str) -> bool {
        if let Some(actual) = self.get_file_filter(file_path) {
            if actual == "agecrypt" {
                return true;
            }
            if let Some(ring_suffix) = actual.strip_prefix("agecrypt-")
                && !ring_suffix.is_empty()
                && validate_ring_name(ring_suffix).is_ok()
            {
                return true;
            }
        }
        // Fallback: check default ring patterns
        if let Ok(patterns) = self.get_tracked_patterns() {
            let normalized = file_path.replace('\\', "/");
            if self.matches_tracked_pattern(&normalized, &patterns) {
                return true;
            }
        }
        false
    }

    /// Checks whether Git assigns the `agecrypt` (or ring-specific) filter to a file path.
    pub fn is_file_tracked_for_ring(&self, file_path: &str, ring: Option<&str>) -> bool {
        let is_default = matches!(ring, None | Some("default") | Some(""));
        let expected_filter = if is_default {
            "agecrypt".to_string()
        } else {
            let r = ring.unwrap();
            if validate_ring_name(r).is_err() {
                return false;
            }
            format!("agecrypt-{r}")
        };

        if let Some(actual) = self.get_file_filter(file_path) {
            if actual == expected_filter {
                return true;
            }
            if actual == "agecrypt" || actual.starts_with("agecrypt-") {
                return false;
            }
        }

        // Fallback: check root .gitattributes patterns
        if let Ok(patterns) = self.get_tracked_patterns_for_ring(ring) {
            let normalized = file_path.replace('\\', "/");
            return self.matches_tracked_pattern(&normalized, &patterns);
        }
        false
    }
}
