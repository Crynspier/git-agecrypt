use std::fs;
use std::str::FromStr;

use anyhow::{Context, Result, anyhow};

use super::FORMAT_VERSION;
use crate::crypto;
use crate::git::{GitRepo, ensure_not_symlink_or_reparse, validate_ring_name};

/// Parses an explicit `.git-agecrypt/format` file content.
/// Accepts `"1"` or `"format-version: 1"` (with optional `#` comments and whitespace).
pub fn parse_format_file_content(content: &str) -> Result<u32> {
    let mut found_version: Option<u32> = None;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let val_str = if let Some(rest) = line.strip_prefix("format-version:") {
            rest.trim()
        } else {
            line
        };
        if found_version.is_some() {
            return Err(anyhow!(
                "Malformed format version file: multiple version directives found"
            ));
        }
        let v = val_str.parse::<u32>().map_err(|_| {
            anyhow!(
                "Malformed format version '{}': expected integer format version (supported: {})",
                line,
                FORMAT_VERSION
            )
        })?;
        found_version = Some(v);
    }

    let version =
        found_version.ok_or_else(|| anyhow!("Malformed format version file: file is empty"))?;
    if version != FORMAT_VERSION {
        return Err(anyhow!(
            "Unsupported git-agecrypt repository format version {} (this binary supports format version {}). Please upgrade git-agecrypt.",
            version,
            FORMAT_VERSION
        ));
    }
    Ok(version)
}

/// Parses and validates `repo.pub` content.
/// Returns `(recipient_string, optional_format_version)`.
pub fn parse_and_validate_repo_pub(content: &str) -> Result<(String, Option<u32>)> {
    let mut recipient_line: Option<String> = None;
    let mut format_version: Option<u32> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(comment) = line.strip_prefix('#') {
            let comment_trimmed = comment.trim();
            if let Some(ver_str) = comment_trimmed.strip_prefix("format-version:") {
                let v = ver_str.trim().parse::<u32>().map_err(|_| {
                    anyhow!(
                        "Malformed '# format-version:' header in repo.pub: '{}'",
                        ver_str.trim()
                    )
                })?;
                if v != FORMAT_VERSION {
                    return Err(anyhow!(
                        "Unsupported repo.pub format version {} (supported: {})",
                        v,
                        FORMAT_VERSION
                    ));
                }
                format_version = Some(v);
            }
            continue;
        }

        if recipient_line.is_some() {
            return Err(anyhow!(
                "Malformed repo.pub: multiple recipient lines found (expected a single native age recipient)"
            ));
        }
        if !line.starts_with("age1") {
            return Err(anyhow!(
                "Malformed repo.pub: expected an age recipient key, found '{}'",
                line
            ));
        }
        if line.starts_with("age1pq1") {
            age::pq::Recipient::from_str(line)
                .map_err(|e| anyhow!("Invalid hybrid age recipient in repo.pub: {e}"))?;
        } else {
            #[allow(deprecated)] // Existing X25519 rings remain writable until rekey.
            age::x25519::Recipient::from_str(line)
                .map_err(|e| anyhow!("Invalid age X25519 recipient in repo.pub: {e}"))?;
        }
        recipient_line = Some(line.to_string());
    }

    let recipient =
        recipient_line.ok_or_else(|| anyhow!("Malformed repo.pub: no recipient key found"))?;
    Ok((recipient, format_version))
}

/// Validates a wrapped master key file (`.git-agecrypt/keys/*.age`).
pub fn validate_wrapped_key_envelope(content: &str) -> Result<(String, Option<u32>)> {
    let mut pub_key: Option<String> = None;
    let mut format_version: Option<u32> = None;
    let mut in_armor = false;
    let mut saw_begin = false;
    let mut saw_end = false;
    let mut armor_body_lines = 0usize;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if !saw_begin && let Some(comment) = line.strip_prefix('#') {
            let c = comment.trim();
            if let Some(pk) = c.strip_prefix("public-key:") {
                let pk_trimmed = pk.trim();
                if pk_trimmed.is_empty() {
                    return Err(anyhow!("Empty '# public-key:' header in recipient file"));
                }
                crypto::parse_recipient(pk_trimmed).with_context(|| {
                    format!("Invalid '# public-key:' recipient '{pk_trimmed}' in recipient file")
                })?;
                pub_key = Some(pk_trimmed.to_string());
            } else if let Some(ver_str) = c.strip_prefix("format-version:") {
                let v = ver_str.trim().parse::<u32>().map_err(|_| {
                    anyhow!(
                        "Malformed '# format-version:' header in recipient file: '{}'",
                        ver_str.trim()
                    )
                })?;
                if v != FORMAT_VERSION {
                    return Err(anyhow!(
                        "Unsupported recipient envelope format version {} (supported: {})",
                        v,
                        FORMAT_VERSION
                    ));
                }
                format_version = Some(v);
            } else if let Some((field, _)) = c.split_once(':') {
                return Err(anyhow!(
                    "Unsupported header field '{}' in recipient envelope",
                    field.trim()
                ));
            }
            continue;
        }

        if line == "-----BEGIN AGE ENCRYPTED FILE-----" {
            if saw_begin {
                return Err(anyhow!(
                    "Malformed recipient envelope: duplicate BEGIN AGE ENCRYPTED FILE header"
                ));
            }
            saw_begin = true;
            in_armor = true;
            continue;
        }

        if line == "-----END AGE ENCRYPTED FILE-----" {
            if !in_armor {
                return Err(anyhow!(
                    "Malformed recipient envelope: END AGE ENCRYPTED FILE without matching BEGIN"
                ));
            }
            in_armor = false;
            saw_end = true;
            continue;
        }

        if in_armor {
            armor_body_lines += 1;
        } else {
            return Err(anyhow!(
                "Malformed recipient envelope: unexpected line outside armor block: '{}'",
                line
            ));
        }
    }

    if !saw_begin || !saw_end || armor_body_lines == 0 {
        return Err(anyhow!(
            "Malformed recipient envelope: incomplete or missing ASCII-armored age block"
        ));
    }

    // Verify that age::Decryptor can parse the armored header (strip leading comment headers first)
    let armor_slice = match content.find("-----BEGIN AGE ENCRYPTED FILE-----") {
        Some(idx) => &content[idx..],
        None => content,
    };
    let armor_reader = age::armor::ArmoredReader::new(std::io::Cursor::new(armor_slice.as_bytes()));
    age::Decryptor::new(armor_reader)
        .map_err(|e| anyhow!("Malformed age header inside recipient envelope: {e}"))?;

    let pk = pub_key.ok_or_else(|| {
        anyhow!("Recipient envelope lacks required '# public-key: <recipient>' metadata header")
    })?;

    Ok((pk, format_version))
}

/// Validates the syntax of a `lock.journal` write-ahead log.
/// Returns the parsed `(worktree_path, relative_path)` entries.
pub fn parse_and_validate_lock_journal(content: &str) -> Result<Vec<(String, String)>> {
    let mut entries = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        if raw_line.is_empty() {
            continue;
        }
        if idx == 0
            && let Some(comment) = raw_line.strip_prefix('#')
            && let Some(ver_str) = comment.trim().strip_prefix("format-version:")
        {
            let v = ver_str.trim().parse::<u32>().map_err(|_| {
                anyhow!(
                    "Malformed '# format-version:' in lock.journal: '{}'",
                    ver_str.trim()
                )
            })?;
            if v != FORMAT_VERSION {
                return Err(anyhow!(
                    "Unsupported lock.journal format version {} (supported: {})",
                    v,
                    FORMAT_VERSION
                ));
            }
            continue;
        }
        let parts: Vec<&str> = raw_line.split('\t').collect();
        if parts.len() != 2 || parts[0].trim().is_empty() || parts[1].trim().is_empty() {
            return Err(anyhow!(
                "Malformed lock recovery journal entry at line {}",
                idx + 1
            ));
        }
        if raw_line.contains('\0') {
            return Err(anyhow!(
                "Malformed lock recovery journal entry at line {}: contains NUL byte",
                idx + 1
            ));
        }
        entries.push((parts[0].to_string(), parts[1].to_string()));
    }
    Ok(entries)
}

/// Enforces that the repository metadata and local state use a supported format version (v1).
/// Fails closed if an unsupported format version or corrupted format marker is present.
pub fn ensure_supported_repository_format(repo: &GitRepo, ring: Option<&str>) -> Result<()> {
    let meta_dir = repo.agecrypt_metadata_dir();
    if meta_dir.exists() {
        ensure_not_symlink_or_reparse(&meta_dir)?;
        let format_file = meta_dir.join("format");
        if format_file.exists() {
            ensure_not_symlink_or_reparse(&format_file)?;
            let content = fs::read_to_string(&format_file)
                .with_context(|| format!("Failed to read format file {}", format_file.display()))?;
            parse_format_file_content(&content)?;
        }
    }

    if let Some(r) = ring
        && !r.is_empty()
        && r != "default"
    {
        validate_ring_name(r)?;
        let ring_dir = repo.ring_metadata_dir(Some(r));
        if ring_dir.exists() {
            ensure_not_symlink_or_reparse(&ring_dir)?;
            let ring_format = ring_dir.join("format");
            if ring_format.exists() {
                ensure_not_symlink_or_reparse(&ring_format)?;
                let content = fs::read_to_string(&ring_format).with_context(|| {
                    format!("Failed to read ring format file {}", ring_format.display())
                })?;
                parse_format_file_content(&content)?;
            }
        }
    }

    let local_format = repo.local_state_dir().join("format");
    if local_format.exists() {
        ensure_not_symlink_or_reparse(&local_format)?;
        let content = fs::read_to_string(&local_format).with_context(|| {
            format!(
                "Failed to read local state format file {}",
                local_format.display()
            )
        })?;
        parse_format_file_content(&content)?;
    }

    let pub_file = repo.public_key_file_for_ring(ring);
    if pub_file.exists() {
        ensure_not_symlink_or_reparse(&pub_file)?;
        let content = fs::read_to_string(&pub_file)
            .with_context(|| format!("Failed to read {}", pub_file.display()))?;
        parse_and_validate_repo_pub(&content)?;
    }

    Ok(())
}

fn tokenize_gitattributes_line(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut chars = line.chars().peekable();

    // Skip leading whitespace
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
        } else {
            break;
        }
    }

    // Comment line
    if let Some(&c) = chars.peek()
        && c == '#'
    {
        return tokens;
    }

    while chars.peek().is_some() {
        // Skip whitespace between tokens
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() {
                chars.next();
            } else {
                break;
            }
        }
        if chars.peek().is_none() {
            break;
        }

        let mut token = String::new();
        let mut in_quotes = false;

        while let Some(&c) = chars.peek() {
            if c == '\\' {
                chars.next(); // consume '\\'
                if let Some(next_c) = chars.next() {
                    token.push(next_c);
                }
            } else if c == '"' {
                chars.next(); // consume '"'
                in_quotes = !in_quotes;
            } else if c.is_whitespace() && !in_quotes {
                break;
            } else {
                token.push(c);
                chars.next();
            }
        }

        if !token.is_empty() {
            tokens.push(token);
        }
    }

    tokens
}

/// Parses `.gitattributes` content into `(pattern, ring_name)` pairs for all `filter=agecrypt*` rules.
pub fn parse_gitattributes_rules(content: &str) -> Result<Vec<(String, String)>> {
    let mut rules = Vec::new();
    for raw_line in content.lines() {
        let tokens = tokenize_gitattributes_line(raw_line);
        let Some(pat) = tokens.first() else {
            continue;
        };
        for attr in &tokens[1..] {
            if attr == "filter=agecrypt" {
                rules.push((pat.to_string(), "default".to_string()));
            } else if let Some(ring) = attr.strip_prefix("filter=agecrypt-") {
                validate_ring_name(ring).with_context(|| {
                    format!("Invalid ring name '{ring}' in .gitattributes pattern '{pat}'")
                })?;
                rules.push((pat.to_string(), ring.to_string()));
            }
        }
    }
    Ok(rules)
}

pub(crate) fn match_path_to_ring(file_path: &str, rules: &[(String, String)]) -> Option<String> {
    let normalized = file_path.replace('\\', "/");
    let mut matched_ring: Option<String> = None;
    for (pat, ring) in rules {
        if let Ok(matcher) = glob::Pattern::new(pat) {
            if matcher.matches(&normalized) {
                matched_ring = Some(ring.clone());
                continue;
            }
            if pat.ends_with("/**") {
                let prefix = pat.trim_end_matches("/**");
                if prefix.is_empty()
                    || normalized == prefix
                    || normalized.starts_with(&format!("{prefix}/"))
                {
                    matched_ring = Some(ring.clone());
                }
            }
        }
    }
    matched_ring
}
