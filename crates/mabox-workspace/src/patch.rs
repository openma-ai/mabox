//! Fail-closed host-side Git patch parser, path validator, and glob matcher.
//!
//! Treats every byte exported from an isolated microVM as untrusted input.
//! Before any patch is printed, merged, or published to the host repository,
//! [`validate_patch`] parses all Git diff headers and rejects:
//! - oversized patches (`> max_patch_bytes`),
//! - path traversal (`..`), NUL bytes, absolute paths, or Windows drive letters,
//! - any `.git` / `.git/**` path (checked case-insensitively),
//! - any path matching configured `hide_paths` (`.env`, `.env.*`, `*.pem`, etc.),
//! - any symlink (`mode 120000`) whose target is absolute or escapes the repo root.

use std::collections::BTreeSet;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};

use crate::WorkspaceError;

/// Summary extracted from a validated Git unified/binary patch.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PatchSummary {
    pub files_changed: usize,
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub deleted: Vec<String>,
    pub renamed: Vec<(String, String)>,
    pub insertions: usize,
    pub deletions: usize,
    pub patch_bytes: usize,
}

impl PatchSummary {
    /// Returns true if the patch makes no file changes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files_changed == 0
    }
}

/// Validates a raw Git patch exported from a guest sandbox against strict host
/// security invariants and returns a structured [`PatchSummary`].
///
/// # Errors
///
/// Returns [`WorkspaceError::UnsafePatch`] if any size, path, hidden-file, or
/// symlink invariant is violated.
#[allow(clippy::too_many_lines)]
pub fn validate_patch(
    patch_bytes: &[u8],
    hide_paths: &[String],
    max_patch_bytes: usize,
) -> Result<PatchSummary, WorkspaceError> {
    if patch_bytes.len() > max_patch_bytes {
        return Err(WorkspaceError::UnsafePatch(format!(
            "patch size {} bytes exceeds maximum allowed {} bytes",
            patch_bytes.len(),
            max_patch_bytes
        )));
    }
    if patch_bytes.is_empty() {
        return Ok(PatchSummary::default());
    }

    let text = String::from_utf8_lossy(patch_bytes);
    let mut summary = PatchSummary {
        patch_bytes: patch_bytes.len(),
        ..PatchSummary::default()
    };

    let mut current_old: Option<String> = None;
    let mut current_new: Option<String> = None;
    let mut current_is_new = false;
    let mut current_is_deleted = false;
    let mut current_is_symlink = false;
    let mut current_rename_from: Option<String> = None;
    let mut current_rename_to: Option<String> = None;
    let mut in_hunk = false;
    let mut seen_files: BTreeSet<String> = BTreeSet::new();

    let flush_file = |summary: &mut PatchSummary,
                      seen_files: &mut BTreeSet<String>,
                      old_p: &mut Option<String>,
                      new_p: &mut Option<String>,
                      is_new: &mut bool,
                      is_del: &mut bool,
                      ren_from: &mut Option<String>,
                      ren_to: &mut Option<String>| {
        if let (Some(from), Some(to)) = (ren_from.take(), ren_to.take()) {
            seen_files.insert(to.clone());
            summary.renamed.push((from, to));
        } else if *is_new {
            if let Some(p) = new_p.as_ref().or(old_p.as_ref()) {
                seen_files.insert(p.clone());
                summary.added.push(p.clone());
            }
        } else if *is_del {
            if let Some(p) = old_p.as_ref().or(new_p.as_ref()) {
                seen_files.insert(p.clone());
                summary.deleted.push(p.clone());
            }
        } else if let Some(p) = new_p.as_ref().or(old_p.as_ref()) {
            seen_files.insert(p.clone());
            summary.modified.push(p.clone());
        }
        *old_p = None;
        *new_p = None;
        *is_new = false;
        *is_del = false;
    };

    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);

        if let Some(rest) = line.strip_prefix("diff --git ") {
            flush_file(
                &mut summary,
                &mut seen_files,
                &mut current_old,
                &mut current_new,
                &mut current_is_new,
                &mut current_is_deleted,
                &mut current_rename_from,
                &mut current_rename_to,
            );
            current_is_symlink = false;
            in_hunk = false;

            let (a_path, b_path) = parse_diff_git_paths(rest)?;
            validate_repo_relative_path(&a_path, hide_paths)?;
            validate_repo_relative_path(&b_path, hide_paths)?;
            current_old = Some(a_path);
            current_new = Some(b_path);
            continue;
        }

        if in_hunk {
            if line.starts_with("@@ ") {
                continue;
            }
            if let Some(added) = line.strip_prefix('+') {
                summary.insertions += 1;
                if current_is_symlink {
                    let link_path = current_new
                        .as_deref()
                        .or(current_old.as_deref())
                        .unwrap_or("<unknown>");
                    validate_symlink_target(link_path, added)?;
                }
            } else if line.starts_with('-') {
                summary.deletions += 1;
            }
        } else {
            if let Some(mode) = line
                .strip_prefix("new file mode ")
                .or_else(|| line.strip_prefix("new mode "))
            {
                if line.starts_with("new file mode ") {
                    current_is_new = true;
                }
                if mode.trim() == "120000" {
                    current_is_symlink = true;
                }
                continue;
            }
            if line.starts_with("index ") && line.trim_end().ends_with(" 120000") {
                current_is_symlink = true;
                continue;
            }
            if line.starts_with("deleted file mode ") {
                current_is_deleted = true;
                continue;
            }
            if let Some(from_raw) = line
                .strip_prefix("rename from ")
                .or_else(|| line.strip_prefix("copy from "))
            {
                let path = unquote_git_path(from_raw.trim())?;
                validate_repo_relative_path(&path, hide_paths)?;
                current_rename_from = Some(path);
                continue;
            }
            if let Some(to_raw) = line
                .strip_prefix("rename to ")
                .or_else(|| line.strip_prefix("copy to "))
            {
                let path = unquote_git_path(to_raw.trim())?;
                validate_repo_relative_path(&path, hide_paths)?;
                current_rename_to = Some(path);
                continue;
            }
            if let Some(old_raw) = line.strip_prefix("--- ") {
                let cleaned = strip_header_timestamp(old_raw);
                if cleaned == "/dev/null" {
                    current_is_new = true;
                } else {
                    let path = strip_git_prefix(&unquote_git_path(cleaned)?, 'a');
                    validate_repo_relative_path(&path, hide_paths)?;
                    current_old = Some(path);
                }
                continue;
            }
            if let Some(new_raw) = line.strip_prefix("+++ ") {
                let cleaned = strip_header_timestamp(new_raw);
                if cleaned == "/dev/null" {
                    current_is_deleted = true;
                } else {
                    let path = strip_git_prefix(&unquote_git_path(cleaned)?, 'b');
                    validate_repo_relative_path(&path, hide_paths)?;
                    current_new = Some(path);
                }
                continue;
            }
            if line.starts_with("@@ ") {
                in_hunk = true;
                continue;
            }
            if line == "GIT binary patch" {
                if current_is_symlink {
                    return Err(WorkspaceError::UnsafePatch(
                        "binary patch for symlink mode 120000 is not permitted".to_owned(),
                    ));
                }
                in_hunk = false;
            }
        }
    }

    flush_file(
        &mut summary,
        &mut seen_files,
        &mut current_old,
        &mut current_new,
        &mut current_is_new,
        &mut current_is_deleted,
        &mut current_rename_from,
        &mut current_rename_to,
    );
    summary.files_changed = seen_files.len();

    Ok(summary)
}

/// Validates a single repository-relative path against traversal, `.git/**`,
/// and `hide_paths` rules.
///
/// # Errors
///
/// Returns [`WorkspaceError::UnsafePatch`] if the path is disallowed.
pub fn validate_repo_relative_path(
    path: &str,
    hide_paths: &[String],
) -> Result<(), WorkspaceError> {
    if path.is_empty() {
        return Err(WorkspaceError::UnsafePatch(
            "patch references empty path".to_owned(),
        ));
    }
    if path.contains('\0') {
        return Err(WorkspaceError::UnsafePatch(format!(
            "patch path contains NUL byte: {path:?}"
        )));
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(WorkspaceError::UnsafePatch(format!(
            "patch path must be repository-relative, got absolute path `{path}`"
        )));
    }
    if path.contains('\\') {
        return Err(WorkspaceError::UnsafePatch(format!(
            "patch path contains backslash `{path}`"
        )));
    }
    if path.len() >= 2 && path.as_bytes()[1] == b':' && path.as_bytes()[0].is_ascii_alphabetic() {
        return Err(WorkspaceError::UnsafePatch(format!(
            "patch path contains Windows drive prefix `{path}`"
        )));
    }

    let normalized = path.trim_start_matches("./");
    let parts: Vec<&str> = normalized.split('/').collect();
    for (idx, part) in parts.iter().enumerate() {
        if *part == ".." || *part == "." || part.is_empty() {
            return Err(WorkspaceError::UnsafePatch(format!(
                "patch path contains forbidden segment `{part}`: `{path}`"
            )));
        }
        // Case-insensitive `.git` guard prevents macOS/Windows bypasses like `.GIT/hooks`.
        if part.eq_ignore_ascii_case(".git") {
            return Err(WorkspaceError::UnsafePatch(format!(
                "patch attempts to modify forbidden Git metadata path `{path}`"
            )));
        }
        // Reject `.gitmodules` tampering only if explicitly hidden; `.git` dirs at any depth are rejected.
        let _ = idx;
    }

    if is_path_hidden(normalized, hide_paths) {
        return Err(WorkspaceError::UnsafePatch(format!(
            "patch attempts to modify hidden/protected path `{path}`"
        )));
    }

    Ok(())
}

/// Checks whether a repository-relative POSIX path matches any `hide_paths` rule.
#[must_use]
pub fn is_path_hidden(rel_path: &str, hide_paths: &[String]) -> bool {
    let normalized = rel_path.trim_start_matches("./").trim_start_matches('/');
    if normalized.is_empty() {
        return false;
    }
    hide_paths
        .iter()
        .any(|pattern| matches_hide_pattern(normalized, pattern))
}

/// Validates that a symlink at `link_rel_path` pointing to `target` stays
/// strictly inside the repository root.
///
/// # Errors
///
/// Returns [`WorkspaceError::UnsafePatch`] if the symlink target is absolute
/// or escapes the repository root.
pub fn validate_symlink_target(link_rel_path: &str, target: &str) -> Result<(), WorkspaceError> {
    if target.is_empty() || target.contains('\0') {
        return Err(WorkspaceError::UnsafePatch(format!(
            "symlink `{link_rel_path}` has empty or NUL target"
        )));
    }
    if target.starts_with('/') || target.starts_with('\\') {
        return Err(WorkspaceError::UnsafePatch(format!(
            "symlink `{link_rel_path}` points to absolute target `{target}`"
        )));
    }
    if target.len() >= 2
        && target.as_bytes()[1] == b':'
        && target.as_bytes()[0].is_ascii_alphabetic()
    {
        return Err(WorkspaceError::UnsafePatch(format!(
            "symlink `{link_rel_path}` points to drive-prefixed target `{target}`"
        )));
    }

    let mut stack: Vec<String> = Vec::new();
    if let Some(parent) = Path::new(link_rel_path).parent() {
        for comp in parent.components() {
            if let Component::Normal(seg) = comp {
                stack.push(seg.to_string_lossy().into_owned());
            }
        }
    }

    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return Err(WorkspaceError::UnsafePatch(format!(
                        "symlink `{link_rel_path}` escapes repository root via target `{target}`"
                    )));
                }
            }
            normal => {
                if normal.eq_ignore_ascii_case(".git") {
                    return Err(WorkspaceError::UnsafePatch(format!(
                        "symlink `{link_rel_path}` points into `.git` via `{target}`"
                    )));
                }
                stack.push(normal.to_owned());
            }
        }
    }

    Ok(())
}

fn matches_hide_pattern(path: &str, raw_pattern: &str) -> bool {
    let pattern = raw_pattern
        .trim()
        .trim_start_matches("./")
        .trim_start_matches('/')
        .trim_end_matches('/');
    if pattern.is_empty() {
        return false;
    }

    // Exact or directory-prefix match (e.g. `.git/hooks` hides `.git/hooks/pre-commit`).
    let candidate = path.to_ascii_lowercase();
    let rule = pattern.to_ascii_lowercase();
    if candidate == rule || candidate.starts_with(&format!("{rule}/")) {
        return true;
    }

    if rule.contains('/') {
        if glob_match(&rule, &candidate) {
            return true;
        }
        // Directory glob prefix match (e.g. `secrets/*` matches `secrets/a/b`).
        return glob_match(&format!("{rule}/**"), &candidate);
    }

    // Basename-style pattern (e.g. `.env`, `.env.*`, `*.pem`) matches any segment.
    candidate
        .split('/')
        .any(|segment| glob_match(&rule, segment))
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_match_slice(&p, &t)
}

fn glob_match_slice(pattern: &[char], text: &[char]) -> bool {
    let (mut p_idx, mut t_idx) = (0usize, 0usize);
    let mut wildcard_pat: Option<usize> = None;
    let mut wildcard_text = 0usize;
    let mut star_crosses_slash = false;

    while t_idx < text.len() {
        if p_idx + 1 < pattern.len() && pattern[p_idx] == '*' && pattern[p_idx + 1] == '*' {
            // Consume `**` (and optional trailing `/`).
            let mut next_pi = p_idx + 2;
            if next_pi < pattern.len() && pattern[next_pi] == '/' {
                next_pi += 1;
            }
            if glob_match_slice(&pattern[next_pi..], &text[t_idx..]) {
                return true;
            }
            t_idx += 1;
            continue;
        }
        if p_idx < pattern.len()
            && (pattern[p_idx] == '?' && text[t_idx] != '/' || pattern[p_idx] == text[t_idx])
        {
            p_idx += 1;
            t_idx += 1;
        } else if p_idx < pattern.len() && pattern[p_idx] == '*' {
            wildcard_pat = Some(p_idx);
            wildcard_text = t_idx;
            star_crosses_slash = false;
            p_idx += 1;
        } else if let Some(sp) = wildcard_pat {
            if !star_crosses_slash && text[wildcard_text] == '/' {
                return false;
            }
            wildcard_text += 1;
            t_idx = wildcard_text;
            p_idx = sp + 1;
        } else {
            return false;
        }
    }

    while p_idx < pattern.len() {
        if p_idx + 1 < pattern.len() && pattern[p_idx] == '*' && pattern[p_idx + 1] == '*' {
            p_idx += 2;
            if p_idx < pattern.len() && pattern[p_idx] == '/' {
                p_idx += 1;
            }
        } else if pattern[p_idx] == '*' {
            p_idx += 1;
        } else {
            break;
        }
    }

    p_idx == pattern.len()
}

fn strip_header_timestamp(raw: &str) -> &str {
    raw.split('\t').next().unwrap_or(raw).trim()
}

fn strip_git_prefix(path: &str, prefix: char) -> String {
    let tag = format!("{prefix}/");
    path.strip_prefix(&tag).unwrap_or(path).to_owned()
}

fn parse_diff_git_paths(rest: &str) -> Result<(String, String), WorkspaceError> {
    let trimmed = rest.trim();
    let (first_token, remainder) = take_git_path_token(trimmed)?;
    let (second_token, _) = take_git_path_token(remainder.trim_start())?;
    let a = strip_git_prefix(&unquote_git_path(first_token)?, 'a');
    let b = strip_git_prefix(&unquote_git_path(second_token)?, 'b');
    Ok((a, b))
}

fn take_git_path_token(input: &str) -> Result<(&str, &str), WorkspaceError> {
    if input.is_empty() {
        return Err(WorkspaceError::UnsafePatch(
            "malformed `diff --git` header: missing path".to_owned(),
        ));
    }
    if input.starts_with('"') {
        let mut escaped = false;
        for (idx, ch) in input.char_indices().skip(1) {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                return Ok((&input[..=idx], &input[idx + 1..]));
            }
        }
        return Err(WorkspaceError::UnsafePatch(format!(
            "unterminated quoted path in `diff --git` header: `{input}`"
        )));
    }

    // Handle standard unquoted `a/<path> b/<path>` (including paths with spaces
    // by finding the ` b/` delimiter when unambiguous).
    if let Some(split_pos) = input.find(" b/") {
        return Ok((&input[..split_pos], &input[split_pos + 1..]));
    }
    if let Some(space_pos) = input.find(' ') {
        return Ok((&input[..space_pos], &input[space_pos + 1..]));
    }
    Ok((input, ""))
}

fn unquote_git_path(token: &str) -> Result<String, WorkspaceError> {
    let Some(inner) = token.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return Ok(token.to_owned());
    };
    let mut bytes = Vec::with_capacity(inner.len());
    let raw = inner.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] != b'\\' {
            bytes.push(raw[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= raw.len() {
            return Err(WorkspaceError::UnsafePatch(
                "dangling escape in quoted Git path".to_owned(),
            ));
        }
        match raw[i] {
            b'\\' => {
                bytes.push(b'\\');
                i += 1;
            }
            b'"' => {
                bytes.push(b'"');
                i += 1;
            }
            b'n' => {
                bytes.push(b'\n');
                i += 1;
            }
            b'r' => {
                bytes.push(b'\r');
                i += 1;
            }
            b't' => {
                bytes.push(b'\t');
                i += 1;
            }
            b'0'..=b'7' => {
                if i + 2 >= raw.len() {
                    return Err(WorkspaceError::UnsafePatch(
                        "truncated octal escape in quoted Git path".to_owned(),
                    ));
                }
                let oct = std::str::from_utf8(&raw[i..i + 3]).map_err(|_| {
                    WorkspaceError::UnsafePatch("invalid UTF-8 in octal escape".to_owned())
                })?;
                let val = u8::from_str_radix(oct, 8).map_err(|_| {
                    WorkspaceError::UnsafePatch(format!("invalid octal escape `\\{oct}`"))
                })?;
                bytes.push(val);
                i += 3;
            }
            other => {
                bytes.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8(bytes).map_err(|_| {
        WorkspaceError::UnsafePatch("quoted Git path contains invalid UTF-8".to_owned())
    })
}
