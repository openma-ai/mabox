//! Virtual `refs/live/<branch>` On-Demand Commit/Tree Synthesis from `Dormant`
//! Sandboxes (RFC-0003 §4.3 — **0 VM boot**, strictly fail-closed).
//!
//! Reads a `Dormant` sandbox's `dormant_upper/` entries exclusively through
//! [`MaboxPublicApiClient::list_dormant_upper`] and
//! [`MaboxPublicApiClient::read_dormant_file`] (zero VM startup, zero `exec`),
//! validates every path, symlink target, and blob size fail-closed, and builds
//! standard read-only Git `blob` / `tree` / `commit` objects ready to advertise
//! and serve over Smart HTTP (`git fetch origin refs/live/<branch>`).

use std::collections::BTreeMap;
use std::fmt;

use crate::git_gateway::{
    GitObject, TreeEntry, build_commit_object, build_tree_object, parse_oid_hex,
};
use crate::mabox_api::{DormantEntryKind, DormantFileEntry, MaboxApiError, MaboxPublicApiClient};

/// Default per-blob size ceiling during `refs/live/*` synthesis (16 MiB).
pub const DEFAULT_MAX_LIVE_BLOB_BYTES: u64 = 16 * 1024 * 1024;

/// Default total synthesized payload ceiling per `refs/live/*` commit (64 MiB).
pub const DEFAULT_MAX_LIVE_TOTAL_BYTES: u64 = 64 * 1024 * 1024;

/// Fail-closed validation & synthesis policy for `refs/live/<branch>`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiveSynthesisLimits {
    pub max_blob_bytes: u64,
    pub max_total_bytes: u64,
    pub max_entries: usize,
}

impl Default for LiveSynthesisLimits {
    fn default() -> Self {
        Self {
            max_blob_bytes: DEFAULT_MAX_LIVE_BLOB_BYTES,
            max_total_bytes: DEFAULT_MAX_LIVE_TOTAL_BYTES,
            max_entries: 16_384,
        }
    }
}

/// Fail-closed error returned during `refs/live/<branch>` synthesis.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LiveRefError {
    InvalidBranch(String),
    ForbiddenPath {
        path: String,
        reason: String,
    },
    EscapingSymlink {
        path: String,
        target: String,
        reason: String,
    },
    OversizeBlob {
        path: String,
        size_bytes: u64,
        limit_bytes: u64,
    },
    OversizeTotal {
        total_bytes: u64,
        limit_bytes: u64,
    },
    TooManyEntries {
        count: usize,
        limit: usize,
    },
    MaboxApi(MaboxApiError),
}

impl fmt::Display for LiveRefError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBranch(b) => write!(f, "invalid live branch name {b:?}"),
            Self::ForbiddenPath { path, reason } => {
                write!(f, "fail-closed live ref rejected path {path:?}: {reason}")
            }
            Self::EscapingSymlink {
                path,
                target,
                reason,
            } => write!(
                f,
                "fail-closed live ref rejected symlink {path:?} -> {target:?}: {reason}"
            ),
            Self::OversizeBlob {
                path,
                size_bytes,
                limit_bytes,
            } => write!(
                f,
                "fail-closed live ref rejected oversize blob {path:?} ({size_bytes} > {limit_bytes} bytes)"
            ),
            Self::OversizeTotal {
                total_bytes,
                limit_bytes,
            } => write!(
                f,
                "fail-closed live ref total size {total_bytes} exceeds limit {limit_bytes} bytes"
            ),
            Self::TooManyEntries { count, limit } => {
                write!(f, "live ref entry count {count} exceeds limit {limit}")
            }
            Self::MaboxApi(e) => write!(f, "dormant sandbox read failed: {e}"),
        }
    }
}

impl std::error::Error for LiveRefError {}

/// Result of synthesizing a read-only virtual `refs/live/<branch>` commit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SynthesizedLiveRef {
    pub ref_name: String,
    pub branch: String,
    pub sandbox_id: String,
    pub commit_oid: String,
    pub tree_oid: String,
    pub objects: Vec<GitObject>,
    pub file_count: usize,
}

/// Validates a relative workspace path fail-closed before `refs/live/*` synthesis.
///
/// Rejects:
/// - Empty paths, leading/trailing `/`, NUL bytes, backslashes, `.` or `..` segments;
/// - `.git` or any path under `.git/**` (including `.git/hooks`, case-insensitively);
/// - `.env`, `.env.*`, `*.pem`, `*.key` (case-insensitively).
///
/// # Errors
///
/// Returns [`LiveRefError::ForbiddenPath`] if any security rule is violated.
pub fn validate_live_rel_path(path: &str) -> Result<Vec<String>, LiveRefError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.contains('\0')
    {
        return Err(LiveRefError::ForbiddenPath {
            path: path.to_owned(),
            reason: "path must be a clean normalized relative POSIX path".to_owned(),
        });
    }

    let mut segments = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(LiveRefError::ForbiddenPath {
                path: path.to_owned(),
                reason: format!("disallowed path traversal or empty segment {seg:?}"),
            });
        }
        let lower = seg.to_ascii_lowercase();
        if lower == ".git" {
            return Err(LiveRefError::ForbiddenPath {
                path: path.to_owned(),
                reason: "`.git/**` and `.git/hooks` are strictly forbidden in live synthesis"
                    .to_owned(),
            });
        }
        let ext_forbidden = std::path::Path::new(&lower)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("pem") || ext.eq_ignore_ascii_case("key"));
        if lower == ".env" || lower.starts_with(".env.") || ext_forbidden {
            return Err(LiveRefError::ForbiddenPath {
                path: path.to_owned(),
                reason: format!("sensitive secret file {seg:?} is strictly forbidden"),
            });
        }
        segments.push(seg.to_owned());
    }
    Ok(segments)
}

/// Validates a symlink target fail-closed so symlinks cannot escape the repository
/// root or resolve into forbidden paths (`.git/**`, `.env*`, `*.pem`, `*.key`).
///
/// # Errors
///
/// Returns [`LiveRefError::EscapingSymlink`] if the target is absolute, escapes
/// above root, contains NUL/backslash, or resolves into a forbidden path.
pub fn validate_live_symlink(
    link_segments: &[String],
    link_path: &str,
    target: &str,
) -> Result<(), LiveRefError> {
    if target.is_empty()
        || target.starts_with('/')
        || target.contains('\\')
        || target.contains('\0')
    {
        return Err(LiveRefError::EscapingSymlink {
            path: link_path.to_owned(),
            target: target.to_owned(),
            reason: "absolute, empty, or non-POSIX symlink targets are forbidden".to_owned(),
        });
    }

    // Start from parent directory of the symlink.
    let mut resolved: Vec<&str> = link_segments
        .iter()
        .take(link_segments.len().saturating_sub(1))
        .map(String::as_str)
        .collect();

    for seg in target.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if resolved.pop().is_none() {
                return Err(LiveRefError::EscapingSymlink {
                    path: link_path.to_owned(),
                    target: target.to_owned(),
                    reason: "symlink escapes repository root via `..`".to_owned(),
                });
            }
        } else {
            resolved.push(seg);
        }
    }

    if resolved.is_empty() {
        return Err(LiveRefError::EscapingSymlink {
            path: link_path.to_owned(),
            target: target.to_owned(),
            reason: "symlink resolves to repository root".to_owned(),
        });
    }
    let resolved_path = resolved.join("/");
    if let Err(LiveRefError::ForbiddenPath { reason, .. }) = validate_live_rel_path(&resolved_path)
    {
        return Err(LiveRefError::EscapingSymlink {
            path: link_path.to_owned(),
            target: target.to_owned(),
            reason: format!("symlink resolves to forbidden path {resolved_path:?}: {reason}"),
        });
    }
    Ok(())
}

/// Validates a single [`DormantFileEntry`] against path, symlink, and blob-size rules.
///
/// # Errors
///
/// Returns [`LiveRefError`] fail-closed on any violation.
pub fn validate_live_entry(
    entry: &DormantFileEntry,
    limits: &LiveSynthesisLimits,
) -> Result<Vec<String>, LiveRefError> {
    let segments = validate_live_rel_path(&entry.path)?;
    match entry.kind {
        DormantEntryKind::Dir => {}
        DormantEntryKind::File => {
            if entry.size_bytes > limits.max_blob_bytes {
                return Err(LiveRefError::OversizeBlob {
                    path: entry.path.clone(),
                    size_bytes: entry.size_bytes,
                    limit_bytes: limits.max_blob_bytes,
                });
            }
        }
        DormantEntryKind::Symlink => {
            let target =
                entry
                    .symlink_target
                    .as_deref()
                    .ok_or_else(|| LiveRefError::EscapingSymlink {
                        path: entry.path.clone(),
                        target: String::new(),
                        reason: "missing symlink target metadata".to_owned(),
                    })?;
            validate_live_symlink(&segments, &entry.path, target)?;
        }
    }
    Ok(segments)
}

/// Synthesizes a read-only virtual `refs/live/<branch>` Git commit and object set
/// directly from a `Dormant` sandbox's `dormant_upper/` layer via
/// [`MaboxPublicApiClient`] with **0 VM boot** and strict fail-closed validation.
///
/// # Errors
///
/// Fails closed if `branch` is invalid, any entry violates `.git/**`, `.env*`,
/// `..`, escaping symlink, or blob size limits, or dormant API calls fail.
pub async fn synthesize_live_ref(
    mabox: &dyn MaboxPublicApiClient,
    sandbox_id: &str,
    branch: &str,
    workspace_prefix: &str,
    base_commit_oid: Option<&str>,
    limits: &LiveSynthesisLimits,
) -> Result<SynthesizedLiveRef, LiveRefError> {
    validate_live_branch(branch)?;

    let entries = mabox
        .list_dormant_upper(sandbox_id, workspace_prefix)
        .await
        .map_err(LiveRefError::MaboxApi)?;

    if entries.len() > limits.max_entries {
        return Err(LiveRefError::TooManyEntries {
            count: entries.len(),
            limit: limits.max_entries,
        });
    }

    // Pass 1 (fail-closed): validate EVERY entry before synthesizing any Git object.
    let mut validated: Vec<(Vec<String>, DormantFileEntry)> = Vec::with_capacity(entries.len());
    let mut total_declared_bytes = 0_u64;
    for entry in entries {
        let segments = validate_live_entry(&entry, limits)?;
        if entry.kind == DormantEntryKind::File {
            total_declared_bytes = total_declared_bytes.saturating_add(entry.size_bytes);
            if total_declared_bytes > limits.max_total_bytes {
                return Err(LiveRefError::OversizeTotal {
                    total_bytes: total_declared_bytes,
                    limit_bytes: limits.max_total_bytes,
                });
            }
        }
        validated.push((segments, entry));
    }

    // Pass 2: read file bytes via Dormant zero-boot API, re-checking actual byte sizes.
    let mut root = DirNode::default();
    let mut objects: Vec<GitObject> = Vec::new();
    let mut total_actual_bytes = 0_u64;
    let mut file_count = 0_usize;

    for (segments, entry) in validated {
        match entry.kind {
            DormantEntryKind::Dir => {}
            DormantEntryKind::File => {
                let remote_path = join_workspace_path(workspace_prefix, &entry.path);
                let bytes = mabox
                    .read_dormant_file(sandbox_id, &remote_path)
                    .await
                    .map_err(LiveRefError::MaboxApi)?;
                let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                if actual_len > limits.max_blob_bytes {
                    return Err(LiveRefError::OversizeBlob {
                        path: entry.path,
                        size_bytes: actual_len,
                        limit_bytes: limits.max_blob_bytes,
                    });
                }
                total_actual_bytes = total_actual_bytes.saturating_add(actual_len);
                if total_actual_bytes > limits.max_total_bytes {
                    return Err(LiveRefError::OversizeTotal {
                        total_bytes: total_actual_bytes,
                        limit_bytes: limits.max_total_bytes,
                    });
                }
                let blob = GitObject::blob(bytes);
                let oid = blob.oid();
                objects.push(blob);
                let mode = if (entry.mode & 0o111) != 0 {
                    "100755"
                } else {
                    "100644"
                };
                root.insert_leaf(&segments, mode.to_owned(), oid);
                file_count += 1;
            }
            DormantEntryKind::Symlink => {
                let target = entry.symlink_target.unwrap_or_default();
                let blob = GitObject::blob(target.into_bytes());
                let oid = blob.oid();
                objects.push(blob);
                root.insert_leaf(&segments, "120000".to_owned(), oid);
                file_count += 1;
            }
        }
    }

    let root_tree_oid = root.emit_trees(&mut objects);
    let root_tree_hex = crate::git_gateway::oid_to_hex(&root_tree_oid);
    let parents: Vec<String> = base_commit_oid
        .filter(|oid| parse_oid_hex(oid).is_ok())
        .map_or_else(Vec::new, |oid| vec![oid.to_ascii_lowercase()]);

    let author = "mabox-live <live@mabox.dev> 0 +0000";
    let message = format!(
        "mabox live synthesis for {branch}\n\nMabox-Sandbox-Id: {sandbox_id}\nMabox-Live-Synthesis: dormant-zero-boot\n"
    );
    let commit = build_commit_object(&root_tree_hex, &parents, author, author, &message);
    let commit_oid = commit.oid_hex();
    objects.push(commit);

    Ok(SynthesizedLiveRef {
        ref_name: format!("refs/live/{branch}"),
        branch: branch.to_owned(),
        sandbox_id: sandbox_id.to_owned(),
        commit_oid,
        tree_oid: root_tree_hex,
        objects,
        file_count,
    })
}

fn validate_live_branch(branch: &str) -> Result<(), LiveRefError> {
    if branch.is_empty()
        || branch.starts_with('/')
        || branch.ends_with('/')
        || branch.contains("..")
        || branch.contains("//")
        || branch.contains('\\')
        || branch
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'['))
    {
        return Err(LiveRefError::InvalidBranch(branch.to_owned()));
    }
    Ok(())
}

fn join_workspace_path(prefix: &str, rel_path: &str) -> String {
    let trimmed = prefix.trim_end_matches('/');
    if trimmed.is_empty() {
        rel_path.to_owned()
    } else {
        format!("{trimmed}/{rel_path}")
    }
}

#[derive(Default)]
struct DirNode {
    files: BTreeMap<String, (String, [u8; 20])>,
    dirs: BTreeMap<String, DirNode>,
}

impl DirNode {
    fn insert_leaf(&mut self, segments: &[String], mode: String, oid: [u8; 20]) {
        if let Some((first, rest)) = segments.split_first() {
            if rest.is_empty() {
                self.files.insert(first.clone(), (mode, oid));
            } else {
                self.dirs
                    .entry(first.clone())
                    .or_default()
                    .insert_leaf(rest, mode, oid);
            }
        }
    }

    fn emit_trees(&self, out: &mut Vec<GitObject>) -> [u8; 20] {
        let mut entries = Vec::with_capacity(self.files.len() + self.dirs.len());
        for (name, (mode, oid)) in &self.files {
            entries.push(TreeEntry {
                mode: mode.clone(),
                name: name.clone(),
                oid: *oid,
            });
        }
        for (name, child) in &self.dirs {
            let child_oid = child.emit_trees(out);
            entries.push(TreeEntry {
                mode: "40000".to_owned(),
                name: name.clone(),
                oid: child_oid,
            });
        }
        let tree = build_tree_object(&entries);
        let oid = tree.oid();
        out.push(tree);
        oid
    }
}
