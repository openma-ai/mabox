//! Pure-Rust Cloud-Native Git Smart HTTP Wire Gateway & Packfile v2 Engine
//! (RFC-0003 §4, Continuity + Pando architecture).
//!
//! Zero `unsafe` code, zero external Git CLI shelling, zero `.git/packed-refs`
//! file locking:
//! - Pure-Rust FIPS-180-4 SHA-1 (`sha1_digest` / `sha1_hex`)
//! - Git object model (`commit`, `tree`, `blob`, `tag`) + canonical tree/commit builders
//! - Git packfile v2 parser & builder using `flate2` (zlib) with `OFS_DELTA` & `REF_DELTA`
//! - Standard Git pkt-line framing (`0000` flush, `0001` delim)
//! - Stateless Smart HTTP endpoints:
//!   - `GET  /git/{owner}/{repo}.git/info/refs?service=git-upload-pack|git-receive-pack`
//!   - `POST /git/{owner}/{repo}.git/git-upload-pack`
//!   - `POST /git/{owner}/{repo}.git/git-receive-pack`

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::io::Write as _;

use flate2::Compression;
use flate2::Decompress;
use flate2::FlushDecompress;
use flate2::Status as FlateStatus;
use flate2::write::ZlibEncoder;

use crate::domain::GitObjectIndexEntry;
use crate::pack_store::{
    PackCompactionPolicy, PackStore, PackStoreError, PackTtlCohort, StoredPackMeta,
    evaluate_pack_compaction, extract_pack_sha256,
};
use crate::store::{RefCasOp, SqliteForgeStore, StoreError};

/// 40-zero Git null OID used for ref creation/deletion in Smart HTTP wire protocol.
pub const ZERO_OID: &str = "0000000000000000000000000000000000000000";

/// Maximum objects accepted in a single incoming packfile (zip-bomb protection).
pub const MAX_PACK_OBJECTS: usize = 65_536;

/// Maximum total inflated bytes accepted in a single incoming packfile (128 MiB).
pub const MAX_PACK_INFLATED_BYTES: usize = 128 * 1024 * 1024;

/// Maximum pkt-line payload length (`65520 - 4` per Git wire protocol).
pub const MAX_PKT_LINE_DATA: usize = 65_516;

/// Error returned by the Git Smart HTTP gateway or packfile codec.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GitGatewayError {
    InvalidService(String),
    InvalidPktLine(String),
    InvalidOid(String),
    InvalidRefName(String),
    ReadOnlyRef(String),
    InvalidPack(String),
    MissingObject(String),
    PackStore(PackStoreError),
    Store(StoreError),
}

impl fmt::Display for GitGatewayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidService(s) => write!(f, "unsupported git smart HTTP service {s:?}"),
            Self::InvalidPktLine(msg) => write!(f, "invalid git pkt-line framing: {msg}"),
            Self::InvalidOid(oid) => write!(f, "invalid git OID {oid:?}"),
            Self::InvalidRefName(r) => write!(f, "invalid git ref name {r:?}"),
            Self::ReadOnlyRef(r) => write!(f, "ref {r:?} is read-only virtual synthesis"),
            Self::InvalidPack(msg) => write!(f, "invalid git packfile v2: {msg}"),
            Self::MissingObject(oid) => write!(f, "missing git object {oid}"),
            Self::PackStore(e) => write!(f, "{e}"),
            Self::Store(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for GitGatewayError {}

// ============================================================================
// Pure-Rust FIPS-180-4 SHA-1 (zero unsafe, zero extra Cargo dependencies)
// ============================================================================

/// Computes the 20-byte FIPS-180-4 SHA-1 digest of `data` in pure safe Rust.
#[must_use]
pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut schedule = [0_u32; 80];
    for chunk in padded.as_chunks::<64>().0 {
        for (i, word_bytes) in chunk.as_chunks::<4>().0.iter().enumerate() {
            schedule[i] = u32::from_be_bytes(*word_bytes);
        }
        for i in 16..80 {
            schedule[i] = (schedule[i - 3] ^ schedule[i - 8] ^ schedule[i - 14] ^ schedule[i - 16])
                .rotate_left(1);
        }

        let mut st_a = h0;
        let mut st_b = h1;
        let mut st_c = h2;
        let mut st_d = h3;
        let mut st_e = h4;

        for (i, &wi) in schedule.iter().enumerate() {
            let (mix, round_const) = match i {
                0..=19 => ((st_b & st_c) | ((!st_b) & st_d), 0x5A82_7999_u32),
                20..=39 => (st_b ^ st_c ^ st_d, 0x6ED9_EBA1_u32),
                40..=59 => (
                    (st_b & st_c) | (st_b & st_d) | (st_c & st_d),
                    0x8F1B_BCDC_u32,
                ),
                _ => (st_b ^ st_c ^ st_d, 0xCA62_C1D6_u32),
            };
            let temp = st_a
                .rotate_left(5)
                .wrapping_add(mix)
                .wrapping_add(st_e)
                .wrapping_add(round_const)
                .wrapping_add(wi);
            st_e = st_d;
            st_d = st_c;
            st_c = st_b.rotate_left(30);
            st_b = st_a;
            st_a = temp;
        }

        h0 = h0.wrapping_add(st_a);
        h1 = h1.wrapping_add(st_b);
        h2 = h2.wrapping_add(st_c);
        h3 = h3.wrapping_add(st_d);
        h4 = h4.wrapping_add(st_e);
    }

    let mut out = [0_u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Formats a 20-byte SHA-1 OID as 40 lowercase hex characters.
#[must_use]
pub fn oid_to_hex(oid: &[u8; 20]) -> String {
    let mut out = String::with_capacity(40);
    for b in oid {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Computes lowercase 40-char hex SHA-1 digest.
#[must_use]
pub fn sha1_hex(data: &[u8]) -> String {
    oid_to_hex(&sha1_digest(data))
}

/// Parses a 40-char hex SHA-1 OID string into 20 raw bytes.
///
/// # Errors
///
/// Returns [`GitGatewayError::InvalidOid`] if `hex` is not exactly 40 ASCII hex characters.
pub fn parse_oid_hex(hex: &str) -> Result<[u8; 20], GitGatewayError> {
    if hex.len() != 40 {
        return Err(GitGatewayError::InvalidOid(hex.to_owned()));
    }
    let bytes = hex.as_bytes();
    let mut out = [0_u8; 20];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi =
            hex_nibble(bytes[i * 2]).ok_or_else(|| GitGatewayError::InvalidOid(hex.to_owned()))?;
        let lo = hex_nibble(bytes[i * 2 + 1])
            .ok_or_else(|| GitGatewayError::InvalidOid(hex.to_owned()))?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ============================================================================
// Git Object Model & Builders
// ============================================================================

/// Standard Git object types matching packfile v2 type codes `1..=4`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum GitObjectKind {
    Commit = 1,
    Tree = 2,
    Blob = 3,
    Tag = 4,
}

impl GitObjectKind {
    #[must_use]
    pub const fn header_str(self) -> &'static str {
        match self {
            Self::Commit => "commit",
            Self::Tree => "tree",
            Self::Blob => "blob",
            Self::Tag => "tag",
        }
    }

    #[must_use]
    pub const fn pack_type_code(self) -> u8 {
        self as u8
    }

    /// Converts a packfile v2 non-delta type code (`1..=4`) into [`GitObjectKind`].
    ///
    /// # Errors
    ///
    /// Returns [`GitGatewayError::InvalidPack`] for unknown codes.
    pub fn from_pack_type_code(code: u8) -> Result<Self, GitGatewayError> {
        match code {
            1 => Ok(Self::Commit),
            2 => Ok(Self::Tree),
            3 => Ok(Self::Blob),
            4 => Ok(Self::Tag),
            other => Err(GitGatewayError::InvalidPack(format!(
                "unsupported git object type code {other}"
            ))),
        }
    }
}

/// Canonical uncompressed Git object (`commit`, `tree`, `blob`, or `tag`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GitObject {
    pub kind: GitObjectKind,
    pub data: Vec<u8>,
}

impl GitObject {
    /// Creates a new Git object.
    #[must_use]
    pub fn new(kind: GitObjectKind, data: Vec<u8>) -> Self {
        Self { kind, data }
    }

    /// Creates a `blob` Git object.
    #[must_use]
    pub fn blob(data: Vec<u8>) -> Self {
        Self::new(GitObjectKind::Blob, data)
    }

    /// Computes the canonical Git SHA-1 OID (`SHA1("<type> <len>\0<data>")`).
    #[must_use]
    pub fn oid(&self) -> [u8; 20] {
        let header = format!("{} {}\0", self.kind.header_str(), self.data.len());
        let mut buf = Vec::with_capacity(header.len() + self.data.len());
        buf.extend_from_slice(header.as_bytes());
        buf.extend_from_slice(&self.data);
        sha1_digest(&buf)
    }

    /// Computes the 40-char lowercase hex Git SHA-1 OID.
    #[must_use]
    pub fn oid_hex(&self) -> String {
        oid_to_hex(&self.oid())
    }
}

/// Single entry inside a Git `tree` object.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TreeEntry {
    /// Octal mode string without leading zeros (e.g. `"100644"`, `"100755"`, `"120000"`, `"40000"`).
    pub mode: String,
    pub name: String,
    pub oid: [u8; 20],
}

/// Builds a canonical sorted Git `tree` object (directories sorted as if suffixed by `/`).
#[must_use]
pub fn build_tree_object(entries: &[TreeEntry]) -> GitObject {
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| {
        let a_is_dir = a.mode == "40000" || a.mode == "040000";
        let b_is_dir = b.mode == "40000" || b.mode == "040000";
        let mut a_key = a.name.as_bytes().to_vec();
        if a_is_dir {
            a_key.push(b'/');
        }
        let mut b_key = b.name.as_bytes().to_vec();
        if b_is_dir {
            b_key.push(b'/');
        }
        a_key.cmp(&b_key)
    });

    let mut data = Vec::new();
    for entry in sorted {
        let normalized_mode = if entry.mode == "040000" {
            "40000"
        } else {
            entry.mode.as_str()
        };
        data.extend_from_slice(normalized_mode.as_bytes());
        data.push(b' ');
        data.extend_from_slice(entry.name.as_bytes());
        data.push(0);
        data.extend_from_slice(&entry.oid);
    }
    GitObject::new(GitObjectKind::Tree, data)
}

/// Parses raw Git `tree` object bytes (`<mode> <name>\0<20-byte-oid>`).
///
/// # Errors
///
/// Returns [`GitGatewayError::InvalidPack`] if the binary tree encoding is malformed.
pub fn parse_tree_entries(tree_data: &[u8]) -> Result<Vec<TreeEntry>, GitGatewayError> {
    let mut entries = Vec::new();
    let mut pos = 0_usize;
    while pos < tree_data.len() {
        let Some(space_rel) = tree_data[pos..].iter().position(|&b| b == b' ') else {
            return Err(GitGatewayError::InvalidPack(
                "malformed git tree entry: missing mode separator".to_owned(),
            ));
        };
        let mode_end = pos + space_rel;
        let mode = std::str::from_utf8(&tree_data[pos..mode_end])
            .map_err(|_| GitGatewayError::InvalidPack("non-UTF8 git tree mode".to_owned()))?
            .to_owned();
        let name_start = mode_end + 1;
        let Some(nul_rel) = tree_data[name_start..].iter().position(|&b| b == 0) else {
            return Err(GitGatewayError::InvalidPack(
                "malformed git tree entry: missing NUL terminator".to_owned(),
            ));
        };
        let name_end = name_start + nul_rel;
        let name = std::str::from_utf8(&tree_data[name_start..name_end])
            .map_err(|_| GitGatewayError::InvalidPack("non-UTF8 git tree entry name".to_owned()))?
            .to_owned();
        let oid_start = name_end + 1;
        if oid_start + 20 > tree_data.len() {
            return Err(GitGatewayError::InvalidPack(
                "malformed git tree entry: truncated 20-byte OID".to_owned(),
            ));
        }
        let mut oid = [0_u8; 20];
        oid.copy_from_slice(&tree_data[oid_start..oid_start + 20]);
        entries.push(TreeEntry { mode, name, oid });
        pos = oid_start + 20;
    }
    Ok(entries)
}

/// Extracts the root `tree` OID from a Git `commit` object.
///
/// # Errors
///
/// Returns [`GitGatewayError::InvalidPack`] if `commit_obj` is not a valid commit
/// or lacks a valid `tree <oid>` header.
pub fn extract_commit_tree_oid(commit_obj: &GitObject) -> Result<[u8; 20], GitGatewayError> {
    if commit_obj.kind != GitObjectKind::Commit {
        return Err(GitGatewayError::InvalidPack(format!(
            "expected commit object, got {}",
            commit_obj.kind.header_str()
        )));
    }
    let text = std::str::from_utf8(&commit_obj.data)
        .map_err(|_| GitGatewayError::InvalidPack("non-UTF8 commit header".to_owned()))?;
    for line in text.lines() {
        if line.is_empty() {
            break;
        }
        if let Some(hex) = line.strip_prefix("tree ") {
            return parse_oid_hex(hex.trim());
        }
    }
    Err(GitGatewayError::InvalidPack(
        "commit object missing `tree` header".to_owned(),
    ))
}

/// Extracts all `parent <oid>` headers from a Git `commit` object in order.
#[must_use]
pub fn extract_commit_parents(commit_obj: &GitObject) -> Vec<[u8; 20]> {
    if commit_obj.kind != GitObjectKind::Commit {
        return Vec::new();
    }
    let Ok(text) = std::str::from_utf8(&commit_obj.data) else {
        return Vec::new();
    };
    let mut parents = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            break;
        }
        if let Some(hex) = line.strip_prefix("parent ")
            && let Ok(oid) = parse_oid_hex(hex.trim())
        {
            parents.push(oid);
        }
    }
    parents
}

/// Flat map of normalized POSIX relative file path -> `(octal_mode, blob_oid)`.
pub type FlatGitTree = BTreeMap<String, (String, [u8; 20])>;

/// Recursively flattens a Git `commit` object's tree into `rel_path -> (mode, blob_oid)`.
///
/// # Errors
///
/// Fails closed if the commit or any referenced subtree object is missing or corrupt.
pub fn flatten_commit_tree(
    objects: &BTreeMap<[u8; 20], GitObject>,
    commit_oid: &[u8; 20],
) -> Result<FlatGitTree, GitGatewayError> {
    let commit = objects
        .get(commit_oid)
        .ok_or_else(|| GitGatewayError::MissingObject(oid_to_hex(commit_oid)))?;
    let root_tree_oid = extract_commit_tree_oid(commit)?;
    let mut out = BTreeMap::new();
    flatten_tree_recursive(objects, &root_tree_oid, "", 0, &mut out)?;
    Ok(out)
}

fn flatten_tree_recursive(
    objects: &BTreeMap<[u8; 20], GitObject>,
    tree_oid: &[u8; 20],
    prefix: &str,
    depth: usize,
    out: &mut FlatGitTree,
) -> Result<(), GitGatewayError> {
    if depth > 64 {
        return Err(GitGatewayError::InvalidPack(
            "git tree nesting exceeded max depth 64".to_owned(),
        ));
    }
    let tree = objects
        .get(tree_oid)
        .ok_or_else(|| GitGatewayError::MissingObject(oid_to_hex(tree_oid)))?;
    if tree.kind != GitObjectKind::Tree {
        return Err(GitGatewayError::InvalidPack(format!(
            "expected tree object {}, got {}",
            oid_to_hex(tree_oid),
            tree.kind.header_str()
        )));
    }
    for entry in parse_tree_entries(&tree.data)? {
        let rel = if prefix.is_empty() {
            entry.name.clone()
        } else {
            format!("{prefix}/{}", entry.name)
        };
        if entry.mode == "40000" || entry.mode == "040000" {
            flatten_tree_recursive(objects, &entry.oid, &rel, depth + 1, out)?;
        } else {
            out.insert(rel, (entry.mode, entry.oid));
        }
    }
    Ok(())
}

/// Builds a canonical nested Git `tree` hierarchy bottom-up from flat POSIX
/// relative file paths `rel_path -> (mode, blob_oid)`.
///
/// Returns `(root_tree_object, all_created_tree_objects)`.
#[must_use]
pub fn build_tree_hierarchy_from_files(files: &FlatGitTree) -> (GitObject, Vec<GitObject>) {
    #[derive(Default)]
    struct DirNode {
        files: BTreeMap<String, (String, [u8; 20])>,
        subdirs: BTreeMap<String, DirNode>,
    }

    fn insert_path(node: &mut DirNode, segments: &[&str], mode: String, oid: [u8; 20]) {
        match segments {
            [] => {}
            [leaf] => {
                node.files.insert((*leaf).to_owned(), (mode, oid));
            }
            [dir, rest @ ..] => {
                let child = node.subdirs.entry((*dir).to_owned()).or_default();
                insert_path(child, rest, mode, oid);
            }
        }
    }

    fn emit_tree(node: &DirNode, out: &mut Vec<GitObject>) -> GitObject {
        let mut entries = Vec::with_capacity(node.files.len() + node.subdirs.len());
        for (name, (mode, oid)) in &node.files {
            entries.push(TreeEntry {
                mode: mode.clone(),
                name: name.clone(),
                oid: *oid,
            });
        }
        for (name, child) in &node.subdirs {
            let child_tree = emit_tree(child, out);
            entries.push(TreeEntry {
                mode: "40000".to_owned(),
                name: name.clone(),
                oid: child_tree.oid(),
            });
        }
        let tree_obj = build_tree_object(&entries);
        out.push(tree_obj.clone());
        tree_obj
    }

    let mut root = DirNode::default();
    for (rel_path, (mode, oid)) in files {
        let segments: Vec<&str> = rel_path
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        insert_path(&mut root, &segments, mode.clone(), *oid);
    }
    let mut created = Vec::new();
    let root_obj = emit_tree(&root, &mut created);
    (root_obj, created)
}

/// Performs a pure Sans-I/O file-level 3-way merge of flat Git trees.
///
/// Returns `Ok(merged_tree)` when every path resolves deterministically without
/// conflicting edits, or `Err(conflicting_paths)` (sorted) fail-closed.
///
/// # Errors
///
/// Returns the sorted list of conflicting file paths if both `ours` and `theirs`
/// diverged from `base` on the same path with different content or mode.
pub fn three_way_merge_trees(
    base: &FlatGitTree,
    ours: &FlatGitTree,
    theirs: &FlatGitTree,
) -> Result<FlatGitTree, Vec<String>> {
    let mut all_paths: BTreeSet<&String> = BTreeSet::new();
    all_paths.extend(base.keys());
    all_paths.extend(ours.keys());
    all_paths.extend(theirs.keys());

    let mut merged = BTreeMap::new();
    let mut conflicts = Vec::new();
    for path in all_paths {
        let b = base.get(path);
        let o = ours.get(path);
        let t = theirs.get(path);
        if o == t {
            if let Some(val) = o {
                merged.insert(path.clone(), val.clone());
            }
        } else if o == b {
            if let Some(val) = t {
                merged.insert(path.clone(), val.clone());
            }
        } else if t == b {
            if let Some(val) = o {
                merged.insert(path.clone(), val.clone());
            }
        } else {
            conflicts.push(path.clone());
        }
    }

    if conflicts.is_empty() {
        Ok(merged)
    } else {
        Err(conflicts)
    }
}

/// Builds a canonical Git `commit` object.
#[must_use]
pub fn build_commit_object(
    tree_oid_hex: &str,
    parents: &[String],
    author: &str,
    committer: &str,
    message: &str,
) -> GitObject {
    let mut body = String::new();
    body.push_str("tree ");
    body.push_str(tree_oid_hex);
    body.push('\n');
    for parent in parents {
        body.push_str("parent ");
        body.push_str(parent);
        body.push('\n');
    }
    body.push_str("author ");
    body.push_str(author);
    body.push('\n');
    body.push_str("committer ");
    body.push_str(committer);
    body.push_str("\n\n");
    body.push_str(message);
    if !message.ends_with('\n') {
        body.push('\n');
    }
    GitObject::new(GitObjectKind::Commit, body.into_bytes())
}

/// Extracts referenced child OIDs (`tree`, `parent`, `object` in tags, or tree entries)
/// so `git-upload-pack` can pack the complete reachable object closure.
#[must_use]
pub fn extract_referenced_oids(obj: &GitObject) -> Vec<[u8; 20]> {
    let mut refs = Vec::new();
    match obj.kind {
        GitObjectKind::Commit | GitObjectKind::Tag => {
            if let Ok(text) = std::str::from_utf8(&obj.data) {
                for line in text.lines() {
                    if line.is_empty() {
                        break;
                    }
                    if let Some(hex) = line
                        .strip_prefix("tree ")
                        .or_else(|| line.strip_prefix("parent "))
                        .or_else(|| line.strip_prefix("object "))
                        && let Ok(oid) = parse_oid_hex(hex.trim())
                    {
                        refs.push(oid);
                    }
                }
            }
        }
        GitObjectKind::Tree => {
            let mut pos = 0;
            while pos < obj.data.len() {
                let Some(nul_rel) = obj.data[pos..].iter().position(|&b| b == 0) else {
                    break;
                };
                let oid_start = pos + nul_rel + 1;
                if oid_start + 20 > obj.data.len() {
                    break;
                }
                let mut oid = [0_u8; 20];
                oid.copy_from_slice(&obj.data[oid_start..oid_start + 20]);
                refs.push(oid);
                pos = oid_start + 20;
            }
        }
        GitObjectKind::Blob => {}
    }
    refs
}

// ============================================================================
// Packfile v2 Builder & Parser (`flate2` zlib + OFS_DELTA / REF_DELTA)
// ============================================================================

/// Builds a valid Git Packfile v2 with trailing 20-byte SHA-1 checksum.
///
/// # Errors
///
/// Returns [`GitGatewayError::InvalidPack`] if zlib compression fails or object
/// count overflows `u32`.
pub fn build_packfile_v2(objects: &[GitObject]) -> Result<Vec<u8>, GitGatewayError> {
    let count = u32::try_from(objects.len())
        .map_err(|_| GitGatewayError::InvalidPack("pack object count overflows u32".to_owned()))?;
    let mut out = Vec::with_capacity(12 + objects.len() * 64 + 20);
    out.extend_from_slice(b"PACK");
    out.extend_from_slice(&2_u32.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());

    for obj in objects {
        encode_pack_obj_header(obj.kind.pack_type_code(), obj.data.len(), &mut out);
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(&obj.data)
            .map_err(|e| GitGatewayError::InvalidPack(format!("zlib encode write: {e}")))?;
        let compressed = encoder
            .finish()
            .map_err(|e| GitGatewayError::InvalidPack(format!("zlib encode finish: {e}")))?;
        out.extend_from_slice(&compressed);
    }

    let checksum = sha1_digest(&out);
    out.extend_from_slice(&checksum);
    Ok(out)
}

fn encode_pack_obj_header(type_code: u8, mut size: usize, out: &mut Vec<u8>) {
    let low4 = u8::try_from(size & 0x0F).unwrap_or(0);
    let mut first = ((type_code & 0x07) << 4) | low4;
    size >>= 4;
    if size > 0 {
        first |= 0x80;
    }
    out.push(first);
    while size > 0 {
        let mut byte = u8::try_from(size & 0x7F).unwrap_or(0);
        size >>= 7;
        if size > 0 {
            byte |= 0x80;
        }
        out.push(byte);
    }
}

/// Entry byte-range metadata captured while parsing a Packfile v2, enabling
/// O(1) `Range-GET` reads and zero-decompress raw pack entry splicing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexedPackEntry {
    pub oid: [u8; 20],
    pub kind: GitObjectKind,
    pub entry_offset: u64,
    pub entry_len: u64,
    pub delta_base_oid: Option<[u8; 20]>,
}

/// Minimum uncompressed blob byte size before attempting Git `REF_DELTA` /
/// `OFS_DELTA` compression (avoids Range-GET RTT & CPU overhead on tiny files).
pub const DELTA_MIN_BLOB_BYTES: usize = 4 * 1024;

/// Maximum delta chain depth enforced by write-time `REF_DELTA` and compaction
/// `OFS_DELTA` (GOP keyframe cadence bounding worst-case `Range-GET` hops to <= 8).
pub const DELTA_MAX_CHAIN_DEPTH: usize = 8;

/// Output entry fed into [`build_packfile_v2_from_entries`]: either a pre-encoded
/// raw non-delta `(pack_obj_header + zlib_stream)` byte slice spliced verbatim
/// with zero zlib inflate/deflate, a fresh [`GitObject`], or a standard Git
/// `REF_DELTA` / `OFS_DELTA` entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PackOutputEntry {
    RawEncoded(Vec<u8>),
    Object(GitObject),
    RefDelta {
        target_oid: [u8; 20],
        base_oid: [u8; 20],
        delta: Vec<u8>,
    },
    OfsDelta {
        target_oid: [u8; 20],
        base_oid: [u8; 20],
        delta: Vec<u8>,
    },
}

/// Builds a Git Packfile v2 from a mix of zero-decompress raw pack slices,
/// standalone [`GitObject`]s, and `OBJ_REF_DELTA` / `OBJ_OFS_DELTA` entries.
///
/// # Errors
///
/// Returns [`GitGatewayError::InvalidPack`] if entry count overflows `u32`,
/// an `OfsDelta` references a base not yet emitted in this packfile, or zlib
/// encoding fails.
pub fn build_packfile_v2_from_entries(
    entries: &[PackOutputEntry],
) -> Result<Vec<u8>, GitGatewayError> {
    let count = u32::try_from(entries.len())
        .map_err(|_| GitGatewayError::InvalidPack("pack object count overflows u32".to_owned()))?;
    let mut out = Vec::with_capacity(12 + entries.len() * 64 + 20);
    out.extend_from_slice(b"PACK");
    out.extend_from_slice(&2_u32.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());

    let mut written_offsets: BTreeMap<[u8; 20], usize> = BTreeMap::new();

    for entry in entries {
        let entry_offset = out.len();
        match entry {
            PackOutputEntry::RawEncoded(raw) => out.extend_from_slice(raw),
            PackOutputEntry::Object(obj) => {
                written_offsets.insert(obj.oid(), entry_offset);
                encode_pack_obj_header(obj.kind.pack_type_code(), obj.data.len(), &mut out);
                zlib_compress_into(&obj.data, &mut out)?;
            }
            PackOutputEntry::RefDelta {
                target_oid,
                base_oid,
                delta,
            } => {
                written_offsets.insert(*target_oid, entry_offset);
                encode_pack_obj_header(7, delta.len(), &mut out);
                out.extend_from_slice(base_oid);
                zlib_compress_into(delta, &mut out)?;
            }
            PackOutputEntry::OfsDelta {
                target_oid,
                base_oid,
                delta,
            } => {
                let base_offset = written_offsets.get(base_oid).copied().ok_or_else(|| {
                    GitGatewayError::InvalidPack(format!(
                        "OFS_DELTA base {} must precede delta in packfile",
                        oid_to_hex(base_oid)
                    ))
                })?;
                let distance = entry_offset.checked_sub(base_offset).ok_or_else(|| {
                    GitGatewayError::InvalidPack("OFS_DELTA base offset exceeds entry".to_owned())
                })?;
                written_offsets.insert(*target_oid, entry_offset);
                encode_pack_obj_header(6, delta.len(), &mut out);
                encode_ofs_delta_distance(distance, &mut out);
                zlib_compress_into(delta, &mut out)?;
            }
        }
    }

    let checksum = sha1_digest(&out);
    out.extend_from_slice(&checksum);
    Ok(out)
}

fn zlib_compress_into(data: &[u8], out: &mut Vec<u8>) -> Result<(), GitGatewayError> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(data)
        .map_err(|e| GitGatewayError::InvalidPack(format!("zlib encode write: {e}")))?;
    let compressed = encoder
        .finish()
        .map_err(|e| GitGatewayError::InvalidPack(format!("zlib encode finish: {e}")))?;
    out.extend_from_slice(&compressed);
    Ok(())
}

fn encode_ofs_delta_distance(mut dist: usize, out: &mut Vec<u8>) {
    let mut buf = [0_u8; 16];
    let mut pos = buf.len() - 1;
    buf[pos] = u8::try_from(dist & 0x7F).unwrap_or(0);
    dist >>= 7;
    while dist > 0 {
        dist -= 1;
        pos -= 1;
        buf[pos] = 0x80 | u8::try_from(dist & 0x7F).unwrap_or(0);
        dist >>= 7;
    }
    out.extend_from_slice(&buf[pos..]);
}

/// Decodes a single packfile entry byte slice previously retrieved via
/// `PackStore::get_pack_range(pack_cas_ref, entry_offset, entry_len)` without
/// reading any other bytes from the packfile.
///
/// # Errors
///
/// Fails closed on truncated headers, corrupt zlib streams, or missing delta base.
pub fn decode_pack_entry_range(
    entry_bytes: &[u8],
    base: Option<&GitObject>,
) -> Result<GitObject, GitGatewayError> {
    let (type_code, expected_size, header_len) = decode_pack_obj_header(entry_bytes)?;
    let mut pos = header_len;
    match type_code {
        1..=4 => {
            let kind = GitObjectKind::from_pack_type_code(type_code)?;
            let (inflated, _consumed) =
                inflate_zlib_exact(&entry_bytes[pos..], expected_size, MAX_PACK_INFLATED_BYTES)?;
            Ok(GitObject::new(kind, inflated))
        }
        6 => {
            let (_neg_offset, ofs_len) = decode_ofs_delta_distance(&entry_bytes[pos..])?;
            pos += ofs_len;
            let (delta, _consumed) =
                inflate_zlib_exact(&entry_bytes[pos..], expected_size, MAX_PACK_INFLATED_BYTES)?;
            let base_obj = base.ok_or_else(|| {
                GitGatewayError::InvalidPack("OFS_DELTA range decode requires resolved base".into())
            })?;
            let reconstructed = apply_git_delta(&base_obj.data, &delta)?;
            Ok(GitObject::new(base_obj.kind, reconstructed))
        }
        7 => {
            if pos + 20 > entry_bytes.len() {
                return Err(GitGatewayError::InvalidPack(
                    "truncated REF_DELTA base OID in range".to_owned(),
                ));
            }
            pos += 20;
            let (delta, _consumed) =
                inflate_zlib_exact(&entry_bytes[pos..], expected_size, MAX_PACK_INFLATED_BYTES)?;
            let base_obj = base.ok_or_else(|| {
                GitGatewayError::InvalidPack("REF_DELTA range decode requires resolved base".into())
            })?;
            let reconstructed = apply_git_delta(&base_obj.data, &delta)?;
            Ok(GitObject::new(base_obj.kind, reconstructed))
        }
        other => Err(GitGatewayError::InvalidPack(format!(
            "unsupported pack entry type {other}"
        ))),
    }
}

/// Parses and validates a Git Packfile v2, returning both the decoded objects and
/// their exact byte-range index entries for O(1) `Range-GET` lookups.
///
/// # Errors
///
/// Fails closed on truncated packs, bad checksums, zip bombs, corrupt zlib streams,
/// or unresolvable delta bases.
#[allow(clippy::too_many_lines)]
pub fn parse_and_index_packfile_v2<F>(
    bytes: &[u8],
    external_base_resolver: F,
) -> Result<Vec<(GitObject, IndexedPackEntry)>, GitGatewayError>
where
    F: Fn(&[u8; 20]) -> Option<GitObject>,
{
    if bytes.len() < 32 {
        return Err(GitGatewayError::InvalidPack(
            "packfile shorter than 32-byte minimum".to_owned(),
        ));
    }
    if &bytes[0..4] != b"PACK" {
        return Err(GitGatewayError::InvalidPack(
            "missing PACK magic header".to_owned(),
        ));
    }
    let version = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if version != 2 {
        return Err(GitGatewayError::InvalidPack(format!(
            "unsupported packfile version {version} (expected 2)"
        )));
    }
    let obj_count = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    if obj_count > MAX_PACK_OBJECTS {
        return Err(GitGatewayError::InvalidPack(format!(
            "pack object count {obj_count} exceeds limit {MAX_PACK_OBJECTS}"
        )));
    }

    let payload_end = bytes.len() - 20;
    let expected_checksum = sha1_digest(&bytes[..payload_end]);
    if bytes[payload_end..] != expected_checksum {
        return Err(GitGatewayError::InvalidPack(
            "packfile trailing SHA-1 checksum mismatch".to_owned(),
        ));
    }

    let mut pos = 12_usize;
    let mut total_inflated = 0_usize;
    let mut by_offset: BTreeMap<usize, GitObject> = BTreeMap::new();
    let mut by_oid: BTreeMap<[u8; 20], GitObject> = BTreeMap::new();
    let mut pending_ref_deltas: Vec<(usize, usize, [u8; 20], Vec<u8>)> = Vec::new();
    let mut out = Vec::with_capacity(obj_count);

    for _ in 0..obj_count {
        let entry_offset = pos;
        let (type_code, expected_size, header_len) =
            decode_pack_obj_header(&bytes[pos..payload_end])?;
        pos += header_len;

        match type_code {
            1..=4 => {
                let kind = GitObjectKind::from_pack_type_code(type_code)?;
                let (inflated, consumed) = inflate_zlib_exact(
                    &bytes[pos..payload_end],
                    expected_size,
                    MAX_PACK_INFLATED_BYTES.saturating_sub(total_inflated),
                )?;
                pos += consumed;
                let entry_len = pos - entry_offset;
                total_inflated = total_inflated.saturating_add(inflated.len());
                let obj = GitObject::new(kind, inflated);
                let oid = obj.oid();
                by_offset.insert(entry_offset, obj.clone());
                by_oid.insert(oid, obj.clone());
                out.push((
                    obj,
                    IndexedPackEntry {
                        oid,
                        kind,
                        entry_offset: u64::try_from(entry_offset).unwrap_or(u64::MAX),
                        entry_len: u64::try_from(entry_len).unwrap_or(u64::MAX),
                        delta_base_oid: None,
                    },
                ));
            }
            6 => {
                // OBJ_OFS_DELTA
                let (neg_offset, ofs_len) = decode_ofs_delta_distance(&bytes[pos..payload_end])?;
                pos += ofs_len;
                let base_offset = entry_offset.checked_sub(neg_offset).ok_or_else(|| {
                    GitGatewayError::InvalidPack("OFS_DELTA negative offset underflow".to_owned())
                })?;
                let (delta, consumed) = inflate_zlib_exact(
                    &bytes[pos..payload_end],
                    expected_size,
                    MAX_PACK_INFLATED_BYTES.saturating_sub(total_inflated),
                )?;
                pos += consumed;
                let entry_len = pos - entry_offset;
                let base = by_offset.get(&base_offset).ok_or_else(|| {
                    GitGatewayError::InvalidPack(format!(
                        "OFS_DELTA base offset {base_offset} not found"
                    ))
                })?;
                let base_oid = base.oid();
                let base_kind = base.kind;
                let reconstructed = apply_git_delta(&base.data, &delta)?;
                total_inflated = total_inflated.saturating_add(reconstructed.len());
                if total_inflated > MAX_PACK_INFLATED_BYTES {
                    return Err(GitGatewayError::InvalidPack(
                        "inflated pack exceeds size budget".to_owned(),
                    ));
                }
                let obj = GitObject::new(base_kind, reconstructed);
                let oid = obj.oid();
                by_offset.insert(entry_offset, obj.clone());
                by_oid.insert(oid, obj.clone());
                out.push((
                    obj,
                    IndexedPackEntry {
                        oid,
                        kind: base_kind,
                        entry_offset: u64::try_from(entry_offset).unwrap_or(u64::MAX),
                        entry_len: u64::try_from(entry_len).unwrap_or(u64::MAX),
                        delta_base_oid: Some(base_oid),
                    },
                ));
            }
            7 => {
                // OBJ_REF_DELTA
                if pos + 20 > payload_end {
                    return Err(GitGatewayError::InvalidPack(
                        "truncated REF_DELTA base OID".to_owned(),
                    ));
                }
                let mut base_oid = [0_u8; 20];
                base_oid.copy_from_slice(&bytes[pos..pos + 20]);
                pos += 20;
                let (delta, consumed) = inflate_zlib_exact(
                    &bytes[pos..payload_end],
                    expected_size,
                    MAX_PACK_INFLATED_BYTES.saturating_sub(total_inflated),
                )?;
                pos += consumed;
                let entry_len = pos - entry_offset;
                if let Some(base) = by_oid
                    .get(&base_oid)
                    .cloned()
                    .or_else(|| external_base_resolver(&base_oid))
                {
                    let reconstructed = apply_git_delta(&base.data, &delta)?;
                    total_inflated = total_inflated.saturating_add(reconstructed.len());
                    if total_inflated > MAX_PACK_INFLATED_BYTES {
                        return Err(GitGatewayError::InvalidPack(
                            "inflated pack exceeds size budget".to_owned(),
                        ));
                    }
                    let obj = GitObject::new(base.kind, reconstructed);
                    let oid = obj.oid();
                    by_offset.insert(entry_offset, obj.clone());
                    by_oid.insert(oid, obj.clone());
                    out.push((
                        obj,
                        IndexedPackEntry {
                            oid,
                            kind: base.kind,
                            entry_offset: u64::try_from(entry_offset).unwrap_or(u64::MAX),
                            entry_len: u64::try_from(entry_len).unwrap_or(u64::MAX),
                            delta_base_oid: Some(base_oid),
                        },
                    ));
                } else {
                    pending_ref_deltas.push((entry_offset, entry_len, base_oid, delta));
                }
            }
            other => {
                return Err(GitGatewayError::InvalidPack(format!(
                    "unsupported pack entry type {other}"
                )));
            }
        }
    }

    // Resolve any forward-referenced REF_DELTA entries iteratively.
    let mut progress = true;
    while !pending_ref_deltas.is_empty() && progress {
        progress = false;
        let mut remaining = Vec::new();
        for (entry_offset, entry_len, base_oid, delta) in pending_ref_deltas {
            if let Some(base) = by_oid
                .get(&base_oid)
                .cloned()
                .or_else(|| external_base_resolver(&base_oid))
            {
                let reconstructed = apply_git_delta(&base.data, &delta)?;
                total_inflated = total_inflated.saturating_add(reconstructed.len());
                if total_inflated > MAX_PACK_INFLATED_BYTES {
                    return Err(GitGatewayError::InvalidPack(
                        "inflated pack exceeds size budget".to_owned(),
                    ));
                }
                let obj = GitObject::new(base.kind, reconstructed);
                let oid = obj.oid();
                by_oid.insert(oid, obj.clone());
                out.push((
                    obj,
                    IndexedPackEntry {
                        oid,
                        kind: base.kind,
                        entry_offset: u64::try_from(entry_offset).unwrap_or(u64::MAX),
                        entry_len: u64::try_from(entry_len).unwrap_or(u64::MAX),
                        delta_base_oid: Some(base_oid),
                    },
                ));
                progress = true;
            } else {
                remaining.push((entry_offset, entry_len, base_oid, delta));
            }
        }
        pending_ref_deltas = remaining;
    }

    if let Some((_, _, missing_oid, _)) = pending_ref_deltas.first() {
        return Err(GitGatewayError::MissingObject(oid_to_hex(missing_oid)));
    }

    if pos != payload_end {
        return Err(GitGatewayError::InvalidPack(format!(
            "unexpected trailing bytes in packfile ({} unparsed)",
            payload_end.saturating_sub(pos)
        )));
    }

    Ok(out)
}

/// Parses and validates a Git Packfile v2, verifying the `PACK` header, version 2,
/// trailing SHA-1 checksum, zlib streams, and resolving `OFS_DELTA` / `REF_DELTA`
/// objects.
///
/// # Errors
///
/// Fails closed on truncated packs, bad checksums, zip bombs, corrupt zlib streams,
/// or unresolvable delta bases.
pub fn parse_packfile_v2<F>(
    bytes: &[u8],
    external_base_resolver: F,
) -> Result<Vec<GitObject>, GitGatewayError>
where
    F: Fn(&[u8; 20]) -> Option<GitObject>,
{
    parse_and_index_packfile_v2(bytes, external_base_resolver)
        .map(|pairs| pairs.into_iter().map(|(obj, _)| obj).collect())
}

fn decode_pack_obj_header(slice: &[u8]) -> Result<(u8, usize, usize), GitGatewayError> {
    let Some(&first) = slice.first() else {
        return Err(GitGatewayError::InvalidPack(
            "unexpected EOF in pack object header".to_owned(),
        ));
    };
    let type_code = (first >> 4) & 0x07;
    let mut size = usize::from(first & 0x0F);
    let mut shift = 4_u32;
    let mut idx = 1_usize;
    let mut cont = (first & 0x80) != 0;
    while cont {
        let Some(&b) = slice.get(idx) else {
            return Err(GitGatewayError::InvalidPack(
                "truncated pack object varint size".to_owned(),
            ));
        };
        if shift >= usize::BITS {
            return Err(GitGatewayError::InvalidPack(
                "pack object size varint overflow".to_owned(),
            ));
        }
        size |= usize::from(b & 0x7F) << shift;
        shift += 7;
        idx += 1;
        cont = (b & 0x80) != 0;
    }
    Ok((type_code, size, idx))
}

fn decode_ofs_delta_distance(slice: &[u8]) -> Result<(usize, usize), GitGatewayError> {
    let Some(&first) = slice.first() else {
        return Err(GitGatewayError::InvalidPack(
            "unexpected EOF in OFS_DELTA offset".to_owned(),
        ));
    };
    let mut dist = usize::from(first & 0x7F);
    let mut idx = 1_usize;
    let mut byte = first;
    while (byte & 0x80) != 0 {
        let Some(&next) = slice.get(idx) else {
            return Err(GitGatewayError::InvalidPack(
                "truncated OFS_DELTA offset".to_owned(),
            ));
        };
        dist = dist
            .checked_add(1)
            .and_then(|v| v.checked_shl(7))
            .and_then(|v| v.checked_add(usize::from(next & 0x7F)))
            .ok_or_else(|| GitGatewayError::InvalidPack("OFS_DELTA offset overflow".to_owned()))?;
        byte = next;
        idx += 1;
    }
    Ok((dist, idx))
}

fn inflate_zlib_exact(
    input: &[u8],
    expected_len: usize,
    max_allowed_len: usize,
) -> Result<(Vec<u8>, usize), GitGatewayError> {
    if expected_len > max_allowed_len {
        return Err(GitGatewayError::InvalidPack(format!(
            "pack object size {expected_len} exceeds remaining budget {max_allowed_len}"
        )));
    }
    let mut decomp = Decompress::new(true);
    let mut out = Vec::with_capacity(expected_len.min(64 * 1024));
    let mut buf = [0_u8; 8192];

    loop {
        let in_offset = usize::try_from(decomp.total_in())
            .map_err(|_| GitGatewayError::InvalidPack("zlib input offset overflow".to_owned()))?;
        if in_offset > input.len() {
            return Err(GitGatewayError::InvalidPack(
                "zlib stream overran input".to_owned(),
            ));
        }
        let before_out = decomp.total_out();
        let status = decomp
            .decompress(&input[in_offset..], &mut buf, FlushDecompress::None)
            .map_err(|e| GitGatewayError::InvalidPack(format!("zlib inflate error: {e}")))?;
        let produced = usize::try_from(decomp.total_out().saturating_sub(before_out))
            .map_err(|_| GitGatewayError::InvalidPack("zlib output length overflow".to_owned()))?;
        if out.len().saturating_add(produced) > max_allowed_len {
            return Err(GitGatewayError::InvalidPack(
                "inflated object exceeds size budget".to_owned(),
            ));
        }
        out.extend_from_slice(&buf[..produced]);
        match status {
            FlateStatus::StreamEnd => break,
            FlateStatus::Ok => {
                if produced == 0 && in_offset == input.len() {
                    return Err(GitGatewayError::InvalidPack(
                        "truncated zlib stream in packfile".to_owned(),
                    ));
                }
            }
            FlateStatus::BufError => {
                return Err(GitGatewayError::InvalidPack(
                    "truncated or corrupt zlib stream (BufError)".to_owned(),
                ));
            }
        }
    }

    if out.len() != expected_len {
        return Err(GitGatewayError::InvalidPack(format!(
            "inflated length {} does not match header {}",
            out.len(),
            expected_len
        )));
    }
    let consumed = usize::try_from(decomp.total_in())
        .map_err(|_| GitGatewayError::InvalidPack("zlib consumed length overflow".to_owned()))?;
    Ok((out, consumed))
}

/// Applies standard Git packfile delta instructions (`OFS_DELTA` / `REF_DELTA`).
///
/// # Errors
///
/// Fails closed if base/target sizes mismatch or copy/insert slices run out of bounds.
pub fn apply_git_delta(base: &[u8], delta: &[u8]) -> Result<Vec<u8>, GitGatewayError> {
    let mut pos = 0_usize;
    let base_size = read_delta_varint(delta, &mut pos)?;
    if base_size != base.len() {
        return Err(GitGatewayError::InvalidPack(format!(
            "delta base size mismatch: header {base_size}, actual {}",
            base.len()
        )));
    }
    let target_size = read_delta_varint(delta, &mut pos)?;
    if target_size > MAX_PACK_INFLATED_BYTES {
        return Err(GitGatewayError::InvalidPack(
            "delta target size exceeds pack limit".to_owned(),
        ));
    }

    let mut out = Vec::with_capacity(target_size.min(64 * 1024));
    while pos < delta.len() {
        let cmd = delta[pos];
        pos += 1;
        if (cmd & 0x80) != 0 {
            // Copy from base
            let mut cp_off = 0_usize;
            let mut cp_size = 0_usize;
            for bit in 0..4 {
                if (cmd & (1 << bit)) != 0 {
                    let b = *delta.get(pos).ok_or_else(|| {
                        GitGatewayError::InvalidPack("truncated delta copy offset".to_owned())
                    })?;
                    pos += 1;
                    cp_off |= usize::from(b) << (bit * 8);
                }
            }
            for bit in 0..3 {
                if (cmd & (1 << (bit + 4))) != 0 {
                    let b = *delta.get(pos).ok_or_else(|| {
                        GitGatewayError::InvalidPack("truncated delta copy size".to_owned())
                    })?;
                    pos += 1;
                    cp_size |= usize::from(b) << (bit * 8);
                }
            }
            if cp_size == 0 {
                cp_size = 0x10000;
            }
            let end = cp_off.checked_add(cp_size).ok_or_else(|| {
                GitGatewayError::InvalidPack("delta copy range overflow".to_owned())
            })?;
            if end > base.len() {
                return Err(GitGatewayError::InvalidPack(
                    "delta copy out of base bounds".to_owned(),
                ));
            }
            out.extend_from_slice(&base[cp_off..end]);
        } else if cmd > 0 {
            // Insert literal bytes
            let len = usize::from(cmd);
            let end = pos
                .checked_add(len)
                .ok_or_else(|| GitGatewayError::InvalidPack("delta insert overflow".to_owned()))?;
            if end > delta.len() {
                return Err(GitGatewayError::InvalidPack(
                    "delta insert out of delta bounds".to_owned(),
                ));
            }
            out.extend_from_slice(&delta[pos..end]);
            pos = end;
        } else {
            return Err(GitGatewayError::InvalidPack(
                "reserved 0x00 instruction in git delta".to_owned(),
            ));
        }
    }

    if out.len() != target_size {
        return Err(GitGatewayError::InvalidPack(format!(
            "delta target size mismatch: expected {target_size}, got {}",
            out.len()
        )));
    }
    Ok(out)
}

fn read_delta_varint(delta: &[u8], pos: &mut usize) -> Result<usize, GitGatewayError> {
    let mut value = 0_usize;
    let mut shift = 0_u32;
    loop {
        let b = *delta
            .get(*pos)
            .ok_or_else(|| GitGatewayError::InvalidPack("truncated delta varint".to_owned()))?;
        *pos += 1;
        if shift >= usize::BITS {
            return Err(GitGatewayError::InvalidPack(
                "delta varint overflow".to_owned(),
            ));
        }
        value |= usize::from(b & 0x7F) << shift;
        shift += 7;
        if (b & 0x80) == 0 {
            return Ok(value);
        }
    }
}

fn write_delta_varint(mut value: usize, out: &mut Vec<u8>) {
    loop {
        let mut byte = u8::try_from(value & 0x7F).unwrap_or(0);
        value >>= 7;
        if value > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn hash_window16(window: &[u8]) -> usize {
    let lo = u64::from_le_bytes([
        window[0], window[1], window[2], window[3], window[4], window[5], window[6], window[7],
    ]);
    let hi = u64::from_le_bytes([
        window[8], window[9], window[10], window[11], window[12], window[13], window[14],
        window[15],
    ]);
    let mut h = lo.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ hi.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 30;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 31;
    usize::try_from(h).unwrap_or_else(|_| usize::try_from(h & 0xFFFF_FFFF).unwrap_or(0))
}

fn emit_delta_insert(bytes: &[u8], out: &mut Vec<u8>) {
    for chunk in bytes.chunks(127) {
        out.push(u8::try_from(chunk.len()).unwrap_or(127));
        out.extend_from_slice(chunk);
    }
}

fn emit_delta_copy(mut offset: usize, mut length: usize, out: &mut Vec<u8>) {
    while length > 0 {
        let chunk = length.min(0x10000);
        let mut cmd = 0x80_u8;
        let mut payload = [0_u8; 7];
        let mut p_len = 0_usize;

        for bit in 0..4 {
            let b = u8::try_from((offset >> (bit * 8)) & 0xFF).unwrap_or(0);
            if b != 0 {
                cmd |= 1 << bit;
                payload[p_len] = b;
                p_len += 1;
            }
        }
        // Git encodes a 64 KiB (0x10000) copy with all 3 size bits cleared.
        let enc_size = if chunk == 0x10000 { 0 } else { chunk };
        for bit in 0..3 {
            let b = u8::try_from((enc_size >> (bit * 8)) & 0xFF).unwrap_or(0);
            if b != 0 {
                cmd |= 1 << (bit + 4);
                payload[p_len] = b;
                p_len += 1;
            }
        }
        out.push(cmd);
        out.extend_from_slice(&payload[..p_len]);
        offset += chunk;
        length -= chunk;
    }
}

/// Pure-Rust standard Git packfile delta encoder (`O(base.len() + target.len())`)
/// producing byte-exact `OBJ_OFS_DELTA` / `OBJ_REF_DELTA` instruction streams
/// compatible with `git unpack-objects`, `git index-pack`, and [`apply_git_delta`].
#[must_use]
pub fn encode_git_delta(base: &[u8], target: &[u8]) -> Vec<u8> {
    const WINDOW: usize = 16;
    const SLOTS_PER_BUCKET: usize = 4;

    let mut out = Vec::with_capacity((target.len() / 4).clamp(32, 64 * 1024));
    write_delta_varint(base.len(), &mut out);
    write_delta_varint(target.len(), &mut out);

    if target.is_empty() {
        return out;
    }
    if base.len() < WINDOW || target.len() < WINDOW {
        emit_delta_insert(target, &mut out);
        return out;
    }

    let bucket_count = (base.len() / WINDOW).next_power_of_two().clamp(64, 1 << 17);
    let bucket_mask = bucket_count - 1;
    let mut table = vec![0_u32; bucket_count * SLOTS_PER_BUCKET];

    // Index non-overlapping 16-byte chunks of `base` (capped below 4 GiB offset limit).
    let max_indexable = base.len().min(u32::MAX as usize - 1);
    let mut b_off = 0_usize;
    while b_off + WINDOW <= max_indexable {
        let bucket = (hash_window16(&base[b_off..b_off + WINDOW]) & bucket_mask) * SLOTS_PER_BUCKET;
        let stored = u32::try_from(b_off + 1).unwrap_or(u32::MAX);
        let mut placed = false;
        for slot in &mut table[bucket..bucket + SLOTS_PER_BUCKET] {
            if *slot == 0 {
                *slot = stored;
                placed = true;
                break;
            }
        }
        if !placed {
            let victim = (b_off / WINDOW) & (SLOTS_PER_BUCKET - 1);
            table[bucket + victim] = stored;
        }
        b_off += WINDOW;
    }

    let mut t = 0_usize;
    let mut lit_start = 0_usize;
    let mut miss_streak = 0_usize;

    while t + WINDOW <= target.len() {
        let win = &target[t..t + WINDOW];
        let bucket = (hash_window16(win) & bucket_mask) * SLOTS_PER_BUCKET;

        let mut best_len = 0_usize;
        let mut best_base_start = 0_usize;
        let mut best_target_start = 0_usize;

        for &raw in &table[bucket..bucket + SLOTS_PER_BUCKET] {
            if raw == 0 {
                break;
            }
            let cand = (raw as usize) - 1;
            if &base[cand..cand + WINDOW] != win {
                continue;
            }
            let mut back = 0_usize;
            while cand > back
                && t > lit_start + back
                && base[cand - 1 - back] == target[t - 1 - back]
            {
                back += 1;
            }
            let mut fwd = WINDOW;
            while cand + fwd < base.len()
                && t + fwd < target.len()
                && base[cand + fwd] == target[t + fwd]
            {
                fwd += 1;
            }
            let total = back + fwd;
            if total > best_len {
                best_len = total;
                best_base_start = cand - back;
                best_target_start = t - back;
                if cand + fwd == base.len() || t + fwd == target.len() {
                    break;
                }
            }
        }

        if best_len >= WINDOW {
            if best_target_start > lit_start {
                emit_delta_insert(&target[lit_start..best_target_start], &mut out);
            }
            emit_delta_copy(best_base_start, best_len, &mut out);
            t = best_target_start + best_len;
            lit_start = t;
            miss_streak = 0;
        } else {
            miss_streak += 1;
            t += if miss_streak > 64 { 4 } else { 1 };
        }
    }

    if lit_start < target.len() {
        emit_delta_insert(&target[lit_start..], &mut out);
    }

    out
}

/// Attempts write-time path-aware `OBJ_REF_DELTA` encoding of `target` against
/// `base_oid`/`base_data`, respecting [`DELTA_MIN_BLOB_BYTES`], bounded GOP
/// chain depth [`DELTA_MAX_CHAIN_DEPTH`], and a strict >= 40% raw size savings
/// gate. Falls back to standalone [`PackOutputEntry::Object`] otherwise.
#[must_use]
pub fn try_encode_blob_ref_delta(
    base_oid: [u8; 20],
    base_data: &[u8],
    base_depth: usize,
    target: &GitObject,
) -> PackOutputEntry {
    if target.kind == GitObjectKind::Blob
        && base_depth < DELTA_MAX_CHAIN_DEPTH
        && target.data.len() >= DELTA_MIN_BLOB_BYTES
        && base_data.len() >= DELTA_MIN_BLOB_BYTES
        && target.data.len() <= base_data.len().saturating_mul(4)
        && base_data.len() <= target.data.len().saturating_mul(4)
    {
        let delta = encode_git_delta(base_data, &target.data);
        if delta.len().saturating_mul(10) < target.data.len().saturating_mul(6) {
            return PackOutputEntry::RefDelta {
                target_oid: target.oid(),
                base_oid,
                delta,
            };
        }
    }
    PackOutputEntry::Object(target.clone())
}

// ============================================================================
// Git pkt-line Framing (`0000` flush, `0001` delim)
// ============================================================================

/// Parsed Git wire protocol pkt-line frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PktLine {
    Flush,
    Delim,
    Data(Vec<u8>),
}

/// Encodes a single data pkt-line (`%04x` hex length including 4-byte prefix).
///
/// # Errors
///
/// Returns [`GitGatewayError::InvalidPktLine`] if `payload.len() > MAX_PKT_LINE_DATA`.
pub fn encode_pkt_line(payload: &[u8]) -> Result<Vec<u8>, GitGatewayError> {
    if payload.len() > MAX_PKT_LINE_DATA {
        return Err(GitGatewayError::InvalidPktLine(format!(
            "pkt-line payload too large ({} bytes)",
            payload.len()
        )));
    }
    let total = payload.len() + 4;
    let mut out = Vec::with_capacity(total);
    let header = format!("{total:04x}");
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Appends a `0000` flush packet.
pub fn push_flush_pkt(out: &mut Vec<u8>) {
    out.extend_from_slice(b"0000");
}

/// Appends a `0001` delimiter packet.
pub fn push_delim_pkt(out: &mut Vec<u8>) {
    out.extend_from_slice(b"0001");
}

/// Parses pkt-lines from `input` until the first `0000` flush packet (or EOF when
/// `stop_at_flush == false`), returning `(lines, remaining_trailing_bytes)`.
///
/// # Errors
///
/// Fails closed on truncated headers, invalid hex length prefixes, or truncated payloads.
pub fn parse_pkt_lines(
    input: &[u8],
    stop_at_flush: bool,
) -> Result<(Vec<PktLine>, &[u8]), GitGatewayError> {
    let mut pos = 0_usize;
    let mut lines = Vec::new();
    while pos < input.len() {
        if pos + 4 > input.len() {
            return Err(GitGatewayError::InvalidPktLine(
                "truncated 4-byte pkt-line length header".to_owned(),
            ));
        }
        let len_str = std::str::from_utf8(&input[pos..pos + 4])
            .map_err(|_| GitGatewayError::InvalidPktLine("non-UTF8 pkt-line length".to_owned()))?;
        let pkt_len = usize::from_str_radix(len_str, 16).map_err(|_| {
            GitGatewayError::InvalidPktLine(format!("invalid hex pkt-line length {len_str:?}"))
        })?;
        pos += 4;

        match pkt_len {
            0 => {
                lines.push(PktLine::Flush);
                if stop_at_flush {
                    return Ok((lines, &input[pos..]));
                }
            }
            1 => {
                lines.push(PktLine::Delim);
            }
            2 | 3 => {
                return Err(GitGatewayError::InvalidPktLine(format!(
                    "reserved pkt-line length {pkt_len}"
                )));
            }
            n => {
                let data_len = n - 4;
                if pos + data_len > input.len() {
                    return Err(GitGatewayError::InvalidPktLine(format!(
                        "pkt-line payload truncated (need {data_len}, have {})",
                        input.len() - pos
                    )));
                }
                lines.push(PktLine::Data(input[pos..pos + data_len].to_vec()));
                pos += data_len;
            }
        }
    }
    Ok((lines, &input[pos..]))
}

// ============================================================================
// Smart HTTP Wire Endpoints (`info/refs`, `git-receive-pack`, `git-upload-pack`)
// ============================================================================

/// Supported Smart HTTP services.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GitService {
    UploadPack,
    ReceivePack,
}

impl GitService {
    /// Parses the `?service=` query parameter fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`GitGatewayError::InvalidService`] for anything other than
    /// `git-upload-pack` or `git-receive-pack`.
    pub fn parse(raw: &str) -> Result<Self, GitGatewayError> {
        match raw.trim() {
            "git-upload-pack" => Ok(Self::UploadPack),
            "git-receive-pack" => Ok(Self::ReceivePack),
            other => Err(GitGatewayError::InvalidService(other.to_owned())),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UploadPack => "git-upload-pack",
            Self::ReceivePack => "git-receive-pack",
        }
    }

    #[must_use]
    pub const fn advertisement_content_type(self) -> &'static str {
        match self {
            Self::UploadPack => "application/x-git-upload-pack-advertisement",
            Self::ReceivePack => "application/x-git-receive-pack-advertisement",
        }
    }

    #[must_use]
    pub const fn result_content_type(self) -> &'static str {
        match self {
            Self::UploadPack => "application/x-git-upload-pack-result",
            Self::ReceivePack => "application/x-git-receive-pack-result",
        }
    }
}

/// Validated ref-update command parsed from a `git-receive-pack` request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReceivePackCommand {
    pub old_oid: String,
    pub new_oid: String,
    pub ref_name: String,
}

/// Validates a Git ref name fail-closed against traversal, whitespace, and control chars.
///
/// # Errors
///
/// Returns [`GitGatewayError::InvalidRefName`] if the ref name violates Git ref rules.
pub fn validate_git_ref_name(ref_name: &str) -> Result<(), GitGatewayError> {
    let ends_with_lock = std::path::Path::new(ref_name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("lock"));
    if !ref_name.starts_with("refs/")
        || ref_name.ends_with('/')
        || ends_with_lock
        || ref_name.contains("..")
        || ref_name.contains("//")
        || ref_name.contains("@{")
        || ref_name.contains('\\')
        || ref_name
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'['))
    {
        return Err(GitGatewayError::InvalidRefName(ref_name.to_owned()));
    }
    Ok(())
}

/// Raw Smart HTTP wire response returned to the HTTP server layer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmartHttpResponse {
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

/// Advertised ref entry for `GET /git/{owner}/{repo}.git/info/refs`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdvertisedRef {
    pub ref_name: String,
    pub oid: String,
}

/// Encodes a Smart HTTP `GET .../info/refs?service=...` response advertising
/// standard refs (`refs/heads/*`, `refs/changes/<id>/head`, `refs/mabox/steps/<branch>/*`,
/// `refs/notes/mabox`, and synthesized read-only `refs/live/<branch>`).
///
/// # Errors
///
/// Returns [`GitGatewayError::InvalidPktLine`] if any ref line exceeds pkt-line bounds.
pub fn encode_info_refs_response(
    service: GitService,
    default_branch: &str,
    refs: &[AdvertisedRef],
) -> Result<SmartHttpResponse, GitGatewayError> {
    let mut body = Vec::new();
    let banner = format!("# service={}\n", service.as_str());
    body.extend_from_slice(&encode_pkt_line(banner.as_bytes())?);
    push_flush_pkt(&mut body);

    let default_ref = format!("refs/heads/{default_branch}");
    let head_oid = refs
        .iter()
        .find(|r| r.ref_name == default_ref)
        .map(|r| r.oid.as_str());

    let caps = match service {
        GitService::UploadPack => {
            if head_oid.is_some() {
                format!(
                    "multi_ack_detailed no-done side-band-64k ofs-delta shallow symref=HEAD:{default_ref} agent=mabox-git/0.2"
                )
            } else {
                "multi_ack_detailed no-done side-band-64k ofs-delta shallow agent=mabox-git/0.2"
                    .to_owned()
            }
        }
        GitService::ReceivePack => {
            "report-status delete-refs atomic ofs-delta agent=mabox-git/0.2".to_owned()
        }
    };

    let mut ordered: Vec<(&str, &str)> = Vec::new();
    if let Some(oid) = head_oid {
        ordered.push(("HEAD", oid));
    }
    let mut dedup: BTreeMap<&str, &str> = BTreeMap::new();
    for r in refs {
        // Advertise only valid 40-char SHA-1 refs on the wire.
        if parse_oid_hex(&r.oid).is_ok() {
            dedup.entry(r.ref_name.as_str()).or_insert(r.oid.as_str());
        }
    }
    for (name, oid) in dedup {
        ordered.push((name, oid));
    }

    if ordered.is_empty() {
        let line = format!("{ZERO_OID} capabilities^{{}}\0{caps}\n");
        body.extend_from_slice(&encode_pkt_line(line.as_bytes())?);
    } else {
        for (idx, (ref_name, oid)) in ordered.iter().enumerate() {
            let line = if idx == 0 {
                format!("{oid} {ref_name}\0{caps}\n")
            } else {
                format!("{oid} {ref_name}\n")
            };
            body.extend_from_slice(&encode_pkt_line(line.as_bytes())?);
        }
    }
    push_flush_pkt(&mut body);

    Ok(SmartHttpResponse {
        content_type: service.advertisement_content_type(),
        body,
    })
}

/// Outcome of a `git-receive-pack` push processed via Per-Ref CAS + immutable Pack/WAL.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReceivePackOutcome {
    pub response: SmartHttpResponse,
    pub committed: bool,
    pub pack_cas_ref: Option<String>,
    pub updated_refs: Vec<String>,
    pub rejected_refs: Vec<(String, String)>,
}

/// Stateless cloud-native Git Smart HTTP gateway backed by [`SqliteForgeStore`]
/// (Per-Ref CAS + `git_wal`) and [`PackStore`] (immutable CAS + CHBL hot cache).
pub struct GitGateway;

/// Summary returned by [`GitGateway::compact_repo_packs`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PackCompactionReport {
    pub compacted: bool,
    pub new_pack_cas_ref: Option<String>,
    pub surviving_objects: usize,
    pub spliced_raw_objects: usize,
    pub delta_compressed_objects: usize,
    pub reclaimed_packs: usize,
    pub reclaimed_bytes: u64,
}

const MAX_DELTA_CHAIN_DEPTH: usize = 64;

fn kind_as_str(kind: GitObjectKind) -> &'static str {
    kind.header_str()
}

fn indexed_entries_to_records(
    repo_id: &str,
    pack_cas_ref: &str,
    cohort: PackTtlCohort,
    indexed: &[IndexedPackEntry],
) -> Vec<GitObjectIndexEntry> {
    let cohort_str = cohort.storage_prefix().to_owned();
    indexed
        .iter()
        .map(|entry| GitObjectIndexEntry {
            repo_id: repo_id.to_owned(),
            oid: oid_to_hex(&entry.oid),
            pack_cas_ref: pack_cas_ref.to_owned(),
            entry_offset: entry.entry_offset,
            entry_len: entry.entry_len,
            object_kind: kind_as_str(entry.kind).to_owned(),
            delta_base_oid: entry.delta_base_oid.as_ref().map(oid_to_hex),
            cohort: cohort_str.clone(),
        })
        .collect()
}

impl GitGateway {
    /// Collects all advertised refs for a repository (persisted `git_refs`,
    /// projected `refs/changes/<id>/head`, and virtual `refs/live/<branch>`).
    ///
    /// # Errors
    ///
    /// Returns [`GitGatewayError::Store`] on database failure.
    pub fn collect_advertised_refs(
        store: &SqliteForgeStore,
        repo_id: &str,
        live_refs: &[AdvertisedRef],
    ) -> Result<Vec<AdvertisedRef>, GitGatewayError> {
        let mut by_name: BTreeMap<String, String> = BTreeMap::new();

        for rec in store
            .list_git_refs(repo_id)
            .map_err(GitGatewayError::Store)?
        {
            by_name.insert(rec.ref_name, rec.oid);
        }

        // Project `refs/changes/<change_id>/head` when head SHA is a valid 40-char SHA-1.
        for change in store
            .list_changes(Some(repo_id))
            .map_err(GitGatewayError::Store)?
        {
            if parse_oid_hex(&change.head_commit_sha).is_ok() {
                let ref_name = format!("refs/changes/{}/head", change.change_id);
                by_name.entry(ref_name).or_insert(change.head_commit_sha);
            }
        }

        // Overlay on-demand synthesized read-only `refs/live/<branch>`.
        for live in live_refs {
            if parse_oid_hex(&live.oid).is_ok() {
                by_name.insert(live.ref_name.clone(), live.oid.clone());
            }
        }

        Ok(by_name
            .into_iter()
            .map(|(ref_name, oid)| AdvertisedRef { ref_name, oid })
            .collect())
    }

    /// Loads all Git objects across a repository's immutable WAL pack sequence.
    ///
    /// # Errors
    ///
    /// Returns [`GitGatewayError`] if WAL reading, pack hydration, or pack parsing fails.
    pub async fn load_repo_objects(
        store: &SqliteForgeStore,
        pack_store: &PackStore,
        repo_id: &str,
    ) -> Result<BTreeMap<[u8; 20], GitObject>, GitGatewayError> {
        let wal = store
            .list_git_wal(repo_id)
            .map_err(GitGatewayError::Store)?;
        let mut objects: BTreeMap<[u8; 20], GitObject> = BTreeMap::new();
        let mut seen_packs: BTreeSet<String> = BTreeSet::new();

        for entry in wal {
            let normalized = entry
                .pack_cas_ref
                .strip_prefix("cas://")
                .unwrap_or(&entry.pack_cas_ref);
            if extract_pack_sha256(normalized).is_none()
                || !seen_packs.insert(normalized.to_owned())
            {
                continue;
            }
            let pack_bytes = pack_store
                .get_pack(normalized)
                .await
                .map_err(GitGatewayError::PackStore)?;
            let parsed = parse_and_index_packfile_v2(&pack_bytes, |oid| objects.get(oid).cloned())?;
            let cohort = crate::pack_store::pack_cohort_from_key(normalized);
            let mut idx_entries = Vec::with_capacity(parsed.len());
            for (obj, idx) in parsed {
                idx_entries.push(idx);
                objects.insert(obj.oid(), obj);
            }
            let records = indexed_entries_to_records(repo_id, normalized, cohort, &idx_entries);
            let _ = store.upsert_git_object_index(&records, false);
        }
        Ok(objects)
    }

    /// Returns the delta-chain depth of `oid` in `git_object_index` (`0` for
    /// standalone keyframes, `1..=MAX_DELTA_CHAIN_DEPTH` for deltas) using O(depth)
    /// SQLite lookups with zero object-store I/O.
    ///
    /// # Errors
    ///
    /// Returns [`GitGatewayError::Store`] on SQLite lookup failures.
    pub fn delta_chain_depth(
        store: &SqliteForgeStore,
        repo_id: &str,
        oid: &[u8; 20],
    ) -> Result<usize, GitGatewayError> {
        let mut cur_hex = oid_to_hex(oid);
        let mut depth = 0_usize;
        let mut seen: BTreeSet<String> = BTreeSet::new();
        while depth < MAX_DELTA_CHAIN_DEPTH && seen.insert(cur_hex.clone()) {
            let Some(idx) = store
                .get_git_object_index(repo_id, &cur_hex)
                .map_err(GitGatewayError::Store)?
            else {
                break;
            };
            let Some(base_hex) = idx.delta_base_oid else {
                break;
            };
            depth += 1;
            cur_hex = base_hex;
        }
        Ok(depth)
    }

    /// Flattens a commit's full path -> `(mode, blob_oid)` map using ONLY O(trees)
    /// indexed `Range-GET` reads (never fetches or inflates any blobs, zero full-WAL
    /// replay!).
    ///
    /// # Errors
    ///
    /// Returns [`GitGatewayError`] on range read or malformed tree objects.
    pub async fn flatten_commit_tree_indexed(
        store: &SqliteForgeStore,
        pack_store: &PackStore,
        repo_id: &str,
        commit_oid: &[u8; 20],
        cache: &mut BTreeMap<[u8; 20], GitObject>,
    ) -> Result<Option<BTreeMap<String, (String, [u8; 20])>>, GitGatewayError> {
        let Some(commit_obj) =
            Self::read_object_by_oid(store, pack_store, repo_id, commit_oid, cache).await?
        else {
            return Ok(None);
        };
        let root_tree_oid = extract_commit_tree_oid(&commit_obj)?;
        let mut files = BTreeMap::new();
        let mut queue: VecDeque<([u8; 20], String)> =
            VecDeque::from([(root_tree_oid, String::new())]);
        while let Some((tree_oid, prefix)) = queue.pop_front() {
            let Some(tree_obj) =
                Self::read_object_by_oid(store, pack_store, repo_id, &tree_oid, cache).await?
            else {
                return Err(GitGatewayError::MissingObject(oid_to_hex(&tree_oid)));
            };
            if tree_obj.kind != GitObjectKind::Tree {
                return Err(GitGatewayError::InvalidPack(format!(
                    "expected tree object for {}",
                    oid_to_hex(&tree_oid)
                )));
            }
            for entry in parse_tree_entries(&tree_obj.data)? {
                let path = if prefix.is_empty() {
                    entry.name
                } else {
                    format!("{prefix}/{}", entry.name)
                };
                if entry.mode == "40000" || entry.mode == "040000" {
                    queue.push_back((entry.oid, path));
                } else {
                    files.insert(path, (entry.mode, entry.oid));
                }
            }
        }
        Ok(Some(files))
    }

    /// Stores a packfile into [`PackStore`] under an ADR-021 [`PackTtlCohort`]
    /// and persists its byte-range index entries into `git_object_index` for
    /// O(1) `Range-GET` lookups & zero-decompress pack splicing. Automatically
    /// resolves any external `OBJ_REF_DELTA` bases via O(1) `Range-GET`.
    ///
    /// # Errors
    ///
    /// Returns [`GitGatewayError`] if pack parsing, CAS storage, or SQLite indexing fails.
    pub async fn store_and_index_pack(
        store: &SqliteForgeStore,
        pack_store: &PackStore,
        repo_id: &str,
        pack_bytes: &[u8],
        cohort: PackTtlCohort,
        warm_hot_cache: bool,
    ) -> Result<StoredPackMeta, GitGatewayError> {
        let mut cache: BTreeMap<[u8; 20], GitObject> = BTreeMap::new();
        Self::store_and_index_pack_with_bases(
            store,
            pack_store,
            repo_id,
            pack_bytes,
            cohort,
            warm_hot_cache,
            &mut cache,
        )
        .await
    }

    /// Like [`Self::store_and_index_pack`], reusing caller-supplied `external_cache`
    /// to resolve any external `OBJ_REF_DELTA` bases with zero redundant I/O.
    ///
    /// # Errors
    ///
    /// Returns [`GitGatewayError`] if pack parsing, base resolution, CAS storage,
    /// or SQLite indexing fails.
    pub async fn store_and_index_pack_with_bases(
        store: &SqliteForgeStore,
        pack_store: &PackStore,
        repo_id: &str,
        pack_bytes: &[u8],
        cohort: PackTtlCohort,
        warm_hot_cache: bool,
        external_cache: &mut BTreeMap<[u8; 20], GitObject>,
    ) -> Result<StoredPackMeta, GitGatewayError> {
        let parsed =
            match parse_and_index_packfile_v2(pack_bytes, |oid| external_cache.get(oid).cloned()) {
                Ok(v) => v,
                Err(GitGatewayError::MissingObject(_)) => {
                    let mut attempts = 0_usize;
                    loop {
                        match parse_and_index_packfile_v2(pack_bytes, |oid| {
                            external_cache.get(oid).cloned()
                        }) {
                            Ok(v) => break v,
                            Err(GitGatewayError::MissingObject(missing_hex)) if attempts < 64 => {
                                attempts += 1;
                                let missing_oid = parse_oid_hex(&missing_hex)?;
                                if Self::read_object_by_oid(
                                    store,
                                    pack_store,
                                    repo_id,
                                    &missing_oid,
                                    external_cache,
                                )
                                .await?
                                .is_none()
                                {
                                    return Err(GitGatewayError::MissingObject(missing_hex));
                                }
                            }
                            Err(err) => return Err(err),
                        }
                    }
                }
                Err(err) => return Err(err),
            };
        let indexed: Vec<IndexedPackEntry> = parsed.into_iter().map(|(_, idx)| idx).collect();
        let meta = pack_store
            .put_pack_with_cohort(pack_bytes, cohort, warm_hot_cache)
            .await
            .map_err(GitGatewayError::PackStore)?;
        let records = indexed_entries_to_records(repo_id, &meta.pack_cas_ref, cohort, &indexed);
        store
            .upsert_git_object_index(&records, false)
            .map_err(GitGatewayError::Store)?;
        Ok(meta)
    }

    /// Builds pack entries for a set of new blobs (paired with optional previous
    /// same-path blob OIDs) plus non-blob objects, applying write-time path-aware
    /// `OBJ_REF_DELTA` with bounded GOP depth [`DELTA_MAX_CHAIN_DEPTH`].
    ///
    /// # Errors
    ///
    /// Returns [`GitGatewayError`] on index or `Range-GET` base lookup failures.
    pub async fn build_path_aware_pack_entries(
        store: &SqliteForgeStore,
        pack_store: &PackStore,
        repo_id: &str,
        blobs_with_prev_oid: &[(GitObject, Option<[u8; 20]>)],
        other_objects: &[GitObject],
        base_cache: &mut BTreeMap<[u8; 20], GitObject>,
    ) -> Result<Vec<PackOutputEntry>, GitGatewayError> {
        let mut entries = Vec::with_capacity(blobs_with_prev_oid.len() + other_objects.len());
        let mut seen: BTreeSet<[u8; 20]> = BTreeSet::new();

        for (blob, prev_oid_opt) in blobs_with_prev_oid {
            let oid = blob.oid();
            if !seen.insert(oid) {
                continue;
            }
            if let Some(prev_oid) = prev_oid_opt
                && *prev_oid != oid
                && blob.kind == GitObjectKind::Blob
                && blob.data.len() >= DELTA_MIN_BLOB_BYTES
            {
                let base_depth = Self::delta_chain_depth(store, repo_id, prev_oid)?;
                if base_depth < DELTA_MAX_CHAIN_DEPTH
                    && let Some(prev_obj) =
                        Self::read_object_by_oid(store, pack_store, repo_id, prev_oid, base_cache)
                            .await?
                {
                    entries.push(try_encode_blob_ref_delta(
                        *prev_oid,
                        &prev_obj.data,
                        base_depth,
                        blob,
                    ));
                    continue;
                }
            }
            entries.push(PackOutputEntry::Object(blob.clone()));
        }

        for obj in other_objects {
            let oid = obj.oid();
            if seen.insert(oid) {
                entries.push(PackOutputEntry::Object(obj.clone()));
            }
        }
        Ok(entries)
    }

    /// Ensures legacy unindexed WAL packs (e.g., packs seeded directly via
    /// `put_pack` + `cas_update_git_ref`) have their object offsets recorded
    /// in `git_object_index`. Does zero work when `git_object_index` is already
    /// populated or WAL is empty.
    async fn backfill_index_if_empty(
        store: &SqliteForgeStore,
        pack_store: &PackStore,
        repo_id: &str,
        cache: &mut BTreeMap<[u8; 20], GitObject>,
    ) -> Result<(), GitGatewayError> {
        if store
            .has_any_indexed_git_objects(repo_id)
            .map_err(GitGatewayError::Store)?
        {
            return Ok(());
        }
        let wal = store
            .list_git_wal(repo_id)
            .map_err(GitGatewayError::Store)?;
        if wal.iter().all(|e| {
            extract_pack_sha256(
                e.pack_cas_ref
                    .strip_prefix("cas://")
                    .unwrap_or(&e.pack_cas_ref),
            )
            .is_none()
        }) {
            return Ok(());
        }
        let loaded = Self::load_repo_objects(store, pack_store, repo_id).await?;
        cache.extend(loaded);
        Ok(())
    }

    /// O(1) indexed object read via `PackStore::get_pack_range` (zero full-pack
    /// download and zero WAL replay!). Resolves `OFS_DELTA`/`REF_DELTA` chains
    /// iteratively up to [`MAX_DELTA_CHAIN_DEPTH`].
    ///
    /// # Errors
    ///
    /// Returns [`GitGatewayError`] on range read, decode, or delta cycle failures.
    pub async fn read_object_by_oid(
        store: &SqliteForgeStore,
        pack_store: &PackStore,
        repo_id: &str,
        oid: &[u8; 20],
        cache: &mut BTreeMap<[u8; 20], GitObject>,
    ) -> Result<Option<GitObject>, GitGatewayError> {
        if let Some(hit) = cache.get(oid) {
            return Ok(Some(hit.clone()));
        }
        let oid_hex = oid_to_hex(oid);
        let mut idx_opt = store
            .get_git_object_index(repo_id, &oid_hex)
            .map_err(GitGatewayError::Store)?;
        if idx_opt.is_none() {
            Self::backfill_index_if_empty(store, pack_store, repo_id, cache).await?;
            if let Some(hit) = cache.get(oid) {
                return Ok(Some(hit.clone()));
            }
            idx_opt = store
                .get_git_object_index(repo_id, &oid_hex)
                .map_err(GitGatewayError::Store)?;
        }
        let Some(root_idx) = idx_opt else {
            return Ok(None);
        };

        // Walk delta base chain iteratively from target -> root non-delta base.
        let mut chain: Vec<GitObjectIndexEntry> = vec![root_idx];
        let mut seen: BTreeSet<String> = BTreeSet::from([oid_hex]);
        while let Some(base_hex) = chain.last().and_then(|e| e.delta_base_oid.clone()) {
            let base_oid = parse_oid_hex(&base_hex)?;
            if cache.contains_key(&base_oid) {
                break;
            }
            if chain.len() >= MAX_DELTA_CHAIN_DEPTH || !seen.insert(base_hex.clone()) {
                return Err(GitGatewayError::InvalidPack(format!(
                    "delta chain depth limit ({MAX_DELTA_CHAIN_DEPTH}) or cycle at {base_hex}"
                )));
            }
            let base_idx = store
                .get_git_object_index(repo_id, &base_hex)
                .map_err(GitGatewayError::Store)?
                .ok_or_else(|| GitGatewayError::MissingObject(base_hex.clone()))?;
            chain.push(base_idx);
        }

        // Decode from base -> leaf using single-entry `Range-GET`s.
        while let Some(entry) = chain.pop() {
            let entry_oid = parse_oid_hex(&entry.oid)?;
            if cache.contains_key(&entry_oid) {
                continue;
            }
            let base_obj = match entry.delta_base_oid.as_deref() {
                Some(base_hex) => {
                    let base_oid = parse_oid_hex(base_hex)?;
                    Some(
                        cache
                            .get(&base_oid)
                            .cloned()
                            .ok_or_else(|| GitGatewayError::MissingObject(base_hex.to_owned()))?,
                    )
                }
                None => None,
            };
            let raw_entry = pack_store
                .get_pack_range(&entry.pack_cas_ref, entry.entry_offset, entry.entry_len)
                .await
                .map_err(GitGatewayError::PackStore)?;
            let decoded = decode_pack_entry_range(&raw_entry, base_obj.as_ref())?;
            cache.insert(entry_oid, decoded);
        }

        Ok(cache.get(oid).cloned())
    }

    /// Reads requested UTF-8 files from a commit stored in [`PackStore`] using
    /// O(depth) indexed `Range-GET` lookups (zero full-WAL replay!).
    ///
    /// Returns:
    /// - `Ok(None)` when `commit_oid_hex` is not a valid 40-char SHA-1 or does not
    ///   exist in the repository's `PackStore` (allowing callers to fall back to
    ///   remote mirrors such as GitHub);
    /// - `Ok(Some(files))` when the commit exists in `PackStore` (containing every
    ///   requested path present as valid UTF-8 in that commit's tree).
    ///
    /// # Errors
    ///
    /// Returns [`GitGatewayError`] if `PackStore` / range loading or tree parsing fails.
    pub async fn read_commit_files(
        store: &SqliteForgeStore,
        pack_store: &PackStore,
        repo_id: &str,
        commit_oid_hex: &str,
        paths: &[String],
    ) -> Result<Option<BTreeMap<String, String>>, GitGatewayError> {
        let Ok(commit_oid) = parse_oid_hex(commit_oid_hex.trim()) else {
            return Ok(None);
        };
        let mut cache: BTreeMap<[u8; 20], GitObject> = BTreeMap::new();
        let Some(commit_obj) =
            Self::read_object_by_oid(store, pack_store, repo_id, &commit_oid, &mut cache).await?
        else {
            return Ok(None);
        };
        let Ok(root_tree_oid) = extract_commit_tree_oid(&commit_obj) else {
            return Ok(Some(BTreeMap::new()));
        };

        let mut found = BTreeMap::new();
        for raw_path in paths {
            let norm = raw_path.trim_matches('/');
            if norm.is_empty() {
                continue;
            }
            let segments: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
            let mut cur_tree_oid = root_tree_oid;
            let mut matched_blob: Option<[u8; 20]> = None;

            for (idx, seg) in segments.iter().enumerate() {
                let Some(tree_obj) =
                    Self::read_object_by_oid(store, pack_store, repo_id, &cur_tree_oid, &mut cache)
                        .await?
                else {
                    break;
                };
                if tree_obj.kind != GitObjectKind::Tree {
                    break;
                }
                let entries = parse_tree_entries(&tree_obj.data)?;
                let Some((mode, child_oid)) = entries
                    .into_iter()
                    .find(|entry| entry.name == *seg)
                    .map(|entry| (entry.mode, entry.oid))
                else {
                    break;
                };
                if idx + 1 == segments.len() {
                    if mode != "40000" {
                        matched_blob = Some(child_oid);
                    }
                } else if mode == "40000" {
                    cur_tree_oid = child_oid;
                } else {
                    break;
                }
            }

            if let Some(blob_oid) = matched_blob
                && let Some(blob_obj) =
                    Self::read_object_by_oid(store, pack_store, repo_id, &blob_oid, &mut cache)
                        .await?
                && blob_obj.kind == GitObjectKind::Blob
                && let Ok(text) = std::str::from_utf8(&blob_obj.data)
            {
                found.insert(norm.to_owned(), text.to_owned());
            }
        }
        Ok(Some(found))
    }

    /// Processes a `POST /git/{owner}/{repo}.git/git-receive-pack` push:
    /// 1. Parses pkt-line ref update commands + trailing packfile v2;
    /// 2. Rejects invalid refs or pushes to read-only `refs/live/*` fail-closed;
    /// 3. Validates incoming packfile v2 & object presence;
    /// 4. Stores immutable packfile in [`PackStore`] (`git/packs/<sha256>.pack`);
    /// 5. Executes atomic Per-Ref CAS + `git_wal` append in [`SqliteForgeStore`];
    /// 6. Cleanly returns standard Git `report-status` (`unpack ok` + `ok`/`ng`).
    ///
    /// # Errors
    ///
    /// Returns [`GitGatewayError`] on malformed pkt-line framing, corrupt packfiles,
    /// invalid ref names, or storage failures.
    #[allow(clippy::too_many_lines)]
    pub async fn handle_receive_pack(
        store: &SqliteForgeStore,
        pack_store: &PackStore,
        owner: &str,
        repo: &str,
        body: &[u8],
        now_ms: u64,
    ) -> Result<ReceivePackOutcome, GitGatewayError> {
        let repo_id = format!("{owner}/{repo}");
        let _ = store
            .ensure_repo(owner, repo, "main", now_ms)
            .map_err(GitGatewayError::Store)?;

        let (pkt_lines, trailing_pack) = parse_pkt_lines(body, true)?;
        let mut commands = Vec::new();
        for pkt in pkt_lines {
            let PktLine::Data(raw) = pkt else {
                continue;
            };
            let line = std::str::from_utf8(&raw).map_err(|_| {
                GitGatewayError::InvalidPktLine("non-UTF8 receive command".to_owned())
            })?;
            let before_nul = line
                .split('\0')
                .next()
                .unwrap_or(line)
                .trim_end_matches('\n');
            if before_nul.is_empty() {
                continue;
            }
            let parts: Vec<&str> = before_nul.split_whitespace().collect();
            if parts.len() != 3 {
                return Err(GitGatewayError::InvalidPktLine(format!(
                    "expected `<old> <new> <ref>`, got {before_nul:?}"
                )));
            }
            let _ = parse_oid_hex(parts[0])?;
            let _ = parse_oid_hex(parts[1])?;
            let ref_name = parts[2].to_owned();
            validate_git_ref_name(&ref_name)?;
            if ref_name.starts_with("refs/live/") {
                return Err(GitGatewayError::ReadOnlyRef(ref_name));
            }
            commands.push(ReceivePackCommand {
                old_oid: parts[0].to_ascii_lowercase(),
                new_oid: parts[1].to_ascii_lowercase(),
                ref_name,
            });
        }

        if commands.is_empty() {
            let mut resp = Vec::new();
            resp.extend_from_slice(&encode_pkt_line(b"unpack ok\n")?);
            push_flush_pkt(&mut resp);
            return Ok(ReceivePackOutcome {
                response: SmartHttpResponse {
                    content_type: GitService::ReceivePack.result_content_type(),
                    body: resp,
                },
                committed: false,
                pack_cas_ref: None,
                updated_refs: Vec::new(),
                rejected_refs: Vec::new(),
            });
        }

        let mut incoming_oids: BTreeSet<[u8; 20]> = BTreeSet::new();
        let mut external_cache: BTreeMap<[u8; 20], GitObject> = BTreeMap::new();
        let pack_cas_ref = if trailing_pack.is_empty() {
            "cas://empty/delete-only".to_owned()
        } else {
            // Fast path: parse self-contained incoming packfile with ZERO prior pack downloads!
            // Only thin packs referencing an external REF_DELTA base trigger targeted Range-GETs.
            let parsed = match parse_and_index_packfile_v2(trailing_pack, |_| None) {
                Ok(v) => v,
                Err(GitGatewayError::MissingObject(_)) => {
                    // Thin pack with external REF_DELTA base(s): resolve missing bases via O(1) index.
                    let mut attempts = 0_usize;
                    loop {
                        match parse_and_index_packfile_v2(trailing_pack, |oid| {
                            external_cache.get(oid).cloned()
                        }) {
                            Ok(v) => break v,
                            Err(GitGatewayError::MissingObject(missing_hex)) if attempts < 64 => {
                                attempts += 1;
                                let missing_oid = parse_oid_hex(&missing_hex)?;
                                if Self::read_object_by_oid(
                                    store,
                                    pack_store,
                                    &repo_id,
                                    &missing_oid,
                                    &mut external_cache,
                                )
                                .await?
                                .is_none()
                                {
                                    return Err(GitGatewayError::MissingObject(missing_hex));
                                }
                            }
                            Err(err) => return Err(err),
                        }
                    }
                }
                Err(err) => return Err(err),
            };
            let mut indexed_entries = Vec::with_capacity(parsed.len());
            for (obj, idx) in parsed {
                incoming_oids.insert(obj.oid());
                indexed_entries.push(idx);
            }
            // Store immutable packfile in ObjectCasStore (`git/packs/<sha256>.pack`),
            // keeping cold local NVMe cache 0 B until read, and index all entry ranges!
            let meta = pack_store
                .put_pack_with_cohort(trailing_pack, PackTtlCohort::LongLived, false)
                .await
                .map_err(GitGatewayError::PackStore)?;
            let records = indexed_entries_to_records(
                &repo_id,
                &meta.pack_cas_ref,
                PackTtlCohort::LongLived,
                &indexed_entries,
            );
            store
                .upsert_git_object_index(&records, false)
                .map_err(GitGatewayError::Store)?;
            meta.pack_cas_ref
        };

        // Fail-closed: verify every non-delete target OID exists in incoming pack or indexed store.
        for cmd in &commands {
            if cmd.new_oid != ZERO_OID {
                let target = parse_oid_hex(&cmd.new_oid)?;
                if !incoming_oids.contains(&target)
                    && Self::read_object_by_oid(
                        store,
                        pack_store,
                        &repo_id,
                        &target,
                        &mut external_cache,
                    )
                    .await?
                    .is_none()
                {
                    return Err(GitGatewayError::MissingObject(cmd.new_oid.clone()));
                }
            }
        }

        let cas_ops: Vec<RefCasOp> = commands
            .iter()
            .map(|c| RefCasOp {
                ref_name: c.ref_name.clone(),
                expected_oid: (c.old_oid != ZERO_OID).then(|| c.old_oid.clone()),
                new_oid: (c.new_oid != ZERO_OID).then(|| c.new_oid.clone()),
            })
            .collect();

        let mut resp = Vec::new();
        resp.extend_from_slice(&encode_pkt_line(b"unpack ok\n")?);

        match store.cas_batch_update_git_refs(&repo_id, &cas_ops, &pack_cas_ref, now_ms) {
            Ok((_refs, _wal)) => {
                let mut updated = Vec::with_capacity(commands.len());
                for cmd in &commands {
                    let line = format!("ok {}\n", cmd.ref_name);
                    resp.extend_from_slice(&encode_pkt_line(line.as_bytes())?);
                    updated.push(cmd.ref_name.clone());
                }
                push_flush_pkt(&mut resp);
                Ok(ReceivePackOutcome {
                    response: SmartHttpResponse {
                        content_type: GitService::ReceivePack.result_content_type(),
                        body: resp,
                    },
                    committed: true,
                    pack_cas_ref: (!trailing_pack.is_empty()).then_some(pack_cas_ref),
                    updated_refs: updated,
                    rejected_refs: Vec::new(),
                })
            }
            Err(StoreError::CasMismatch {
                ref_name,
                expected,
                actual,
            }) => {
                let reason = format!(
                    "cas mismatch (expected {}, actual {})",
                    expected.as_deref().unwrap_or(ZERO_OID),
                    actual.as_deref().unwrap_or(ZERO_OID),
                );
                let mut rejected = Vec::with_capacity(commands.len());
                for cmd in &commands {
                    let msg = if cmd.ref_name == ref_name {
                        reason.clone()
                    } else {
                        "atomic batch aborted due to concurrent ref update".to_owned()
                    };
                    let line = format!("ng {} {msg}\n", cmd.ref_name);
                    resp.extend_from_slice(&encode_pkt_line(line.as_bytes())?);
                    rejected.push((cmd.ref_name.clone(), msg));
                }
                push_flush_pkt(&mut resp);
                Ok(ReceivePackOutcome {
                    response: SmartHttpResponse {
                        content_type: GitService::ReceivePack.result_content_type(),
                        body: resp,
                    },
                    committed: false,
                    pack_cas_ref: None,
                    updated_refs: Vec::new(),
                    rejected_refs: rejected,
                })
            }
            Err(err) => Err(GitGatewayError::Store(err)),
        }
    }

    /// Processes a `POST /git/{owner}/{repo}.git/git-upload-pack` fetch/clone request,
    /// serving reachable objects from immutable WAL packs + optional synthesized
    /// `refs/live/<branch>` objects!
    ///
    /// # Errors
    ///
    /// Returns [`GitGatewayError`] on invalid pkt-line framing, unknown wanted OIDs,
    /// or pack building failures.
    #[allow(clippy::too_many_lines)]
    pub async fn handle_upload_pack(
        store: &SqliteForgeStore,
        pack_store: &PackStore,
        repo_id: &str,
        body: &[u8],
        extra_objects: &[GitObject],
    ) -> Result<SmartHttpResponse, GitGatewayError> {
        let (pkt_lines, _) = parse_pkt_lines(body, false)?;
        let mut wants: Vec<[u8; 20]> = Vec::new();
        let mut haves_ordered: Vec<[u8; 20]> = Vec::new();
        let mut haves_seen: BTreeSet<[u8; 20]> = BTreeSet::new();
        let mut use_sideband_64k = false;
        let mut use_multi_ack_detailed = false;
        let mut use_multi_ack = false;
        let mut use_no_done = false;
        let mut saw_done = false;

        for pkt in pkt_lines {
            let PktLine::Data(raw) = pkt else {
                continue;
            };
            let line = std::str::from_utf8(&raw).map_err(|_| {
                GitGatewayError::InvalidPktLine("non-UTF8 upload command".to_owned())
            })?;
            let trimmed = line.trim_end_matches('\n');
            if let Some(rest) = trimmed.strip_prefix("want ") {
                let mut parts = rest.split_whitespace();
                if let Some(oid_hex) = parts.next() {
                    wants.push(parse_oid_hex(oid_hex)?);
                }
                for cap in parts {
                    match cap {
                        "side-band-64k" => use_sideband_64k = true,
                        "multi_ack_detailed" => use_multi_ack_detailed = true,
                        "multi_ack" => use_multi_ack = true,
                        "no-done" => use_no_done = true,
                        _ => {}
                    }
                }
            } else if let Some(rest) = trimmed.strip_prefix("have ") {
                let oid_hex = rest.split_whitespace().next().unwrap_or_default();
                if !oid_hex.is_empty() {
                    let oid = parse_oid_hex(oid_hex)?;
                    if haves_seen.insert(oid) {
                        haves_ordered.push(oid);
                    }
                }
            } else if trimmed == "done" {
                saw_done = true;
            }
        }

        let mut obj_cache: BTreeMap<[u8; 20], GitObject> = BTreeMap::new();
        let mut extra_oids: BTreeSet<[u8; 20]> = BTreeSet::new();
        for obj in extra_objects {
            let oid = obj.oid();
            extra_oids.insert(oid);
            obj_cache.insert(oid, obj.clone());
        }

        // Ensure legacy unindexed WAL packs are indexed once; indexed repos do ZERO pack downloads here!
        Self::backfill_index_if_empty(store, pack_store, repo_id, &mut obj_cache).await?;

        // Preserve client order for common `have` OIDs known to the server (O(1) index lookup!).
        let mut common_haves: Vec<[u8; 20]> = Vec::new();
        for oid in &haves_ordered {
            if obj_cache.contains_key(oid)
                || store
                    .get_git_object_index(repo_id, &oid_to_hex(oid))
                    .map_err(GitGatewayError::Store)?
                    .is_some()
            {
                common_haves.push(*oid);
            }
        }

        // Determine whether this stateless-RPC round sends a packfile or only
        // negotiation ACKs/NAKs (when client has not yet sent `done`).
        let mut resp = Vec::new();
        let send_pack = if saw_done || haves_ordered.is_empty() {
            if let Some(last_common) = common_haves.last() {
                if use_multi_ack_detailed {
                    for common_oid in &common_haves {
                        let line = format!("ACK {} common\n", oid_to_hex(common_oid));
                        resp.extend_from_slice(&encode_pkt_line(line.as_bytes())?);
                    }
                }
                let final_ack = format!("ACK {}\n", oid_to_hex(last_common));
                resp.extend_from_slice(&encode_pkt_line(final_ack.as_bytes())?);
            } else {
                resp.extend_from_slice(&encode_pkt_line(b"NAK\n")?);
            }
            true
        } else if use_multi_ack_detailed {
            for common_oid in &common_haves {
                let line = format!("ACK {} common\n", oid_to_hex(common_oid));
                resp.extend_from_slice(&encode_pkt_line(line.as_bytes())?);
            }
            if let Some(last_common) = common_haves.last() {
                let ready = format!("ACK {} ready\n", oid_to_hex(last_common));
                resp.extend_from_slice(&encode_pkt_line(ready.as_bytes())?);
                if use_no_done {
                    let final_ack = format!("ACK {}\n", oid_to_hex(last_common));
                    resp.extend_from_slice(&encode_pkt_line(final_ack.as_bytes())?);
                    true
                } else {
                    resp.extend_from_slice(&encode_pkt_line(b"NAK\n")?);
                    false
                }
            } else {
                resp.extend_from_slice(&encode_pkt_line(b"NAK\n")?);
                false
            }
        } else if use_multi_ack {
            if let Some(last_common) = common_haves.last() {
                let cont = format!("ACK {} continue\n", oid_to_hex(last_common));
                resp.extend_from_slice(&encode_pkt_line(cont.as_bytes())?);
            }
            resp.extend_from_slice(&encode_pkt_line(b"NAK\n")?);
            false
        } else if let Some(last_common) = common_haves.last() {
            let final_ack = format!("ACK {}\n", oid_to_hex(last_common));
            resp.extend_from_slice(&encode_pkt_line(final_ack.as_bytes())?);
            true
        } else {
            resp.extend_from_slice(&encode_pkt_line(b"NAK\n")?);
            false
        };

        if !send_pack {
            return Ok(SmartHttpResponse {
                content_type: GitService::UploadPack.result_content_type(),
                body: resp,
            });
        }

        // Compute objects already reachable from client's common `have` set via O(1) Range-GETs.
        // Blobs have zero outgoing Git references, so skip fetching/inflating indexed blobs!
        let mut excluded: BTreeSet<[u8; 20]> = BTreeSet::new();
        let mut have_queue: VecDeque<[u8; 20]> = common_haves.into_iter().collect();
        while let Some(oid) = have_queue.pop_front() {
            if !excluded.insert(oid) {
                continue;
            }
            if !obj_cache.contains_key(&oid)
                && let Some(idx) = store
                    .get_git_object_index(repo_id, &oid_to_hex(&oid))
                    .map_err(GitGatewayError::Store)?
                && idx.object_kind == "blob"
            {
                continue;
            }
            if let Some(obj) =
                Self::read_object_by_oid(store, pack_store, repo_id, &oid, &mut obj_cache).await?
            {
                for child in extract_referenced_oids(&obj) {
                    if !excluded.contains(&child) {
                        have_queue.push_back(child);
                    }
                }
            }
        }

        // Walk transitive closure of client's `want` set minus `excluded` via O(1) Range-GETs.
        // Indexed non-delta blobs are NOT fetched or inflated during walk; they are spliced
        // raw into the outgoing packfile with 1 single Range-GET and zero zlib CPU!
        // Explicitly wanted OIDs and tree entries must exist (fail-closed); missing
        // parent commits act as shallow boundary stops (supporting mirrored/live refs).
        let mut to_send_oids: Vec<[u8; 20]> = Vec::new();
        let mut visited: BTreeSet<[u8; 20]> = BTreeSet::new();
        let mut queue: VecDeque<([u8; 20], bool)> =
            wants.into_iter().map(|oid| (oid, true)).collect();
        while let Some((oid, required)) = queue.pop_front() {
            if excluded.contains(&oid) || !visited.insert(oid) {
                continue;
            }
            if !extra_oids.contains(&oid)
                && !obj_cache.contains_key(&oid)
                && let Some(idx) = store
                    .get_git_object_index(repo_id, &oid_to_hex(&oid))
                    .map_err(GitGatewayError::Store)?
                && idx.object_kind == "blob"
                && idx.delta_base_oid.is_none()
            {
                to_send_oids.push(oid);
                continue;
            }
            let Some(obj) =
                Self::read_object_by_oid(store, pack_store, repo_id, &oid, &mut obj_cache).await?
            else {
                if required {
                    return Err(GitGatewayError::MissingObject(oid_to_hex(&oid)));
                }
                continue;
            };
            match obj.kind {
                GitObjectKind::Commit => {
                    if let Ok(text) = std::str::from_utf8(&obj.data) {
                        for line in text.lines() {
                            if line.is_empty() {
                                break;
                            }
                            if let Some(hex) = line.strip_prefix("tree ")
                                && let Ok(tree_oid) = parse_oid_hex(hex.trim())
                                && !excluded.contains(&tree_oid)
                                && !visited.contains(&tree_oid)
                            {
                                queue.push_back((tree_oid, true));
                            } else if let Some(hex) = line.strip_prefix("parent ")
                                && let Ok(parent_oid) = parse_oid_hex(hex.trim())
                                && !excluded.contains(&parent_oid)
                                && !visited.contains(&parent_oid)
                            {
                                queue.push_back((parent_oid, false));
                            }
                        }
                    }
                }
                _ => {
                    for child in extract_referenced_oids(&obj) {
                        if !excluded.contains(&child) && !visited.contains(&child) {
                            queue.push_back((child, true));
                        }
                    }
                }
            }
            to_send_oids.push(oid);
        }

        // Zero-decompress raw pack entry splice: for every non-delta blob skipped
        // during the reachability walk, copy its pre-compressed `(header + zlib)`
        // slice straight from `PackStore::get_pack_range` into the outgoing packfile!
        let mut out_entries = Vec::with_capacity(to_send_oids.len());
        for oid in to_send_oids {
            if let Some(obj) = obj_cache.get(&oid) {
                out_entries.push(PackOutputEntry::Object(obj.clone()));
                continue;
            }
            if !extra_oids.contains(&oid)
                && let Some(idx) = store
                    .get_git_object_index(repo_id, &oid_to_hex(&oid))
                    .map_err(GitGatewayError::Store)?
                && idx.delta_base_oid.is_none()
            {
                let raw_entry = pack_store
                    .get_pack_range(&idx.pack_cas_ref, idx.entry_offset, idx.entry_len)
                    .await
                    .map_err(GitGatewayError::PackStore)?;
                out_entries.push(PackOutputEntry::RawEncoded(raw_entry));
                continue;
            }
            if let Some(obj) =
                Self::read_object_by_oid(store, pack_store, repo_id, &oid, &mut obj_cache).await?
            {
                out_entries.push(PackOutputEntry::Object(obj));
            }
        }
        let pack = build_packfile_v2_from_entries(&out_entries)?;

        if use_sideband_64k {
            // Stream packfile over side-band channel 1 (`0x01`) in <= 65515-byte chunks.
            for chunk in pack.chunks(MAX_PKT_LINE_DATA - 1) {
                let mut band = Vec::with_capacity(1 + chunk.len());
                band.push(0x01);
                band.extend_from_slice(chunk);
                resp.extend_from_slice(&encode_pkt_line(&band)?);
            }
            push_flush_pkt(&mut resp);
        } else {
            resp.extend_from_slice(&pack);
        }

        Ok(SmartHttpResponse {
            content_type: GitService::UploadPack.result_content_type(),
            body: resp,
        })
    }

    /// ADR-021 Range-Only pack compaction over `mabox-storage`:
    /// 1. Authoritative mark from current `git_refs` + `changes` (zero bucket scan);
    /// 2. Evaluates each pack against [`PackCompactionPolicy`] ($\rho < \rho^*$ and
    ///    dead bytes $\ge D_{\min}$) or compacts fragmented multi-pack repositories;
    /// 3. Reads ONLY surviving objects via `Range-GET` (splicing non-delta entries
    ///    verbatim without recompression) into one clean [`PackTtlCohort::LongLived`] pack;
    /// 4. Atomically cuts over `git_object_index` BEFORE deleting superseded dead
    ///    packs via `PackStore::delete_packs` (1,000-key S3/R2 `DeleteObjects`).
    ///
    /// # Errors
    ///
    /// Returns [`GitGatewayError`] on index, Range-GET, pack build, or delete failure.
    #[allow(clippy::too_many_lines)]
    pub async fn compact_repo_packs(
        store: &SqliteForgeStore,
        pack_store: &PackStore,
        repo_id: &str,
        policy: &PackCompactionPolicy,
        force_coalesce_min_packs: usize,
    ) -> Result<PackCompactionReport, GitGatewayError> {
        let mut obj_cache: BTreeMap<[u8; 20], GitObject> = BTreeMap::new();
        Self::backfill_index_if_empty(store, pack_store, repo_id, &mut obj_cache).await?;

        let all_indexed = store
            .list_git_object_index(repo_id)
            .map_err(GitGatewayError::Store)?;
        if all_indexed.is_empty() {
            return Ok(PackCompactionReport::default());
        }

        let index_by_oid: BTreeMap<[u8; 20], &GitObjectIndexEntry> = all_indexed
            .iter()
            .filter_map(|e| parse_oid_hex(&e.oid).ok().map(|oid| (oid, e)))
            .collect();

        // 1. Authoritative Mark: compute live OIDs reachable from all refs + active changes,
        //    recording each live blob's canonical tree path for path-bucketed OFS_DELTA!
        //    Indexed blobs have zero outgoing Git references, so mark without inflating them!
        let mut roots: VecDeque<([u8; 20], String)> = VecDeque::new();
        for git_ref in store
            .list_git_refs(repo_id)
            .map_err(GitGatewayError::Store)?
        {
            if let Ok(oid) = parse_oid_hex(&git_ref.oid) {
                roots.push_back((oid, String::new()));
            }
        }
        for change in store
            .list_changes(Some(repo_id))
            .map_err(GitGatewayError::Store)?
        {
            if let Ok(oid) = parse_oid_hex(&change.head_commit_sha) {
                roots.push_back((oid, String::new()));
            }
        }
        let mut live_oids: BTreeSet<[u8; 20]> = BTreeSet::new();
        let mut blob_paths: BTreeMap<[u8; 20], String> = BTreeMap::new();
        while let Some((oid, prefix)) = roots.pop_front() {
            if !live_oids.insert(oid) {
                continue;
            }
            if index_by_oid
                .get(&oid)
                .is_some_and(|idx| idx.object_kind == "blob")
            {
                continue;
            }
            if let Some(obj) =
                Self::read_object_by_oid(store, pack_store, repo_id, &oid, &mut obj_cache).await?
            {
                if obj.kind == GitObjectKind::Tree {
                    for entry in parse_tree_entries(&obj.data)? {
                        let full_path = if prefix.is_empty() {
                            entry.name
                        } else {
                            format!("{prefix}/{}", entry.name)
                        };
                        if entry.mode == "40000" || entry.mode == "040000" {
                            if !live_oids.contains(&entry.oid) {
                                roots.push_back((entry.oid, full_path));
                            }
                        } else {
                            blob_paths.entry(entry.oid).or_insert(full_path);
                            live_oids.insert(entry.oid);
                        }
                    }
                } else {
                    for child in extract_referenced_oids(&obj) {
                        if !live_oids.contains(&child) {
                            roots.push_back((child, String::new()));
                        }
                    }
                }
            }
        }

        // 2. Partition indexed entries by pack and apply ADR-021 `evaluate_pack_compaction`.
        let mut by_pack: BTreeMap<String, Vec<&GitObjectIndexEntry>> = BTreeMap::new();
        for entry in &all_indexed {
            by_pack
                .entry(entry.pack_cas_ref.clone())
                .or_default()
                .push(entry);
        }

        let mut candidate_packs: Vec<String> = Vec::new();
        let mut estimated_dead_bytes = 0_u64;
        for (pack_ref, entries) in &by_pack {
            let total_bytes: u64 = entries.iter().map(|e| e.entry_len).sum();
            let live_bytes: u64 = entries
                .iter()
                .filter(|e| parse_oid_hex(&e.oid).is_ok_and(|oid| live_oids.contains(&oid)))
                .map(|e| e.entry_len)
                .sum();
            let decision = evaluate_pack_compaction(total_bytes, live_bytes, policy);
            if decision.should_compact || live_bytes == 0 {
                candidate_packs.push(pack_ref.clone());
                estimated_dead_bytes =
                    estimated_dead_bytes.saturating_add(total_bytes.saturating_sub(live_bytes));
            }
        }
        if candidate_packs.is_empty()
            && force_coalesce_min_packs > 1
            && by_pack.len() >= force_coalesce_min_packs
        {
            candidate_packs = by_pack.keys().cloned().collect();
        }
        if candidate_packs.is_empty() {
            return Ok(PackCompactionReport::default());
        }

        let candidate_set: BTreeSet<&str> = candidate_packs.iter().map(String::as_str).collect();

        // 3. Range-Only Read of surviving objects from candidate packs (zero dead-byte downloads!):
        //    - Single-version blobs & non-blobs stay zero-decompress raw-spliced (`RawEncoded`);
        //    - Multi-version same-path blobs (>= DELTA_MIN_BLOB_BYTES) are grouped by path and
        //      compressed into adjacent `OBJ_OFS_DELTA` chains (depth <= DELTA_MAX_CHAIN_DEPTH);
        //    - Any live delta in a RETAINED pack whose delta chain touches `candidate_packs` is
        //      materialized standalone BEFORE deleting `candidate_packs` (zero dangling deltas!).
        let mut out_entries: Vec<PackOutputEntry> = Vec::new();
        let mut surviving_oids: BTreeSet<[u8; 20]> = BTreeSet::new();
        let mut spliced_raw_objects = 0_usize;
        let mut delta_compressed_objects = 0_usize;

        let mut candidate_surviving: Vec<([u8; 20], &GitObjectIndexEntry)> = Vec::new();
        let mut path_buckets: BTreeMap<String, Vec<([u8; 20], &GitObjectIndexEntry)>> =
            BTreeMap::new();

        for pack_ref in &candidate_packs {
            if let Some(entries) = by_pack.get(pack_ref) {
                for entry in entries {
                    let Ok(oid) = parse_oid_hex(&entry.oid) else {
                        continue;
                    };
                    if !live_oids.contains(&oid) || !surviving_oids.insert(oid) {
                        continue;
                    }
                    if entry.object_kind == "blob"
                        && let Some(path) = blob_paths.get(&oid)
                    {
                        path_buckets
                            .entry(path.clone())
                            .or_default()
                            .push((oid, entry));
                    } else {
                        candidate_surviving.push((oid, entry));
                    }
                }
            }
        }

        // Single-version path buckets don't benefit from re-delta -> move to zero-decompress splice!
        let mut multi_version_buckets: Vec<Vec<([u8; 20], &GitObjectIndexEntry)>> = Vec::new();
        for (_path, mut bucket) in path_buckets {
            if bucket.len() < 2 {
                if let Some(single) = bucket.pop() {
                    candidate_surviving.push(single);
                }
            } else {
                multi_version_buckets.push(bucket);
            }
        }

        for (oid, entry) in candidate_surviving {
            if entry.delta_base_oid.is_none() {
                let raw = pack_store
                    .get_pack_range(&entry.pack_cas_ref, entry.entry_offset, entry.entry_len)
                    .await
                    .map_err(GitGatewayError::PackStore)?;
                out_entries.push(PackOutputEntry::RawEncoded(raw));
                spliced_raw_objects += 1;
            } else if let Some(obj) =
                Self::read_object_by_oid(store, pack_store, repo_id, &oid, &mut obj_cache).await?
            {
                out_entries.push(PackOutputEntry::Object(obj));
            }
        }

        // Same-path multi-version blob buckets: emit adjacent `OBJ_OFS_DELTA` chains
        // with strict keyframe cadence `DELTA_MAX_CHAIN_DEPTH` (<= 8 hops) so 1 coalesced
        // Range-GET fetches the whole delta chain!
        for bucket in multi_version_buckets {
            let mut decoded_large: Vec<([u8; 20], GitObject)> = Vec::new();
            for (oid, entry) in bucket {
                let Some(obj) =
                    Self::read_object_by_oid(store, pack_store, repo_id, &oid, &mut obj_cache)
                        .await?
                else {
                    continue;
                };
                if obj.kind == GitObjectKind::Blob && obj.data.len() >= DELTA_MIN_BLOB_BYTES {
                    decoded_large.push((oid, obj));
                } else if entry.delta_base_oid.is_none() {
                    let raw = pack_store
                        .get_pack_range(&entry.pack_cas_ref, entry.entry_offset, entry.entry_len)
                        .await
                        .map_err(GitGatewayError::PackStore)?;
                    out_entries.push(PackOutputEntry::RawEncoded(raw));
                    spliced_raw_objects += 1;
                } else {
                    out_entries.push(PackOutputEntry::Object(obj));
                }
            }
            // Deterministic sort: largest version first as base (compresses edits & truncations).
            decoded_large.sort_by(|a, b| b.1.data.len().cmp(&a.1.data.len()).then(a.0.cmp(&b.0)));

            let mut chain_base: Option<([u8; 20], Vec<u8>)> = None;
            let mut chain_depth = 0_usize;
            for (oid, obj) in decoded_large {
                if let Some((base_oid, ref base_bytes)) = chain_base
                    && chain_depth < DELTA_MAX_CHAIN_DEPTH
                    && obj.data.len() <= base_bytes.len().saturating_mul(4)
                    && base_bytes.len() <= obj.data.len().saturating_mul(4)
                {
                    let delta = encode_git_delta(base_bytes, &obj.data);
                    if delta.len().saturating_mul(10) < obj.data.len().saturating_mul(6) {
                        out_entries.push(PackOutputEntry::OfsDelta {
                            target_oid: oid,
                            base_oid,
                            delta,
                        });
                        chain_depth += 1;
                        chain_base = Some((oid, obj.data));
                        delta_compressed_objects += 1;
                        continue;
                    }
                }
                chain_depth = 0;
                chain_base = Some((oid, obj.data.clone()));
                out_entries.push(PackOutputEntry::Object(obj));
            }
        }

        for (pack_ref, entries) in &by_pack {
            if candidate_set.contains(pack_ref.as_str()) {
                continue;
            }
            for entry in entries {
                if entry.delta_base_oid.is_none() {
                    continue;
                }
                let Ok(oid) = parse_oid_hex(&entry.oid) else {
                    continue;
                };
                if !live_oids.contains(&oid) || surviving_oids.contains(&oid) {
                    continue;
                }
                // Walk delta base chain; if any ancestor lives in a pack slated for deletion,
                // materialize this live delta standalone in the new LongLived pack!
                let mut cur_base = entry.delta_base_oid.as_deref();
                let mut hops = 0_usize;
                let mut depends_on_candidate = false;
                while let Some(base_hex) = cur_base
                    && hops < MAX_DELTA_CHAIN_DEPTH
                {
                    hops += 1;
                    let Ok(base_oid) = parse_oid_hex(base_hex) else {
                        break;
                    };
                    let Some(base_entry) = index_by_oid.get(&base_oid) else {
                        break;
                    };
                    if candidate_set.contains(base_entry.pack_cas_ref.as_str()) {
                        depends_on_candidate = true;
                        break;
                    }
                    cur_base = base_entry.delta_base_oid.as_deref();
                }
                if depends_on_candidate
                    && surviving_oids.insert(oid)
                    && let Some(obj) =
                        Self::read_object_by_oid(store, pack_store, repo_id, &oid, &mut obj_cache)
                            .await?
                {
                    out_entries.push(PackOutputEntry::Object(obj));
                }
            }
        }

        // 4. Write compacted LongLived pack + atomic index cutover BEFORE reclaiming dead packs!
        let new_pack_cas_ref = if out_entries.is_empty() {
            None
        } else {
            let new_pack_bytes = build_packfile_v2_from_entries(&out_entries)?;
            let parsed = parse_and_index_packfile_v2(&new_pack_bytes, |_| None)?;
            let indexed: Vec<IndexedPackEntry> = parsed.into_iter().map(|(_, idx)| idx).collect();
            let meta = pack_store
                .put_pack_with_cohort(&new_pack_bytes, PackTtlCohort::LongLived, false)
                .await
                .map_err(GitGatewayError::PackStore)?;
            let records = indexed_entries_to_records(
                repo_id,
                &meta.pack_cas_ref,
                PackTtlCohort::LongLived,
                &indexed,
            );
            store
                .upsert_git_object_index(&records, true)
                .map_err(GitGatewayError::Store)?;
            Some(meta.pack_cas_ref)
        };

        let packs_to_delete: Vec<String> = candidate_packs
            .into_iter()
            .filter(|p| new_pack_cas_ref.as_deref() != Some(p.as_str()))
            .collect();
        let _ = store
            .delete_git_object_index_for_packs(repo_id, &packs_to_delete)
            .map_err(GitGatewayError::Store)?;
        let reclaimed_packs = pack_store
            .delete_packs(&packs_to_delete)
            .await
            .map_err(GitGatewayError::PackStore)?;

        Ok(PackCompactionReport {
            compacted: true,
            new_pack_cas_ref,
            surviving_objects: surviving_oids.len(),
            spliced_raw_objects,
            delta_compressed_objects,
            reclaimed_packs,
            reclaimed_bytes: estimated_dead_bytes,
        })
    }
}
