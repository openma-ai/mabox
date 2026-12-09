//! Sidecar Executable Trajectory capture, zstd-NDJSON CAS persistence,
//! secret-placeholder redaction, and `refs/notes/mabox` (`Agent Trace` / `Entire`)
//! compact pointer generation (RFC-0003 §8 & RFC-0004 §7 Slot 4).
//!
//! Security & privacy invariants:
//! - `training_opt_in` ALWAYS defaults to `false` (fail-closed).
//! - Training export is refused unless BOTH repo config and trajectory record
//!   explicitly opt in.
//! - Secret patterns (GitHub PATs, OpenAI/Anthropic keys, AWS keys, PEM private
//!   keys, Bearer tokens, and caller-supplied sensitive literals) are redacted
//!   into deterministic placeholders before compression or persistence.
//! - Zero MB blobs are ever stored in Git: `refs/notes/mabox` stores only a
//!   compact (< 2 KiB) content-addressed JSON pointer referencing `traces/<sha256>`.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::domain::{ExecutionAttestation, sha256_hex};

/// Schema version for [`ExecutableTrajectory`] NDJSON records.
pub const TRAJECTORY_SCHEMA_VERSION: u32 = 1;

/// Maximum byte size allowed for a compact `refs/notes/mabox` JSON pointer (4 KiB).
pub const MAX_GIT_NOTE_BYTES: usize = 4096;

/// Trajectory encoding, CAS storage, or training-gate error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TrajectoryError {
    Compression(String),
    CasIo(String),
    NotFound(String),
    TrainingOptOut(String),
    NoteTooLarge(usize),
}

impl fmt::Display for TrajectoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Compression(msg) => write!(f, "trajectory zstd codec error: {msg}"),
            Self::CasIo(msg) => write!(f, "trajectory CAS storage error: {msg}"),
            Self::NotFound(cas_ref) => write!(f, "trajectory CAS blob not found: {cas_ref}"),
            Self::TrainingOptOut(msg) => write!(f, "training export blocked (fail-closed): {msg}"),
            Self::NoteTooLarge(n) => write!(
                f,
                "refs/notes/mabox payload exceeds compact limit ({n} > {MAX_GIT_NOTE_BYTES} bytes)"
            ),
        }
    }
}

impl std::error::Error for TrajectoryError {}

/// Execution environment binding for deterministic RL / eval replay.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TrajectoryEnv {
    pub repo_commit: String,
    pub base_template_cas: String,
    pub harness_id_version: String,
    pub isolation_class: String,
}

/// Single turn recorded sidecar-style from ACP / agent stdout.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TrajectoryTurn {
    pub seq: u32,
    pub role: String,
    pub content: String,
    pub timestamp_ms: u64,
}

/// Tool invocation I/O recorded sidecar-style (without mutating model tool schemas).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ToolIoEvent {
    pub seq: u32,
    pub tool: String,
    pub input_summary: String,
    pub output_summary: String,
    pub exit_code: Option<i32>,
}

/// One node in the Best-of-N exploration tree (preserves failed sibling branches
/// for GRPO / Rejection Sampling / PRM!).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TrajectoryAttemptNode {
    pub attempt_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_step_sha: Option<String>,
    pub harness_ref: String,
    #[serde(default)]
    pub turns: Vec<TrajectoryTurn>,
    #[serde(default)]
    pub tool_io: Vec<ToolIoEvent>,
    #[serde(default)]
    pub step_commits: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifier_exit_code: Option<i32>,
    pub verifier_passed: bool,
    pub selected: bool,
}

/// Human review critique & `mabox acp` takeover delta (DPO preference pair source).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct HumanFeedback {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub review_comments: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub takeover_acp_diff: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_merged_commit: Option<String>,
}

fn default_tenant_id() -> String {
    "default".to_owned()
}

/// RFC-0003 §8 & RFC-0004 §7 Slot 4 domain-agnostic executable trajectory.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExecutableTrajectory {
    pub schema_version: u32,
    pub trace_id: String,
    pub change_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_id: Option<String>,
    /// Owning tenant namespace for strict single-tenant training export isolation.
    #[serde(default = "default_tenant_id")]
    pub tenant_id: String,
    pub env: TrajectoryEnv,
    pub tree: Vec<TrajectoryAttemptNode>,
    #[serde(default)]
    pub human_feedback: HumanFeedback,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<ExecutionAttestation>,
    /// Fail-closed default: `false`. Never exported for post-training unless
    /// explicitly opted in.
    #[serde(default)]
    pub training_opt_in: bool,
    pub created_at_ms: u64,
}

impl ExecutableTrajectory {
    /// Creates a new trajectory with `training_opt_in = false` (fail-closed).
    #[must_use]
    pub fn new(
        trace_id: String,
        change_id: String,
        intent_id: Option<String>,
        env: TrajectoryEnv,
        tree: Vec<TrajectoryAttemptNode>,
        attestation: Option<ExecutionAttestation>,
        created_at_ms: u64,
    ) -> Self {
        Self {
            schema_version: TRAJECTORY_SCHEMA_VERSION,
            trace_id,
            change_id,
            intent_id,
            tenant_id: default_tenant_id(),
            env,
            tree,
            human_feedback: HumanFeedback::default(),
            attestation,
            training_opt_in: false,
            created_at_ms,
        }
    }

    /// Sets the owning tenant namespace on this trajectory.
    #[must_use]
    pub fn with_tenant(mut self, tenant_id: impl Into<String>) -> Self {
        self.tenant_id = tenant_id.into();
        self
    }

    /// Returns a redacted copy where any accidental plaintext secret patterns or
    /// caller-provided secret literals are replaced with deterministic placeholders.
    #[must_use]
    pub fn redacted(&self, extra_literals: &[String]) -> Self {
        let mut cloned = self.clone();
        for node in &mut cloned.tree {
            for turn in &mut node.turns {
                turn.content = redact_secrets(&turn.content, extra_literals);
            }
            for io_evt in &mut node.tool_io {
                io_evt.input_summary = redact_secrets(&io_evt.input_summary, extra_literals);
                io_evt.output_summary = redact_secrets(&io_evt.output_summary, extra_literals);
            }
        }
        cloned.human_feedback.review_comments = cloned
            .human_feedback
            .review_comments
            .iter()
            .map(|c| redact_secrets(c, extra_literals))
            .collect();
        cloned.human_feedback.takeover_acp_diff = cloned
            .human_feedback
            .takeover_acp_diff
            .as_deref()
            .map(|d| redact_secrets(d, extra_literals));
        cloned
    }

    /// Encodes the trajectory into zstd-compressed NDJSON bytes after applying
    /// secret redaction.
    ///
    /// # Errors
    ///
    /// Returns [`TrajectoryError::Compression`] on JSON or zstd encoding failure.
    pub fn encode_ndjson_zstd(
        &self,
        extra_literals: &[String],
    ) -> Result<Vec<u8>, TrajectoryError> {
        let safe = self.redacted(extra_literals);
        let mut ndjson = Vec::new();
        // Line 1: header record (env, metadata, human feedback, attestation, training_opt_in).
        let header = serde_json::json!({
            "record_type": "trajectory_header",
            "schema_version": safe.schema_version,
            "trace_id": safe.trace_id,
            "change_id": safe.change_id,
            "intent_id": safe.intent_id,
            "tenant_id": safe.tenant_id,
            "env": safe.env,
            "human_feedback": safe.human_feedback,
            "attestation": safe.attestation,
            "training_opt_in": safe.training_opt_in,
            "created_at_ms": safe.created_at_ms,
        });
        let header_line = serde_json::to_vec(&header)
            .map_err(|err| TrajectoryError::Compression(err.to_string()))?;
        ndjson.extend_from_slice(&header_line);
        ndjson.push(b'\n');

        // Subsequent lines: one NDJSON record per exploration attempt node.
        for node in &safe.tree {
            let line = serde_json::json!({
                "record_type": "attempt_node",
                "attempt": node,
            });
            let encoded = serde_json::to_vec(&line)
                .map_err(|err| TrajectoryError::Compression(err.to_string()))?;
            ndjson.extend_from_slice(&encoded);
            ndjson.push(b'\n');
        }

        zstd::encode_all(ndjson.as_slice(), 3)
            .map_err(|err| TrajectoryError::Compression(err.to_string()))
    }

    /// Decodes a zstd-compressed NDJSON trajectory blob back into [`ExecutableTrajectory`].
    ///
    /// # Errors
    ///
    /// Returns [`TrajectoryError::Compression`] if decompression or JSON decoding fails.
    pub fn decode_ndjson_zstd(compressed: &[u8]) -> Result<Self, TrajectoryError> {
        let raw = zstd::decode_all(compressed)
            .map_err(|err| TrajectoryError::Compression(err.to_string()))?;
        let text =
            String::from_utf8(raw).map_err(|err| TrajectoryError::Compression(err.to_string()))?;
        let mut lines = text.lines().filter(|l| !l.trim().is_empty());
        let first = lines.next().ok_or_else(|| {
            TrajectoryError::Compression("empty trajectory NDJSON stream".to_owned())
        })?;
        let header: serde_json::Value = serde_json::from_str(first)
            .map_err(|err| TrajectoryError::Compression(err.to_string()))?;
        let mut tree = Vec::new();
        for line in lines {
            let val: serde_json::Value = serde_json::from_str(line)
                .map_err(|err| TrajectoryError::Compression(err.to_string()))?;
            if val.get("record_type").and_then(serde_json::Value::as_str) == Some("attempt_node") {
                let node: TrajectoryAttemptNode = serde_json::from_value(val["attempt"].clone())
                    .map_err(|err| TrajectoryError::Compression(err.to_string()))?;
                tree.push(node);
            }
        }
        Ok(Self {
            schema_version: u32::try_from(
                header["schema_version"]
                    .as_u64()
                    .unwrap_or(u64::from(TRAJECTORY_SCHEMA_VERSION)),
            )
            .unwrap_or(TRAJECTORY_SCHEMA_VERSION),
            trace_id: header["trace_id"]
                .as_str()
                .ok_or_else(|| TrajectoryError::Compression("missing trace_id".to_owned()))?
                .to_owned(),
            change_id: header["change_id"]
                .as_str()
                .ok_or_else(|| TrajectoryError::Compression("missing change_id".to_owned()))?
                .to_owned(),
            intent_id: header["intent_id"].as_str().map(str::to_owned),
            tenant_id: header["tenant_id"]
                .as_str()
                .map_or_else(default_tenant_id, str::to_owned),
            env: serde_json::from_value(header["env"].clone())
                .map_err(|err| TrajectoryError::Compression(err.to_string()))?,
            tree,
            human_feedback: serde_json::from_value(header["human_feedback"].clone())
                .unwrap_or_default(),
            attestation: if header["attestation"].is_null() {
                None
            } else {
                Some(
                    serde_json::from_value(header["attestation"].clone())
                        .map_err(|err| TrajectoryError::Compression(err.to_string()))?,
                )
            },
            training_opt_in: header["training_opt_in"].as_bool().unwrap_or(false),
            created_at_ms: header["created_at_ms"].as_u64().unwrap_or(0),
        })
    }

    /// Exports this trajectory for post-training ONLY when BOTH the repository
    /// configuration and the trajectory record explicitly opt in (fail-closed).
    ///
    /// # Errors
    ///
    /// Returns [`TrajectoryError::TrainingOptOut`] if either opt-in flag is `false`.
    pub fn export_for_training(
        &self,
        repo_export_for_training: bool,
        extra_literals: &[String],
    ) -> Result<Vec<u8>, TrajectoryError> {
        if !repo_export_for_training {
            return Err(TrajectoryError::TrainingOptOut(
                "repository `.mabox/git.toml` has `trajectory.export_for_training = false`"
                    .to_owned(),
            ));
        }
        if !self.training_opt_in {
            return Err(TrajectoryError::TrainingOptOut(format!(
                "trajectory {} has `training_opt_in = false`",
                self.trace_id
            )));
        }
        self.encode_ndjson_zstd(extra_literals)
    }
}

/// Redacts plaintext secret tokens and private key blocks into deterministic
/// `MABOX_SECRET_REDACTED_<hash8>` placeholders while preserving already-safe
/// `MABOX_SECRET_*` placeholders.
#[must_use]
pub fn redact_secrets(input: &str, extra_literals: &[String]) -> String {
    let mut text = input.to_owned();

    // 1. Redact explicit caller-supplied secret literals first.
    for literal in extra_literals {
        if literal.len() >= 4 && text.contains(literal.as_str()) {
            let tag = placeholder_for(literal);
            text = text.replace(literal.as_str(), &tag);
        }
    }

    // 2. Redact PEM private key blocks.
    while let Some(start) = text.find("-----BEGIN ") {
        if let Some(rel_end) = text[start..].find("PRIVATE KEY-----") {
            let search_from = start + rel_end + "PRIVATE KEY-----".len();
            if let Some(end_marker) = text[search_from..].find("-----END ") {
                let end_start = search_from + end_marker;
                let end_close = text[end_start..]
                    .find("-----")
                    .and_then(|first| {
                        let after = end_start + first + 5;
                        text[after..].find("-----").map(|second| after + second + 5)
                    })
                    .unwrap_or(text.len());
                let block = text[start..end_close].to_owned();
                let tag = placeholder_for(&block);
                text.replace_range(start..end_close, &tag);
                continue;
            }
        }
        break;
    }

    // 3. Redact token prefixes token-by-token (preserving whitespace/punctuation).
    let prefixes = [
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "github_pat_",
        "sk-",
        "sk_live_",
        "AKIA",
        "xoxb-",
        "xoxp-",
    ];

    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while !rest.is_empty() {
        // Check `Bearer <token>` pattern
        if let Some(after_bearer) = rest.strip_prefix("Bearer ") {
            let token_len = after_bearer
                .bytes()
                .take_while(|b| is_token_byte(*b))
                .count();
            if token_len >= 8 {
                let tok = &after_bearer[..token_len];
                if !tok.starts_with("MABOX_SECRET_") {
                    out.push_str("Bearer ");
                    out.push_str(&placeholder_for(tok));
                    rest = &after_bearer[token_len..];
                    continue;
                }
            }
        }

        // Check known secret prefixes
        let mut matched = false;
        for prefix in prefixes {
            if rest.starts_with(prefix) {
                let token_len = rest.bytes().take_while(|b| is_token_byte(*b)).count();
                if token_len > prefix.len() + 4 {
                    let tok = &rest[..token_len];
                    out.push_str(&placeholder_for(tok));
                    rest = &rest[token_len..];
                    matched = true;
                    break;
                }
            }
        }
        if matched {
            continue;
        }

        let Some(ch) = rest.chars().next() else {
            break;
        };
        out.push(ch);
        rest = &rest[ch.len_utf8()..];
    }

    out
}

const fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
}

fn placeholder_for(secret: &str) -> String {
    let hash = sha256_hex(secret.as_bytes());
    format!("MABOX_SECRET_REDACTED_{}", &hash[..8])
}

/// Compact `Agent Trace` (`agent-trace.dev`) compatibility pointer embedded inside
/// `refs/notes/mabox`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AgentTracePointer {
    pub version: String,
    pub trace_uri: String,
    pub tool: String,
}

/// Compact `Entire` (`entire.io`) compatibility pointer embedded inside
/// `refs/notes/mabox`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EntireSessionPointer {
    pub session_id: String,
    pub trace_uri: String,
}

/// Compact JSON note payload written to `refs/notes/mabox` (zero MB blobs in Git!).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MaboxGitNotePayload {
    pub version: u32,
    pub change_id: String,
    pub template_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_sig: Option<String>,
    pub trace_cas_ref: String,
    pub training_opt_in: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_trace: Option<AgentTracePointer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entire: Option<EntireSessionPointer>,
}

impl MaboxGitNotePayload {
    /// Serializes this note to compact JSON and enforces the `< 4 KiB` ceiling
    /// so large blobs can never bloat Git history.
    ///
    /// # Errors
    ///
    /// Returns [`TrajectoryError::NoteTooLarge`] if serialized JSON exceeds
    /// [`MAX_GIT_NOTE_BYTES`].
    pub fn to_compact_json(&self) -> Result<String, TrajectoryError> {
        let json = serde_json::to_string(self)
            .map_err(|err| TrajectoryError::Compression(err.to_string()))?;
        if json.len() > MAX_GIT_NOTE_BYTES {
            return Err(TrajectoryError::NoteTooLarge(json.len()));
        }
        Ok(json)
    }

    /// Renders standard Git commit trailers compatible with `git ai blame`,
    /// `Agent Trace`, and `Entire`.
    #[must_use]
    pub fn render_commit_trailers(&self) -> String {
        let mut lines = vec![
            format!("Mabox-Change-Id: {}", self.change_id),
            format!("Mabox-Trace-Ref: {}", self.trace_cas_ref),
        ];
        if let Some(cp) = &self.checkpoint_ref {
            lines.push(format!("Mabox-Checkpoint-Ref: {cp}"));
        }
        if let Some(at) = &self.agent_trace {
            lines.push(format!("Agent-Trace-Ref: {}", at.trace_uri));
        }
        if let Some(ent) = &self.entire {
            lines.push(format!("Entire-Session: {}", ent.session_id));
        }
        lines.join("\n")
    }
}

/// Content-addressed blob store for sidecar trajectory & patch archives (`traces/` prefix).
pub trait CasBlobStore: Send + Sync {
    /// Stores bytes under `<prefix>/<sha256><ext>` and returns `cas://<prefix>/<sha256>`.
    ///
    /// # Errors
    ///
    /// Returns [`TrajectoryError::CasIo`] if writing fails.
    fn put_blob(&self, prefix: &str, bytes: &[u8]) -> Result<String, TrajectoryError>;

    /// Reads bytes previously stored at `cas_ref`.
    ///
    /// # Errors
    ///
    /// Returns [`TrajectoryError::NotFound`] or [`TrajectoryError::CasIo`].
    fn get_blob(&self, cas_ref: &str) -> Result<Vec<u8>, TrajectoryError>;
}

/// In-memory CAS blob store for unit & end-to-end tests.
#[derive(Default)]
pub struct InMemoryCasStore {
    blobs: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl InMemoryCasStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl CasBlobStore for InMemoryCasStore {
    fn put_blob(&self, prefix: &str, bytes: &[u8]) -> Result<String, TrajectoryError> {
        let digest = sha256_hex(bytes);
        let clean_prefix = prefix.trim_matches('/');
        let uri = format!("cas://{clean_prefix}/{digest}");
        let mut guard = self
            .blobs
            .lock()
            .map_err(|_| TrajectoryError::CasIo("in-memory CAS mutex poisoned".to_owned()))?;
        guard.insert(uri.clone(), bytes.to_vec());
        Ok(uri)
    }

    fn get_blob(&self, cas_ref: &str) -> Result<Vec<u8>, TrajectoryError> {
        let guard = self
            .blobs
            .lock()
            .map_err(|_| TrajectoryError::CasIo("in-memory CAS mutex poisoned".to_owned()))?;
        guard
            .get(cas_ref)
            .cloned()
            .ok_or_else(|| TrajectoryError::NotFound(cas_ref.to_owned()))
    }
}

/// Local filesystem CAS blob store (used by `mabox-git-server` alongside local `mabox dev`).
#[derive(Clone, Debug)]
pub struct LocalDirCasStore {
    root: PathBuf,
}

impl LocalDirCasStore {
    /// Creates a local directory-backed CAS store rooted at `root`.
    ///
    /// # Errors
    ///
    /// Returns [`TrajectoryError::CasIo`] if creating `root` fails.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, TrajectoryError> {
        let root_buf = root.as_ref().to_path_buf();
        std::fs::create_dir_all(&root_buf)
            .map_err(|err| TrajectoryError::CasIo(format!("{}: {err}", root_buf.display())))?;
        Ok(Self { root: root_buf })
    }

    fn path_for_uri(&self, cas_ref: &str) -> Result<PathBuf, TrajectoryError> {
        let Some(rest) = cas_ref.strip_prefix("cas://") else {
            return Err(TrajectoryError::CasIo(format!(
                "invalid CAS URI {cas_ref:?}"
            )));
        };
        let Some((prefix, digest)) = rest.split_once('/') else {
            return Err(TrajectoryError::CasIo(format!(
                "invalid CAS URI {cas_ref:?}"
            )));
        };
        if prefix.is_empty()
            || prefix.contains("..")
            || prefix.contains('/')
            || digest.len() != 64
            || !digest.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(TrajectoryError::CasIo(format!(
                "unsafe CAS URI {cas_ref:?}"
            )));
        }
        Ok(self.root.join(prefix).join(format!("{digest}.blob")))
    }
}

impl CasBlobStore for LocalDirCasStore {
    fn put_blob(&self, prefix: &str, bytes: &[u8]) -> Result<String, TrajectoryError> {
        let clean_prefix = prefix.trim_matches('/');
        if clean_prefix.is_empty() || clean_prefix.contains("..") || clean_prefix.contains('/') {
            return Err(TrajectoryError::CasIo(format!(
                "invalid CAS prefix {prefix:?}"
            )));
        }
        let digest = sha256_hex(bytes);
        let uri = format!("cas://{clean_prefix}/{digest}");
        let path = self.path_for_uri(&uri)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| TrajectoryError::CasIo(format!("{}: {err}", parent.display())))?;
        }
        if !path.exists() {
            std::fs::write(&path, bytes)
                .map_err(|err| TrajectoryError::CasIo(format!("{}: {err}", path.display())))?;
        }
        Ok(uri)
    }

    fn get_blob(&self, cas_ref: &str) -> Result<Vec<u8>, TrajectoryError> {
        let path = self.path_for_uri(cas_ref)?;
        if !path.is_file() {
            return Err(TrajectoryError::NotFound(cas_ref.to_owned()));
        }
        std::fs::read(&path)
            .map_err(|err| TrajectoryError::CasIo(format!("{}: {err}", path.display())))
    }
}
