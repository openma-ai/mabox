//! Phase 3 Post-Training Flywheel: `ExecutableTrajectory` Exporter for
//! `RLVR` (Harbor / SWE-bench), `DPO` (Human Review/Takeover & Exploration Tree),
//! and `SFT` (verified successful trajectories only) (RFC-0003 §8).
//!
//! Fail-closed privacy & security gates:
//! 1. **Opt-in gate**: Strictly skips any repository or trajectory where
//!    `training_opt_in == false` (default).
//! 2. **Single-tenant isolation gate**: Requires a non-empty `tenant_id` and
//!    strictly guarantees zero cross-tenant mixing (failing closed on explicit
//!    cross-tenant requests).
//! 3. **Final secret-redaction audit pass**: Inspects every serialized JSONL
//!    record before emission and fails closed ([`DatasetExportError::SecretLeakDetected`])
//!    if any raw secret pattern or unredacted token leaks through.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::domain::ExecutionAttestation;
use crate::store::{SqliteForgeStore, StoreError};
use crate::trajectory::{
    CasBlobStore, ExecutableTrajectory, TrajectoryAttemptNode, TrajectoryEnv, TrajectoryError,
};

/// Supported post-training dataset export formats (RFC-0003 §8.2 & §9.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DatasetFormat {
    /// Harbor / SWE-bench compatible RLVR JSONL bound to replayable `base_template_cas`
    /// and signed verifier reward.
    Rlvr,
    /// Direct Preference Optimization JSONL containing both `(rejected: agent, chosen: human/ACP)`
    /// and `(chosen: winning attempt, rejected: failed sibling)` pairs.
    Dpo,
    /// Supervised Fine-Tuning JSONL containing successful verified trajectories only.
    Sft,
}

impl DatasetFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rlvr => "rlvr",
            Self::Dpo => "dpo",
            Self::Sft => "sft",
        }
    }

    /// Parses a single format string (`rlvr`, `dpo`, or `sft`).
    ///
    /// # Errors
    ///
    /// Returns [`DatasetExportError::InvalidRequest`] for unknown formats.
    pub fn parse(raw: &str) -> Result<Self, DatasetExportError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "rlvr" => Ok(Self::Rlvr),
            "dpo" => Ok(Self::Dpo),
            "sft" => Ok(Self::Sft),
            other => Err(DatasetExportError::InvalidRequest(format!(
                "unsupported dataset format {other:?} (expected rlvr, dpo, or sft)"
            ))),
        }
    }
}

/// Fail-closed dataset export error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DatasetExportError {
    InvalidRequest(String),
    CrossTenantViolation {
        requested_tenant: String,
        record_tenant: String,
        trace_id: String,
    },
    SecretLeakDetected {
        trace_id: String,
        format: DatasetFormat,
        pattern: String,
    },
    Store(StoreError),
    Trajectory(TrajectoryError),
}

impl fmt::Display for DatasetExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(msg) => write!(f, "invalid dataset export request: {msg}"),
            Self::CrossTenantViolation {
                requested_tenant,
                record_tenant,
                trace_id,
            } => write!(
                f,
                "fail-closed single-tenant isolation violated: requested tenant {requested_tenant:?} cannot export trace {trace_id:?} owned by {record_tenant:?}"
            ),
            Self::SecretLeakDetected {
                trace_id,
                format,
                pattern,
            } => write!(
                f,
                "fail-closed secret audit blocked export of trace {trace_id:?} ({}): raw secret pattern {pattern:?} detected",
                format.as_str()
            ),
            Self::Store(e) => write!(f, "{e}"),
            Self::Trajectory(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for DatasetExportError {}

/// Request payload for `POST /v1/datasets/export` and `mabox git dataset export`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DatasetExportRequest {
    /// Owning tenant namespace (required; strictly single-tenant).
    pub tenant_id: String,
    /// One or more output formats (`rlvr`, `dpo`, `sft`).
    pub formats: Vec<DatasetFormat>,
    /// Optional repository filter (`owner/repo`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_id: Option<String>,
    /// Optional explicit trace IDs to export (fails closed on cross-tenant access).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trace_ids: Vec<String>,
    /// Optional relative window duration string (e.g. `"7d"`, `"24h"`, `"30m"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    /// Optional explicit destination path/URI metadata echoed in response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_path: Option<String>,
    /// Optional extra sensitive literal strings that must NEVER appear in output.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forbidden_literals: Vec<String>,
}

/// Export summary and generated JSONL datasets keyed by format (`"rlvr"`, `"dpo"`, `"sft"`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DatasetExportResponse {
    pub tenant_id: String,
    pub total_scanned: usize,
    pub exported_trajectories: usize,
    pub skipped_opt_out: usize,
    pub skipped_other_tenant: usize,
    pub record_counts: BTreeMap<String, usize>,
    /// Map of format name (`"rlvr"`, `"dpo"`, `"sft"`) to validated JSONL payload.
    pub datasets_jsonl: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_path: Option<String>,
}

/// Parses a human-friendly relative duration (`7d`, `24h`, `30m`, `60s`, `500ms`) into milliseconds.
///
/// # Errors
///
/// Returns [`DatasetExportError::InvalidRequest`] on malformed duration strings.
pub fn parse_duration_ms(raw: &str) -> Result<u64, DatasetExportError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DatasetExportError::InvalidRequest(
            "empty --since duration".to_owned(),
        ));
    }
    let (num_str, mult_ms): (&str, u64) = if let Some(s) = trimmed.strip_suffix("ms") {
        (s, 1)
    } else if let Some(s) = trimmed.strip_suffix('s') {
        (s, 1_000)
    } else if let Some(s) = trimmed.strip_suffix('m') {
        (s, 60_000)
    } else if let Some(s) = trimmed.strip_suffix('h') {
        (s, 3_600_000)
    } else if let Some(s) = trimmed.strip_suffix('d') {
        (s, 86_400_000)
    } else {
        return Err(DatasetExportError::InvalidRequest(format!(
            "invalid duration {raw:?} (use e.g. 7d, 24h, 30m, 60s, 500ms)"
        )));
    };
    let value: u64 = num_str.trim().parse().map_err(|e| {
        DatasetExportError::InvalidRequest(format!("invalid duration number in {raw:?}: {e}"))
    })?;
    Ok(value.saturating_mul(mult_ms))
}

/// Scans `serialized` for any raw, unredacted secret patterns or caller-supplied
/// forbidden literals. Returns `Some(pattern_label)` if a leak is detected.
#[must_use]
pub fn detect_raw_secret(serialized: &str, forbidden_literals: &[String]) -> Option<String> {
    for lit in forbidden_literals {
        if lit.len() >= 4 && serialized.contains(lit.as_str()) {
            return Some("caller_forbidden_literal".to_owned());
        }
    }

    if serialized.contains("-----BEGIN ") && serialized.contains("PRIVATE KEY-----") {
        return Some("pem_private_key".to_owned());
    }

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

    let mut rest = serialized;
    while !rest.is_empty() {
        if let Some(after_bearer) = rest.strip_prefix("Bearer ") {
            let token_len = after_bearer
                .bytes()
                .take_while(|b| is_secret_token_byte(*b))
                .count();
            if token_len >= 8 {
                let tok = &after_bearer[..token_len];
                if !tok.starts_with("MABOX_SECRET_") {
                    return Some("raw_bearer_token".to_owned());
                }
            }
        }
        for prefix in prefixes {
            if rest.starts_with(prefix) {
                let token_len = rest
                    .bytes()
                    .take_while(|b| is_secret_token_byte(*b))
                    .count();
                if token_len > prefix.len() + 4 {
                    return Some(prefix.to_owned());
                }
            }
        }
        let Some(ch) = rest.chars().next() else {
            break;
        };
        rest = &rest[ch.len_utf8()..];
    }

    None
}

const fn is_secret_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
}

/// Runs the final fail-closed secret audit on a JSONL line before emission.
fn audit_jsonl_line(
    trace_id: &str,
    format: DatasetFormat,
    line: &str,
    forbidden_literals: &[String],
) -> Result<(), DatasetExportError> {
    if let Some(pattern) = detect_raw_secret(line, forbidden_literals) {
        return Err(DatasetExportError::SecretLeakDetected {
            trace_id: trace_id.to_owned(),
            format,
            pattern,
        });
    }
    Ok(())
}

/// Exports opted-in, single-tenant, secret-audited post-training datasets in
/// `RLVR`, `DPO`, and/or `SFT` JSONL format directly from [`SqliteForgeStore`] +
/// [`CasBlobStore`].
///
/// # Errors
///
/// Fails closed on empty `tenant_id`, empty `formats`, explicit cross-tenant
/// request, or any raw secret detected during the final redaction audit pass.
#[allow(clippy::too_many_lines)]
pub fn export_datasets(
    store: &SqliteForgeStore,
    cas: &dyn CasBlobStore,
    req: &DatasetExportRequest,
    now_ms: u64,
) -> Result<DatasetExportResponse, DatasetExportError> {
    let tenant_id = req.tenant_id.trim();
    if tenant_id.is_empty() {
        return Err(DatasetExportError::InvalidRequest(
            "tenant_id must be non-empty for single-tenant isolation".to_owned(),
        ));
    }
    if req.formats.is_empty() {
        return Err(DatasetExportError::InvalidRequest(
            "at least one export format (rlvr, dpo, sft) must be specified".to_owned(),
        ));
    }

    let min_created_at_ms = match req.since.as_deref() {
        Some(dur) => Some(now_ms.saturating_sub(parse_duration_ms(dur)?)),
        None => None,
    };

    // If caller targeted a specific repo, fail closed if that repo belongs to another tenant.
    if let Some(repo_id) = req.repo_id.as_deref()
        && let Some(policy) = store
            .get_repo_policy(repo_id)
            .map_err(DatasetExportError::Store)?
        && policy.tenant_id != tenant_id
    {
        return Err(DatasetExportError::CrossTenantViolation {
            requested_tenant: tenant_id.to_owned(),
            record_tenant: policy.tenant_id,
            trace_id: format!("repo:{repo_id}"),
        });
    }

    let records = store
        .list_trajectories(min_created_at_ms)
        .map_err(DatasetExportError::Store)?;

    let mut lines_by_format: BTreeMap<DatasetFormat, Vec<String>> = BTreeMap::new();
    for fmt in &req.formats {
        lines_by_format.insert(*fmt, Vec::new());
    }

    let mut total_scanned = 0_usize;
    let mut exported_trajectories = 0_usize;
    let mut skipped_opt_out = 0_usize;
    let mut skipped_other_tenant = 0_usize;

    for rec in records {
        if !req.trace_ids.is_empty() && !req.trace_ids.iter().any(|id| id == &rec.trace_id) {
            continue;
        }
        total_scanned += 1;

        let change = store
            .get_change(&rec.change_id)
            .map_err(DatasetExportError::Store)?;
        let repo_id = change
            .as_ref()
            .map_or_else(|| "unknown/repo".to_owned(), |c| c.repo_id.clone());

        if let Some(filter_repo) = req.repo_id.as_deref()
            && repo_id != filter_repo
        {
            continue;
        }

        let policy = store
            .get_repo_policy(&repo_id)
            .map_err(DatasetExportError::Store)?;

        let blob = cas
            .get_blob(&rec.blob_cas_ref)
            .map_err(DatasetExportError::Trajectory)?;
        let traj = ExecutableTrajectory::decode_ndjson_zstd(&blob)
            .map_err(DatasetExportError::Trajectory)?;

        // Determine authoritative owning tenant: repo_policy overrides trajectory default if set,
        // and both must agree with `tenant_id` (fail-closed single-tenant isolation!).
        let effective_tenant = policy
            .as_ref()
            .map_or(traj.tenant_id.as_str(), |p| p.tenant_id.as_str());
        let tenant_mismatch = effective_tenant != tenant_id || traj.tenant_id != tenant_id;
        if tenant_mismatch {
            if !req.trace_ids.is_empty() {
                return Err(DatasetExportError::CrossTenantViolation {
                    requested_tenant: tenant_id.to_owned(),
                    record_tenant: effective_tenant.to_owned(),
                    trace_id: rec.trace_id,
                });
            }
            skipped_other_tenant += 1;
            continue;
        }

        // Strict fail-closed opt-in gate:
        // Requires BOTH trajectory record opt-in AND trajectory blob opt-in, AND
        // repo policy (when present) must also be `export_for_training == true`.
        let repo_opt_in = policy.as_ref().is_none_or(|p| p.export_for_training);
        if !rec.training_opt_in || !traj.training_opt_in || !repo_opt_in {
            skipped_opt_out += 1;
            continue;
        }

        exported_trajectories += 1;

        if let Some(rlvr_lines) = lines_by_format.get_mut(&DatasetFormat::Rlvr) {
            for line in build_rlvr_records(tenant_id, &repo_id, &traj)? {
                audit_jsonl_line(
                    &traj.trace_id,
                    DatasetFormat::Rlvr,
                    &line,
                    &req.forbidden_literals,
                )?;
                rlvr_lines.push(line);
            }
        }

        if let Some(dpo_lines) = lines_by_format.get_mut(&DatasetFormat::Dpo) {
            for line in build_dpo_records(tenant_id, &repo_id, &traj)? {
                audit_jsonl_line(
                    &traj.trace_id,
                    DatasetFormat::Dpo,
                    &line,
                    &req.forbidden_literals,
                )?;
                dpo_lines.push(line);
            }
        }

        if let Some(sft_lines) = lines_by_format.get_mut(&DatasetFormat::Sft) {
            for line in build_sft_records(tenant_id, &repo_id, &traj)? {
                audit_jsonl_line(
                    &traj.trace_id,
                    DatasetFormat::Sft,
                    &line,
                    &req.forbidden_literals,
                )?;
                sft_lines.push(line);
            }
        }
    }

    let mut record_counts = BTreeMap::new();
    let mut datasets_jsonl = BTreeMap::new();
    for (fmt, lines) in lines_by_format {
        let key = fmt.as_str().to_owned();
        record_counts.insert(key.clone(), lines.len());
        let mut joined = lines.join("\n");
        if !joined.is_empty() {
            joined.push('\n');
        }
        datasets_jsonl.insert(key, joined);
    }

    Ok(DatasetExportResponse {
        tenant_id: tenant_id.to_owned(),
        total_scanned,
        exported_trajectories,
        skipped_opt_out,
        skipped_other_tenant,
        record_counts,
        datasets_jsonl,
        out_path: req.out_path.clone(),
    })
}

/// Harbor / SWE-bench compatible RLVR record bound to replayable `base_template_cas`
/// and signed execution attestation.
fn build_rlvr_records(
    tenant_id: &str,
    repo_id: &str,
    traj: &ExecutableTrajectory,
) -> Result<Vec<String>, DatasetExportError> {
    let mut out = Vec::new();
    for attempt in &traj.tree {
        let verifier_commands: Vec<String> = attempt
            .tool_io
            .iter()
            .filter(|io| io.tool == "mabox.verify")
            .map(|io| io.input_summary.clone())
            .collect();
        let reward = if attempt.verifier_passed && attempt.verifier_exit_code == Some(0) {
            1.0_f64
        } else {
            0.0_f64
        };
        let record = json!({
            "schema": "harbor-swebench-rlvr/v1",
            "instance_id": format!("{}:{}:{}", repo_id, traj.change_id, attempt.attempt_id),
            "tenant_id": tenant_id,
            "repo_id": repo_id,
            "trace_id": traj.trace_id,
            "change_id": traj.change_id,
            "attempt_id": attempt.attempt_id,
            "harness_ref": attempt.harness_ref,
            "env": replayable_env_json(&traj.env),
            "verifier_commands": verifier_commands,
            "verifier_exit_code": attempt.verifier_exit_code,
            "verifier_passed": attempt.verifier_passed,
            "reward": reward,
            "step_commits": attempt.step_commits,
            "turns": attempt.turns,
            "tool_io": attempt.tool_io,
            "attestation": attestation_summary_json(traj.attestation.as_ref()),
        });
        let line = serde_json::to_string(&record)
            .map_err(|e| DatasetExportError::InvalidRequest(e.to_string()))?;
        out.push(line);
    }
    Ok(out)
}

/// DPO preference pairs JSONL:
/// 1. Human review / ACP takeover pair `(rejected: agent attempt, chosen: human merged commit, critique)`
/// 2. Exploration-tree sibling pairs `(chosen: winning verified attempt, rejected: failed sibling attempt)`
fn build_dpo_records(
    tenant_id: &str,
    repo_id: &str,
    traj: &ExecutableTrajectory,
) -> Result<Vec<String>, DatasetExportError> {
    let mut out = Vec::new();

    let winning = traj
        .tree
        .iter()
        .find(|n| n.selected && n.verifier_passed)
        .or_else(|| traj.tree.iter().find(|n| n.verifier_passed));

    // 1. Human review / ACP takeover preference pair (`(rejected: agent, chosen: human, critique)`).
    let has_human_correction = traj.human_feedback.takeover_acp_diff.is_some()
        || traj.human_feedback.final_merged_commit.is_some();
    if has_human_correction && let Some(agent_attempt) = winning.or_else(|| traj.tree.first()) {
        let pair = json!({
            "schema": "mabox-dpo/v1",
            "pair_source": "human_takeover",
            "tenant_id": tenant_id,
            "repo_id": repo_id,
            "trace_id": traj.trace_id,
            "change_id": traj.change_id,
            "env": replayable_env_json(&traj.env),
            "prompt": extract_prompt(agent_attempt),
            "rejected": {
                "attempt_id": agent_attempt.attempt_id,
                "harness_ref": agent_attempt.harness_ref,
                "step_commits": agent_attempt.step_commits,
                "tool_io": agent_attempt.tool_io,
            },
            "chosen": {
                "final_merged_commit": traj.human_feedback.final_merged_commit,
                "takeover_acp_diff": traj.human_feedback.takeover_acp_diff,
            },
            "critique": traj.human_feedback.review_comments,
        });
        let line = serde_json::to_string(&pair)
            .map_err(|e| DatasetExportError::InvalidRequest(e.to_string()))?;
        out.push(line);
    }

    // 2. Exploration-tree sibling pairs (winning verified vs. every failed sibling attempt).
    if let Some(winner) = winning {
        for loser in traj.tree.iter().filter(|n| !n.verifier_passed) {
            let pair = json!({
                "schema": "mabox-dpo/v1",
                "pair_source": "exploration_tree",
                "tenant_id": tenant_id,
                "repo_id": repo_id,
                "trace_id": traj.trace_id,
                "change_id": traj.change_id,
                "env": replayable_env_json(&traj.env),
                "prompt": extract_prompt(winner),
                "chosen": {
                    "attempt_id": winner.attempt_id,
                    "harness_ref": winner.harness_ref,
                    "step_commits": winner.step_commits,
                    "verifier_exit_code": winner.verifier_exit_code,
                    "tool_io": winner.tool_io,
                },
                "rejected": {
                    "attempt_id": loser.attempt_id,
                    "harness_ref": loser.harness_ref,
                    "step_commits": loser.step_commits,
                    "verifier_exit_code": loser.verifier_exit_code,
                    "tool_io": loser.tool_io,
                },
                "critique": [],
            });
            let line = serde_json::to_string(&pair)
                .map_err(|e| DatasetExportError::InvalidRequest(e.to_string()))?;
            out.push(line);
        }
    }

    Ok(out)
}

/// SFT JSONL: successful verified trajectories only.
fn build_sft_records(
    tenant_id: &str,
    repo_id: &str,
    traj: &ExecutableTrajectory,
) -> Result<Vec<String>, DatasetExportError> {
    let mut out = Vec::new();
    for attempt in traj
        .tree
        .iter()
        .filter(|n| n.verifier_passed && n.verifier_exit_code == Some(0))
    {
        let record = json!({
            "schema": "mabox-sft/v1",
            "tenant_id": tenant_id,
            "repo_id": repo_id,
            "trace_id": traj.trace_id,
            "change_id": traj.change_id,
            "attempt_id": attempt.attempt_id,
            "harness_ref": attempt.harness_ref,
            "env": replayable_env_json(&traj.env),
            "messages": attempt.turns,
            "tool_io": attempt.tool_io,
            "step_commits": attempt.step_commits,
            "attestation": attestation_summary_json(traj.attestation.as_ref()),
        });
        let line = serde_json::to_string(&record)
            .map_err(|e| DatasetExportError::InvalidRequest(e.to_string()))?;
        out.push(line);
    }
    Ok(out)
}

fn replayable_env_json(env: &TrajectoryEnv) -> serde_json::Value {
    json!({
        "repo_commit": env.repo_commit,
        "base_template_cas": env.base_template_cas,
        "harness_id_version": env.harness_id_version,
        "isolation_class": env.isolation_class,
    })
}

fn attestation_summary_json(att: Option<&ExecutionAttestation>) -> serde_json::Value {
    match att {
        Some(a) => serde_json::to_value(a).unwrap_or(serde_json::Value::Null),
        None => serde_json::Value::Null,
    }
}

fn extract_prompt(attempt: &TrajectoryAttemptNode) -> String {
    attempt
        .turns
        .iter()
        .find(|t| t.role == "user")
        .map_or_else(String::new, |t| t.content.clone())
}
