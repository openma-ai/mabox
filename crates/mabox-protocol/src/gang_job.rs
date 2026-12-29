//! Domain-agnostic wire schemas for Multi-Node Gang (`LeaderWorkerSet`) and
//! `Preemptible Batch Job` lifecycle + atomic multi-rank `step_N.manifest.json`
//! checkpoint barriers (Issue #234).

use std::collections::BTreeMap;
use std::io;

use serde::{Deserialize, Serialize};

/// Default rendezvous port injected as `MASTER_PORT`.
pub const DEFAULT_GANG_MASTER_PORT: u16 = 29_500;
/// Default Batch Job scheduling priority (`0..=100`; Services outrank batch jobs).
pub const DEFAULT_JOB_PRIORITY: u8 = 50;
/// Default Spot preemption evacuation budget (`25 s` inside a 30 s cloud Spot window).
pub const DEFAULT_JOB_DRAIN_BUDGET_MS: u64 = 25_000;
/// Default maximum coupled-failure retries before transitioning to terminal `Failed`.
pub const DEFAULT_JOB_MAX_RETRIES: u32 = 3;
/// Default heartbeat loss grace window before coupled Gang teardown (`15 s`).
pub const DEFAULT_GANG_HEARTBEAT_GRACE_MS: u64 = 15_000;
/// Default minimum `T_idle / T_switch` ratio for whole-Gang idle-window flipping.
pub const DEFAULT_GANG_MIN_IDLE_FLIP_RATIO: u32 = 2;
/// Hard ceiling on a serialized `step_N.manifest.json` barrier object (4 MiB, fail-closed).
pub const MAX_GANG_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

const fn default_world_size() -> u32 {
    1
}

const fn default_master_port() -> u16 {
    DEFAULT_GANG_MASTER_PORT
}

const fn default_heartbeat_grace_ms() -> u64 {
    DEFAULT_GANG_HEARTBEAT_GRACE_MS
}

const fn default_min_idle_flip_ratio() -> u32 {
    DEFAULT_GANG_MIN_IDLE_FLIP_RATIO
}

const fn default_vcpu_count() -> u32 {
    1
}

const fn default_memory_mib() -> u64 {
    512
}

fn default_pool() -> String {
    "default".to_owned()
}

const fn default_priority() -> u8 {
    DEFAULT_JOB_PRIORITY
}

const fn default_true() -> bool {
    true
}

const fn default_drain_budget_ms() -> u64 {
    DEFAULT_JOB_DRAIN_BUDGET_MS
}

const fn default_max_retries() -> u32 {
    DEFAULT_JOB_MAX_RETRIES
}

/// Topology-domain co-location mode for a Multi-Node Gang.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GangTopologyModeWire {
    #[default]
    SameRdmaDomainRequired,
    BestEffortSameDomain,
}

/// Multi-Node Gang (`LeaderWorkerSet`) placement & rendezvous specification.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GangSpecWire {
    #[serde(default = "default_world_size")]
    pub world_size: u32,
    #[serde(default)]
    pub topology_mode: GangTopologyModeWire,
    #[serde(default)]
    pub rdma_required: bool,
    #[serde(default = "default_master_port")]
    pub master_port: u16,
    #[serde(default = "default_heartbeat_grace_ms")]
    pub heartbeat_grace_ms: u64,
    #[serde(default = "default_min_idle_flip_ratio")]
    pub min_idle_flip_ratio: u32,
}

impl Default for GangSpecWire {
    fn default() -> Self {
        Self {
            world_size: default_world_size(),
            topology_mode: GangTopologyModeWire::SameRdmaDomainRequired,
            rdma_required: false,
            master_port: default_master_port(),
            heartbeat_grace_ms: default_heartbeat_grace_ms(),
            min_idle_flip_ratio: default_min_idle_flip_ratio(),
        }
    }
}

/// Per-rank runtime execution state within a Multi-Node Gang.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GangMemberStateWire {
    #[default]
    Pending,
    Running,
    Evacuating,
    Paused,
    Succeeded,
    Failed,
    Terminated,
}

/// One rank member (`rank = 0` Leader, `rank > 0` Worker) of a scheduled Gang.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GangMemberWire {
    pub rank: u32,
    pub sandbox_id: String,
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_addr: Option<String>,
    #[serde(default)]
    pub state: GangMemberStateWire,
}

/// Single rank's verified checkpoint shard inside `step_N.manifest.json`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GangCheckpointShardWire {
    pub rank: u32,
    pub digest_sha256: String,
    pub size_bytes: u64,
    pub uri: String,
}

/// Canonical `step_N.manifest.json` atomic multi-rank checkpoint barrier object.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GangCheckpointManifestWire {
    pub job_id: String,
    pub step: u64,
    pub world_size: u32,
    pub epoch: u64,
    pub storage_tier: String,
    pub shards: BTreeMap<u32, GangCheckpointShardWire>,
    pub committed_unix_ms: u64,
}

/// Returns the canonical filename (`step_<N>.manifest.json`) for a barrier step.
#[must_use]
pub fn gang_manifest_filename(step: u64) -> String {
    format!("step_{step}.manifest.json")
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

impl GangCheckpointManifestWire {
    /// Validates fail-closed completeness and digest integrity of every rank shard.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidData`] if any field or rank shard is invalid.
    pub fn validate(&self) -> io::Result<()> {
        if self.job_id.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "manifest job_id must be non-empty",
            ));
        }
        if self.step == 0 || self.world_size == 0 || self.epoch == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "manifest step, world_size, and epoch must be > 0",
            ));
        }
        if self.storage_tier.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "manifest storage_tier must be non-empty",
            ));
        }
        let expected = usize::try_from(self.world_size).unwrap_or(usize::MAX);
        if self.shards.len() != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "manifest shard count {} does not match world_size {}",
                    self.shards.len(),
                    self.world_size
                ),
            ));
        }
        for rank in 0..self.world_size {
            let Some(shard) = self.shards.get(&rank) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("manifest missing rank {rank} shard"),
                ));
            };
            if shard.rank != rank
                || !is_valid_sha256_hex(&shard.digest_sha256)
                || shard.size_bytes == 0
                || shard.uri.trim().is_empty()
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("manifest has invalid shard metadata for rank {rank}"),
                ));
            }
        }
        Ok(())
    }
}

/// Serializes and validates a canonical `step_N.manifest.json` barrier payload.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidData`] if validation fails or payload exceeds
/// [`MAX_GANG_MANIFEST_BYTES`].
pub fn encode_gang_manifest_json(manifest: &GangCheckpointManifestWire) -> io::Result<Vec<u8>> {
    manifest.validate()?;
    let bytes = serde_json::to_vec(manifest).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("manifest serialize failed: {err}"),
        )
    })?;
    if bytes.len() > MAX_GANG_MANIFEST_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "manifest exceeds MAX_GANG_MANIFEST_BYTES ({} > {MAX_GANG_MANIFEST_BYTES})",
                bytes.len()
            ),
        ));
    }
    Ok(bytes)
}

/// Parses and validates a `step_N.manifest.json` barrier payload fail-closed.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidData`] on oversized, malformed, or incomplete payloads.
pub fn decode_gang_manifest_json(bytes: &[u8]) -> io::Result<GangCheckpointManifestWire> {
    if bytes.is_empty() || bytes.len() > MAX_GANG_MANIFEST_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "manifest payload is empty or exceeds MAX_GANG_MANIFEST_BYTES",
        ));
    }
    let manifest: GangCheckpointManifestWire = serde_json::from_slice(bytes).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("manifest parse failed: {err}"),
        )
    })?;
    manifest.validate()?;
    Ok(manifest)
}

/// Generic `Preemptible Batch Job` submission specification (single-node or Multi-Node Gang).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BatchJobSpecWire {
    pub job_id: String,
    #[serde(default)]
    pub tenant: String,
    pub image_ref: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default = "default_vcpu_count")]
    pub vcpu_count: u32,
    #[serde(default = "default_memory_mib")]
    pub memory_mib: u64,
    #[serde(default)]
    pub gpu_count: u32,
    #[serde(default = "default_pool")]
    pub pool: String,
    #[serde(default)]
    pub gang: GangSpecWire,
    #[serde(default = "default_priority")]
    pub priority: u8,
    #[serde(default = "default_true")]
    pub preemptible: bool,
    #[serde(default = "default_drain_budget_ms")]
    pub drain_budget_ms: u64,
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

/// Validates a DNS-safe job identifier (`[a-z0-9-]`, 1..=63 chars, no leading/trailing `-`).
///
/// # Errors
///
/// Returns an explicit description if `job_id` is invalid.
pub fn validate_batch_job_id(job_id: &str) -> Result<(), String> {
    if job_id.is_empty() || job_id.len() > 63 {
        return Err(format!("job_id {job_id:?} must be 1..=63 characters"));
    }
    let bytes = job_id.as_bytes();
    if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
        return Err(format!("job_id {job_id:?} must not start or end with '-'"));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(format!(
            "job_id {job_id:?} must contain only lowercase ASCII [a-z0-9-]"
        ));
    }
    Ok(())
}

impl BatchJobSpecWire {
    /// Validates all fail-closed boundaries on this Batch Job specification.
    ///
    /// # Errors
    ///
    /// Returns an explicit validation error message when any invariant is violated.
    pub fn validate(&self) -> Result<(), String> {
        validate_batch_job_id(&self.job_id)?;
        if self.tenant.trim().is_empty() {
            return Err("job tenant must be non-empty".to_owned());
        }
        if self.image_ref.trim().is_empty() {
            return Err("job image_ref must be non-empty".to_owned());
        }
        if self.vcpu_count == 0 || self.memory_mib == 0 {
            return Err("job vcpu_count and memory_mib must be > 0".to_owned());
        }
        if self.gang.world_size == 0 {
            return Err("gang.world_size must be >= 1".to_owned());
        }
        if self.gang.master_port == 0 {
            return Err("gang.master_port must be > 0".to_owned());
        }
        if self.drain_budget_ms < 1_000 {
            return Err("drain_budget_ms must be >= 1000".to_owned());
        }
        if self.priority > 100 {
            return Err("priority must be in 0..=100".to_owned());
        }
        Ok(())
    }
}

/// Full control-plane wire view of a `Preemptible Batch Job` and its Gang members.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BatchJobRecordWire {
    pub spec: BatchJobSpecWire,
    pub phase: String,
    pub epoch: u64,
    pub attempt: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master_addr: Option<String>,
    #[serde(default)]
    pub members: Vec<GangMemberWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committed_manifest: Option<GangCheckpointManifestWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evacuation_reason: Option<String>,
    pub created_unix_ms: u64,
    pub updated_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_unix_ms: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex64(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn gang_manifest_codec_and_job_spec_validation_fail_closed() {
        assert_eq!(MAX_GANG_MANIFEST_BYTES, 4_194_304);
        assert_eq!(gang_manifest_filename(7), "step_7.manifest.json");
        let mut shards = BTreeMap::new();
        shards.insert(
            0,
            GangCheckpointShardWire {
                rank: 0,
                digest_sha256: hex64('a'),
                size_bytes: 1024,
                uri: "tier2://ring/job-a/step-1/rank-0.bin".to_owned(),
            },
        );
        shards.insert(
            1,
            GangCheckpointShardWire {
                rank: 1,
                digest_sha256: hex64('b'),
                size_bytes: 2048,
                uri: "tier2://ring/job-a/step-1/rank-1.bin".to_owned(),
            },
        );
        let manifest = GangCheckpointManifestWire {
            job_id: "train-job-1".to_owned(),
            step: 1,
            world_size: 2,
            epoch: 1,
            storage_tier: "tier2_write_back_nvme".to_owned(),
            shards,
            committed_unix_ms: 10_000,
        };
        let encoded = encode_gang_manifest_json(&manifest).expect("encode valid manifest");
        let decoded = decode_gang_manifest_json(&encoded).expect("decode valid manifest");
        assert_eq!(decoded, manifest);

        // Fail-closed validation cases (every branch & boundary).
        assert!(decode_gang_manifest_json(&[]).is_err());
        #[cfg(not(miri))]
        assert!(decode_gang_manifest_json(&vec![b' '; MAX_GANG_MANIFEST_BYTES + 1]).is_err());
        assert!(decode_gang_manifest_json(b"{not-json").is_err());
        let mut missing_rank = manifest.clone();
        missing_rank.shards.remove(&1);
        assert!(encode_gang_manifest_json(&missing_rank).is_err());
        let mut sparse_ranks = manifest.clone();
        let rank1_shard = sparse_ranks.shards.remove(&1).expect("r1");
        sparse_ranks.shards.insert(2, rank1_shard);
        assert!(encode_gang_manifest_json(&sparse_ranks).is_err());
        let mut bad_step = manifest.clone();
        bad_step.step = 0;
        assert!(encode_gang_manifest_json(&bad_step).is_err());
        let mut bad_world = manifest.clone();
        bad_world.world_size = 0;
        assert!(encode_gang_manifest_json(&bad_world).is_err());
        let mut bad_epoch = manifest.clone();
        bad_epoch.epoch = 0;
        assert!(encode_gang_manifest_json(&bad_epoch).is_err());
        let mut bad_tier = manifest.clone();
        bad_tier.storage_tier = " ".to_owned();
        assert!(encode_gang_manifest_json(&bad_tier).is_err());
        let mut bad_job = manifest.clone();
        bad_job.job_id = " ".to_owned();
        assert!(encode_gang_manifest_json(&bad_job).is_err());
        let mut bad_shard_rank = manifest.clone();
        bad_shard_rank.shards.get_mut(&0).expect("r0").rank = 1;
        assert!(encode_gang_manifest_json(&bad_shard_rank).is_err());
        let mut bad_shard_size = manifest.clone();
        bad_shard_size.shards.get_mut(&0).expect("r0").size_bytes = 0;
        assert!(encode_gang_manifest_json(&bad_shard_size).is_err());
        let mut bad_shard_uri = manifest.clone();
        bad_shard_uri.shards.get_mut(&0).expect("r0").uri = "   ".to_owned();
        assert!(encode_gang_manifest_json(&bad_shard_uri).is_err());
        let mut bad_digest_upper = manifest.clone();
        bad_digest_upper
            .shards
            .get_mut(&0)
            .expect("r0")
            .digest_sha256 = hex64('A');
        assert!(encode_gang_manifest_json(&bad_digest_upper).is_err());
        let mut bad_digest_digit_ok = manifest.clone();
        bad_digest_digit_ok
            .shards
            .get_mut(&0)
            .expect("r0")
            .digest_sha256 = hex64('0');
        assert!(encode_gang_manifest_json(&bad_digest_digit_ok).is_ok());
        // Exact-boundary and +1 valid-JSON manifests (kills `> -> >=`, `> -> ==`, `|| -> &&`).
        // Guarded under `not(miri)` because serializing/parsing 4 MiB JSON byte-by-byte
        // under Miri takes >60 minutes while native tests + `cargo-mutants` run in <0.2s.
        #[cfg(not(miri))]
        {
            let mut exact_manifest = manifest.clone();
            exact_manifest.shards.get_mut(&0).expect("r0").uri = "u".to_owned();
            let base_len = serde_json::to_vec(&exact_manifest)
                .expect("base json")
                .len();
            let pad_len = MAX_GANG_MANIFEST_BYTES - base_len + 1;
            exact_manifest.shards.get_mut(&0).expect("r0").uri = "u".repeat(pad_len);
            let exact_bytes = encode_gang_manifest_json(&exact_manifest)
                .expect("exact MAX_GANG_MANIFEST_BYTES ok");
            assert_eq!(exact_bytes.len(), MAX_GANG_MANIFEST_BYTES);
            assert_eq!(
                decode_gang_manifest_json(&exact_bytes).expect("decode exact max ok"),
                exact_manifest
            );

            let mut oversized_manifest = exact_manifest;
            oversized_manifest
                .shards
                .get_mut(&0)
                .expect("r0")
                .uri
                .push('u');
            let oversized_valid_json =
                serde_json::to_vec(&oversized_manifest).expect("valid +1 json");
            assert_eq!(oversized_valid_json.len(), MAX_GANG_MANIFEST_BYTES + 1);
            assert!(encode_gang_manifest_json(&oversized_manifest).is_err());
            assert!(decode_gang_manifest_json(&oversized_valid_json).is_err());
        }
        let mut bad_digest = manifest;
        bad_digest.shards.get_mut(&0).expect("r0").digest_sha256 = "xyz".to_owned();
        assert!(encode_gang_manifest_json(&bad_digest).is_err());

        // BatchJobSpecWire validation & serde defaults.
        let minimal_json =
            r#"{"job_id":"eval-sweep-1","tenant":"acme","image_ref":"/rootfs.ext4"}"#;
        let spec: BatchJobSpecWire = serde_json::from_str(minimal_json).expect("parse defaults");
        assert_eq!(spec.vcpu_count, 1);
        assert_eq!(spec.memory_mib, 512);
        assert_eq!(spec.pool, "default");
        assert_eq!(spec.priority, DEFAULT_JOB_PRIORITY);
        assert!(spec.preemptible);
        assert_eq!(spec.drain_budget_ms, DEFAULT_JOB_DRAIN_BUDGET_MS);
        assert_eq!(spec.max_retries, DEFAULT_JOB_MAX_RETRIES);
        assert_eq!(spec.gang.world_size, 1);
        assert_eq!(spec.gang.master_port, DEFAULT_GANG_MASTER_PORT);
        assert_eq!(
            spec.gang.heartbeat_grace_ms,
            DEFAULT_GANG_HEARTBEAT_GRACE_MS
        );
        assert_eq!(
            spec.gang.min_idle_flip_ratio,
            DEFAULT_GANG_MIN_IDLE_FLIP_RATIO
        );
        assert!(spec.validate().is_ok());

        let gang_default = GangSpecWire::default();
        assert_eq!(gang_default.world_size, 1);
        assert_eq!(gang_default.master_port, DEFAULT_GANG_MASTER_PORT);
        assert_eq!(
            gang_default.heartbeat_grace_ms,
            DEFAULT_GANG_HEARTBEAT_GRACE_MS
        );
        assert_eq!(
            gang_default.min_idle_flip_ratio,
            DEFAULT_GANG_MIN_IDLE_FLIP_RATIO
        );

        assert!(validate_batch_job_id("").is_err());
        assert!(validate_batch_job_id(&"a".repeat(63)).is_ok());
        assert!(validate_batch_job_id(&"a".repeat(64)).is_err());
        assert!(validate_batch_job_id("-bad").is_err());
        assert!(validate_batch_job_id("bad-").is_err());
        assert!(validate_batch_job_id("BAD_ID").is_err());
        assert!(validate_batch_job_id("a0-9z").is_ok());

        let mut bad_spec = spec.clone();
        bad_spec.tenant = " ".to_owned();
        assert!(bad_spec.validate().is_err());
        let mut bad_img = spec.clone();
        bad_img.image_ref = " ".to_owned();
        assert!(bad_img.validate().is_err());
        let mut bad_vcpu = spec.clone();
        bad_vcpu.vcpu_count = 0;
        assert!(bad_vcpu.validate().is_err());
        let mut bad_mem = spec.clone();
        bad_mem.memory_mib = 0;
        assert!(bad_mem.validate().is_err());
        let mut bad_ws = spec.clone();
        bad_ws.gang.world_size = 0;
        assert!(bad_ws.validate().is_err());
        let mut bad_port = spec.clone();
        bad_port.gang.master_port = 0;
        assert!(bad_port.validate().is_err());
        let mut ok_budget = spec.clone();
        ok_budget.drain_budget_ms = 1_000;
        assert!(ok_budget.validate().is_ok());
        let mut bad_budget = spec.clone();
        bad_budget.drain_budget_ms = 999;
        assert!(bad_budget.validate().is_err());
        let mut ok_prio = spec.clone();
        ok_prio.priority = 100;
        assert!(ok_prio.validate().is_ok());
        let mut bad_prio = spec;
        bad_prio.priority = 101;
        assert!(bad_prio.validate().is_err());
    }
}
