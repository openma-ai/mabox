//! Canonical, host-generated execution attestation envelope types (RFC-0003 §11.1 #3).
//!
//! Attestation payloads and envelopes are defined here as pure data types with
//! deterministic canonical JSON serialization so they can be exchanged across
//! `mabox-node`, `mabox-control`, `mabox-cli`, and external verifiers without
//! pulling cryptographic signing primitives into `mabox-guest-agent`.
//!
//! **Security invariant**: Attestations are constructed and signed strictly on
//! the host (`mabox-node` / `mabox-control`), NEVER inside the guest VM.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Current canonical schema version for [`ExecutionAttestationPayload`].
pub const ATTESTATION_SCHEMA_VERSION: u32 = 1;

/// Canonical signing algorithm identifier for Ed25519 execution attestations.
pub const ATTESTATION_ALGORITHM_ED25519: &str = "ed25519";

/// Kind of host-attested sandbox operation recorded in a receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationKind {
    /// Host-attested guest command execution (`exec`).
    Exec,
    /// Host-attested sandbox checkpoint creation (`pause`, `snapshot`, `live_disk_snapshot`).
    Checkpoint,
}

impl AttestationKind {
    /// Returns the canonical lowercase string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exec => "exec",
            Self::Checkpoint => "checkpoint",
        }
    }
}

impl fmt::Display for AttestationKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Canonical, host-generated execution attestation payload.
///
/// Generated strictly on the host (`mabox-node` / `mabox-control`) from
/// host-verified sandbox metadata, command digest, and `mabox-proxy` egress
/// telemetry. NEVER includes plaintext secret values or guest-supplied
/// trust assertions.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExecutionAttestationPayload {
    pub schema_version: u32,
    pub kind: AttestationKind,
    pub tenant: String,
    pub sandbox_id: String,
    pub node_id: String,
    pub isolation_class: String,
    pub template_digest: Option<String>,
    pub harness_digest: Option<String>,
    pub input_checkpoint_id: Option<String>,
    pub output_checkpoint_id: Option<String>,
    /// SHA-256 hex digest of canonical `(program, args, cwd)`. NEVER includes
    /// plaintext secret environment values.
    pub command_digest: Option<String>,
    pub exit_code: Option<i32>,
    pub oom_killed: bool,
    /// Deduplicated, lexicographically sorted lowercase hostnames observed by
    /// the host `mabox-proxy` / firewall telemetry. NEVER contains secret values.
    #[serde(default)]
    pub egress_hosts_observed: Vec<String>,
    pub started_at_unix_ms: u64,
    pub finished_at_unix_ms: u64,
}

impl ExecutionAttestationPayload {
    /// Normalizes canonical payload invariants in-place (enforces
    /// `schema_version` when unset and sorts/deduplicates `egress_hosts_observed`).
    pub fn normalize(&mut self) {
        if self.schema_version == 0 {
            self.schema_version = ATTESTATION_SCHEMA_VERSION;
        }
        self.egress_hosts_observed =
            normalize_egress_hosts(std::mem::take(&mut self.egress_hosts_observed));
    }

    /// Serializes this payload to deterministic, compact canonical JSON bytes
    /// with lexicographically sorted object keys at every nesting level.
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if serialization fails.
    pub fn canonical_json_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        let value = serde_json::to_value(self)?;
        canonical_json_value_bytes(&value)
    }
}

/// Cryptographically signed execution or checkpoint attestation receipt.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignedExecutionAttestation {
    /// Signing key identifier used for offline lookup and key rotation.
    pub key_id: String,
    /// Signing algorithm identifier (`"ed25519"`).
    pub algorithm: String,
    /// Canonical host-generated attestation payload.
    pub payload: ExecutionAttestationPayload,
    /// Lowercase hex-encoded SHA-256 digest of `payload.canonical_json_bytes()`.
    pub payload_sha256: String,
    /// Standard RFC 4648 base64-encoded Ed25519 signature over canonical payload bytes.
    pub signature_base64: String,
}

/// Public verification key advertised by a `mabox-node` or `mabox-control` host.
///
/// Private key material NEVER appears in this type, heartbeats, snapshots, or APIs.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AttestationPublicKey {
    pub key_id: String,
    pub algorithm: String,
    pub public_key_base64: String,
    pub node_id: String,
    pub created_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
}

/// Public key set returned by `GET /v1/attestations/public-keys` for offline
/// and online verification across key rotations.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AttestationKeySet {
    #[serde(default)]
    pub keys: Vec<AttestationPublicKey>,
}

impl AttestationKeySet {
    /// Looks up a public key by `key_id`.
    #[must_use]
    pub fn find_key(&self, key_id: &str) -> Option<&AttestationPublicKey> {
        self.keys.iter().find(|key| key.key_id == key_id)
    }

    /// Inserts or updates a public key by `key_id`, maintaining deterministic
    /// ordering across `(node_id, created_at_unix_ms, key_id)`.
    pub fn upsert(&mut self, key: AttestationPublicKey) {
        if let Some(existing) = self.keys.iter_mut().find(|k| k.key_id == key.key_id) {
            *existing = key;
        } else {
            self.keys.push(key);
        }
        self.keys.sort_by(|a, b| {
            a.node_id
                .cmp(&b.node_id)
                .then_with(|| a.created_at_unix_ms.cmp(&b.created_at_unix_ms))
                .then_with(|| a.key_id.cmp(&b.key_id))
        });
    }
}

/// Deterministic failure reasons returned by offline attestation verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AttestationVerificationError {
    UnsupportedSchemaVersion(u32),
    UnsupportedAlgorithm(String),
    UnknownKeyId(String),
    KeyAlgorithmMismatch {
        key_id: String,
        expected: String,
        found: String,
    },
    KeyExpired {
        key_id: String,
        expires_at_unix_ms: u64,
        attested_at_unix_ms: u64,
    },
    InvalidPublicKeyEncoding(String),
    InvalidSignatureEncoding(String),
    PayloadHashMismatch {
        expected: String,
        actual: String,
    },
    CanonicalizationFailed(String),
    InvalidSignature,
}

impl fmt::Display for AttestationVerificationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion(version) => {
                write!(
                    formatter,
                    "unsupported attestation schema_version: {version}"
                )
            }
            Self::UnsupportedAlgorithm(alg) => {
                write!(formatter, "unsupported attestation algorithm: {alg:?}")
            }
            Self::UnknownKeyId(key_id) => {
                write!(formatter, "unknown attestation signing key_id: {key_id:?}")
            }
            Self::KeyAlgorithmMismatch {
                key_id,
                expected,
                found,
            } => write!(
                formatter,
                "attestation key {key_id:?} algorithm mismatch: expected {expected:?}, found {found:?}"
            ),
            Self::KeyExpired {
                key_id,
                expires_at_unix_ms,
                attested_at_unix_ms,
            } => write!(
                formatter,
                "attestation key {key_id:?} expired at {expires_at_unix_ms} (before attestation finished_at_unix_ms {attested_at_unix_ms})"
            ),
            Self::InvalidPublicKeyEncoding(msg) => {
                write!(formatter, "invalid attestation public key encoding: {msg}")
            }
            Self::InvalidSignatureEncoding(msg) => {
                write!(formatter, "invalid attestation signature encoding: {msg}")
            }
            Self::PayloadHashMismatch { expected, actual } => write!(
                formatter,
                "attestation payload_sha256 mismatch: expected {expected}, computed {actual}"
            ),
            Self::CanonicalizationFailed(msg) => {
                write!(
                    formatter,
                    "failed to canonicalize attestation payload: {msg}"
                )
            }
            Self::InvalidSignature => {
                formatter.write_str("attestation Ed25519 signature verification failed")
            }
        }
    }
}

impl std::error::Error for AttestationVerificationError {}

/// Sanitizes, lowercases, sorts, and deduplicates observed egress hostnames.
///
/// Strips any trailing port or FQDN root dot and rejects strings containing
/// whitespace, userinfo (`@`), paths (`/`), queries (`?`), or fragments (`#`)
/// so URLs or secret-bearing strings can never leak into attestation receipts.
#[must_use]
pub fn normalize_egress_hosts<I, S>(hosts: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut set = BTreeSet::new();
    for raw in hosts {
        if let Some(normalized) = sanitize_egress_hostname(raw.as_ref()) {
            set.insert(normalized);
        }
    }
    set.into_iter().collect()
}

/// Sanitizes a single host string into a normalized lowercase hostname.
#[must_use]
pub fn sanitize_egress_hostname(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains(['@', '/', '?', '#', '\\'])
        || trimmed.chars().any(char::is_whitespace)
    {
        return None;
    }
    let host_only = if let Some(after_open) = trimmed.strip_prefix('[') {
        let end = after_open.find(']')?;
        &after_open[..end]
    } else if trimmed.matches(':').count() == 1 {
        trimmed.split_once(':').map_or(trimmed, |(h, _)| h)
    } else {
        trimmed
    };
    let normalized = host_only.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

/// Serializes any [`serde_json::Value`] to deterministic compact canonical JSON
/// bytes with lexicographically sorted object keys at every depth.
///
/// # Errors
///
/// Returns [`serde_json::Error`] if JSON string escaping fails.
pub fn canonical_json_value_bytes(value: &Value) -> Result<Vec<u8>, serde_json::Error> {
    let mut out = Vec::with_capacity(256);
    write_canonical_json_value(&mut out, value)?;
    Ok(out)
}

fn write_canonical_json_value(out: &mut Vec<u8>, value: &Value) -> Result<(), serde_json::Error> {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            serde_json::to_writer(&mut *out, value)?;
        }
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json_value(out, item)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let sorted: BTreeMap<&str, &Value> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            out.push(b'{');
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, k)?;
                out.push(b':');
                write_canonical_json_value(out, v)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

/// Encodes `input` using RFC 4648 standard base64 with `=` padding.
#[must_use]
pub fn encode_base64_standard(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Decodes an RFC 4648 standard base64 string (rejecting invalid characters or
/// malformed padding).
///
/// # Errors
///
/// Returns a descriptive error string when `input` is not valid base64.
pub fn decode_base64_standard(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err("base64 length must be a multiple of 4".to_owned());
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (chunk_idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = (chunk_idx + 1) * 4 == bytes.len();
        let pad_count = match (chunk[2] == b'=', chunk[3] == b'=') {
            (false, false) => 0,
            (false, true) => 1,
            (true, true) => 2,
            (true, false) => return Err("invalid base64 padding position".to_owned()),
        };
        if pad_count > 0 && !is_last {
            return Err("base64 padding is only valid in the final quantum".to_owned());
        }
        let v0 = base64_val(chunk[0])?;
        let v1 = base64_val(chunk[1])?;
        let v2 = if pad_count >= 2 {
            0
        } else {
            base64_val(chunk[2])?
        };
        let v3 = if pad_count >= 1 {
            0
        } else {
            base64_val(chunk[3])?
        };
        if pad_count == 2 && (v1 & 0x0F) != 0 {
            return Err("non-zero trailing base64 bits".to_owned());
        }
        if pad_count == 1 && (v2 & 0x03) != 0 {
            return Err("non-zero trailing base64 bits".to_owned());
        }
        let triple =
            (u32::from(v0) << 18) | (u32::from(v1) << 12) | (u32::from(v2) << 6) | u32::from(v3);
        out.push(((triple >> 16) & 0xFF) as u8);
        if pad_count < 2 {
            out.push(((triple >> 8) & 0xFF) as u8);
        }
        if pad_count == 0 {
            out.push((triple & 0xFF) as u8);
        }
    }
    Ok(out)
}

fn base64_val(byte: u8) -> Result<u8, String> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        other => Err(format!("invalid base64 byte 0x{other:02x}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_json_sorts_all_payload_keys_deterministically() {
        let mut payload = ExecutionAttestationPayload {
            schema_version: ATTESTATION_SCHEMA_VERSION,
            kind: AttestationKind::Exec,
            tenant: "acme".to_owned(),
            sandbox_id: "sb-1".to_owned(),
            node_id: "node-1".to_owned(),
            isolation_class: "micro_vm".to_owned(),
            template_digest: Some("sha256:tmpl".to_owned()),
            harness_digest: Some("cas:harness".to_owned()),
            input_checkpoint_id: Some("cp-in".to_owned()),
            output_checkpoint_id: None,
            command_digest: Some("deadbeef".to_owned()),
            exit_code: Some(0),
            oom_killed: false,
            egress_hosts_observed: vec![
                "API.GitHub.com:443".to_owned(),
                "crates.io.".to_owned(),
                "api.github.com".to_owned(),
                "user:secret@evil.example".to_owned(),
            ],
            started_at_unix_ms: 1_000,
            finished_at_unix_ms: 1_250,
        };
        payload.normalize();
        assert_eq!(
            payload.egress_hosts_observed,
            vec!["api.github.com".to_owned(), "crates.io".to_owned()]
        );

        let canonical = String::from_utf8(payload.canonical_json_bytes().expect("canonical json"))
            .expect("utf8");
        // Verify keys appear in strict lexicographical order:
        // command_digest, egress_hosts_observed, exit_code, finished_at_unix_ms, ...
        assert!(canonical.starts_with("{\"command_digest\":\"deadbeef\",\"egress_hosts_observed\":[\"api.github.com\",\"crates.io\"],\"exit_code\":0,\"finished_at_unix_ms\":1250,"));
        assert!(canonical.ends_with("\"tenant\":\"acme\"}"));
    }

    #[test]
    fn base64_standard_roundtrips_and_rejects_malformed_inputs() {
        for sample in [
            b"".as_slice(),
            b"f",
            b"fo",
            b"foo",
            b"foob",
            b"fooba",
            b"foobar",
            &[0_u8, 1, 2, 254, 255],
        ] {
            let enc = encode_base64_standard(sample);
            let dec = decode_base64_standard(&enc).expect("decode valid base64");
            assert_eq!(dec, sample);
        }
        assert!(decode_base64_standard("abc").is_err());
        assert!(decode_base64_standard("ab=c").is_err());
        assert!(decode_base64_standard("a!bc").is_err());
        assert!(decode_base64_standard("AB==").is_err());
    }

    #[test]
    fn key_set_upsert_deduplicates_and_orders_deterministically() {
        let mut set = AttestationKeySet::default();
        set.upsert(AttestationPublicKey {
            key_id: "k2".to_owned(),
            algorithm: ATTESTATION_ALGORITHM_ED25519.to_owned(),
            public_key_base64: "AAAA".to_owned(),
            node_id: "node-b".to_owned(),
            created_at_unix_ms: 20,
            expires_at_unix_ms: None,
        });
        set.upsert(AttestationPublicKey {
            key_id: "k1".to_owned(),
            algorithm: ATTESTATION_ALGORITHM_ED25519.to_owned(),
            public_key_base64: "BBBB".to_owned(),
            node_id: "node-a".to_owned(),
            created_at_unix_ms: 10,
            expires_at_unix_ms: None,
        });
        set.upsert(AttestationPublicKey {
            key_id: "k1".to_owned(),
            algorithm: ATTESTATION_ALGORITHM_ED25519.to_owned(),
            public_key_base64: "CCCC".to_owned(),
            node_id: "node-a".to_owned(),
            created_at_unix_ms: 10,
            expires_at_unix_ms: Some(99),
        });
        assert_eq!(set.keys.len(), 2);
        assert_eq!(set.keys[0].key_id, "k1");
        assert_eq!(set.keys[0].public_key_base64, "CCCC");
        assert_eq!(set.keys[0].expires_at_unix_ms, Some(99));
        assert_eq!(set.keys[1].key_id, "k2");
    }
}
