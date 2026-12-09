//! Host-side Ed25519 execution attestation signing, key management, and offline
//! verification (RFC-0003 §11.1 #3 / GitHub issue #125).
//!
//! Private signing keys live strictly in host process memory (loaded from
//! `MABOX_ATTESTATION_SIGNING_KEY_FILE` or generated ephemerally per node) and
//! NEVER enter guest memory, guest env, snapshots, or logs.

use std::env;
use std::fmt;
use std::fs;
use std::path::Path;

use mabox_core::fsm::{TenantScope, TenantScopeError, TenantScoped};
pub use mabox_protocol::{
    ATTESTATION_ALGORITHM_ED25519, ATTESTATION_SCHEMA_VERSION, AttestationKeySet, AttestationKind,
    AttestationPublicKey, AttestationVerificationError, ExecutionAttestationPayload,
    SignedExecutionAttestation, normalize_egress_hosts, sanitize_egress_hostname,
};
use mabox_protocol::{canonical_json_value_bytes, decode_base64_standard, encode_base64_standard};
use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde_json::json;

/// Environment variable pointing to an optional host-only PKCS#8 (DER or PEM)
/// Ed25519 private signing key file for deterministic execution attestations.
pub const MABOX_ATTESTATION_SIGNING_KEY_FILE_ENV: &str = "MABOX_ATTESTATION_SIGNING_KEY_FILE";

const ED25519_PUBLIC_KEY_LEN: usize = 32;
const ED25519_SIGNATURE_LEN: usize = 64;

/// Computes a lowercase hexadecimal SHA-256 digest of `bytes`.
#[must_use]
pub fn compute_sha256_hex(bytes: &[u8]) -> String {
    let hash = digest(&SHA256, bytes);
    encode_hex_lower(hash.as_ref())
}

/// Computes a deterministic SHA-256 hex digest of a guest command's `(program, args, cwd)`.
///
/// Explicitly excludes environment variables so plaintext or placeholder secret
/// values can NEVER influence or leak through `command_digest`.
#[must_use]
pub fn compute_command_digest(program: &str, args: &[String], cwd: Option<&str>) -> String {
    let value = json!({
        "args": args,
        "cwd": cwd,
        "program": program,
    });
    let canonical = canonical_json_value_bytes(&value).unwrap_or_else(|_| {
        format!("{program}\0{}\0{}", args.join("\0"), cwd.unwrap_or("")).into_bytes()
    });
    compute_sha256_hex(&canonical)
}

/// Host-only Ed25519 attestation signer.
///
/// Only the public key metadata (`AttestationPublicKey`) is ever exported to
/// heartbeats or the control-plane public key registry.
pub struct AttestationSigner {
    key_pair: Ed25519KeyPair,
    public_key: AttestationPublicKey,
}

impl fmt::Debug for AttestationSigner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AttestationSigner")
            .field("key_id", &self.public_key.key_id)
            .field("algorithm", &self.public_key.algorithm)
            .field("node_id", &self.public_key.node_id)
            .field("created_at_unix_ms", &self.public_key.created_at_unix_ms)
            .field("expires_at_unix_ms", &self.public_key.expires_at_unix_ms)
            .finish_non_exhaustive()
    }
}

impl AttestationSigner {
    /// Generates raw PKCS#8 v2 DER bytes for a fresh Ed25519 keypair.
    ///
    /// # Errors
    ///
    /// Returns an error string if the OS CSPRNG fails.
    pub fn generate_pkcs8_bytes() -> Result<Vec<u8>, String> {
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| "failed to generate Ed25519 PKCS#8 keypair".to_owned())?;
        Ok(doc.as_ref().to_vec())
    }

    /// Generates an ephemeral per-node Ed25519 attestation signer in host memory.
    ///
    /// # Errors
    ///
    /// Returns an error string if key generation fails.
    pub fn generate_ephemeral(
        node_id: impl Into<String>,
        created_at_unix_ms: u64,
    ) -> Result<Self, String> {
        let pkcs8 = Self::generate_pkcs8_bytes()?;
        Self::from_pkcs8_bytes(node_id, &pkcs8, created_at_unix_ms, None)
    }

    /// Loads an Ed25519 attestation signer from PKCS#8 DER or PEM bytes.
    ///
    /// # Errors
    ///
    /// Returns an error string when the input is not a valid Ed25519 PKCS#8 key.
    pub fn from_pkcs8_bytes(
        node_id: impl Into<String>,
        raw_bytes: &[u8],
        created_at_unix_ms: u64,
        expires_at_unix_ms: Option<u64>,
    ) -> Result<Self, String> {
        let der = decode_pkcs8_der_or_pem(raw_bytes)?;
        let key_pair = Ed25519KeyPair::from_pkcs8(&der)
            .or_else(|_| Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der))
            .map_err(|_| "invalid Ed25519 PKCS#8 signing key".to_owned())?;
        let pub_bytes = key_pair.public_key().as_ref();
        let fingerprint = compute_sha256_hex(pub_bytes);
        let key_id = format!("ed25519-{}", &fingerprint[..16]);
        let public_key = AttestationPublicKey {
            key_id,
            algorithm: ATTESTATION_ALGORITHM_ED25519.to_owned(),
            public_key_base64: encode_base64_standard(pub_bytes),
            node_id: node_id.into(),
            created_at_unix_ms,
            expires_at_unix_ms,
        };
        Ok(Self {
            key_pair,
            public_key,
        })
    }

    /// Loads an Ed25519 attestation signer from a host PKCS#8 file path.
    ///
    /// # Errors
    ///
    /// Returns an error string if the file cannot be read or decoded.
    pub fn from_pkcs8_file(
        node_id: impl Into<String>,
        path: &Path,
        created_at_unix_ms: u64,
    ) -> Result<Self, String> {
        let raw = fs::read(path).map_err(|err| {
            format!(
                "failed to read attestation signing key file {}: {err}",
                path.display()
            )
        })?;
        Self::from_pkcs8_bytes(node_id, &raw, created_at_unix_ms, None)
    }

    /// Loads a signer from `MABOX_ATTESTATION_SIGNING_KEY_FILE` when set and
    /// non-empty, or generates a fresh ephemeral Ed25519 keypair otherwise.
    ///
    /// Fails closed if `MABOX_ATTESTATION_SIGNING_KEY_FILE` is set to an
    /// unreadable or malformed key file.
    ///
    /// # Errors
    ///
    /// Returns an error string when loading or generating the keypair fails.
    pub fn from_env_or_ephemeral(
        node_id: impl Into<String>,
        created_at_unix_ms: u64,
    ) -> Result<Self, String> {
        let node_id = node_id.into();
        if let Ok(path_str) = env::var(MABOX_ATTESTATION_SIGNING_KEY_FILE_ENV) {
            let trimmed = path_str.trim();
            if !trimmed.is_empty() {
                return Self::from_pkcs8_file(node_id, Path::new(trimmed), created_at_unix_ms);
            }
        }
        Self::generate_ephemeral(node_id, created_at_unix_ms)
    }

    /// Loads an optional signer ONLY when `MABOX_ATTESTATION_SIGNING_KEY_FILE`
    /// is explicitly set and non-empty.
    ///
    /// # Errors
    ///
    /// Returns an error string if the configured file cannot be read or parsed.
    pub fn from_env_optional(
        node_id: impl Into<String>,
        created_at_unix_ms: u64,
    ) -> Result<Option<Self>, String> {
        if let Ok(path_str) = env::var(MABOX_ATTESTATION_SIGNING_KEY_FILE_ENV) {
            let trimmed = path_str.trim();
            if !trimmed.is_empty() {
                return Self::from_pkcs8_file(node_id, Path::new(trimmed), created_at_unix_ms)
                    .map(Some);
            }
        }
        Ok(None)
    }

    /// Returns the public key metadata safe to advertise in heartbeats and
    /// `GET /v1/attestations/public-keys`.
    #[must_use]
    pub fn public_key(&self) -> AttestationPublicKey {
        self.public_key.clone()
    }

    /// Returns the active key identifier (`key_id`).
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.public_key.key_id
    }

    /// Returns the owning host/node identifier.
    #[must_use]
    pub fn node_id(&self) -> &str {
        &self.public_key.node_id
    }

    /// Normalizes, hashes, and signs an [`ExecutionAttestationPayload`] using
    /// Ed25519 over its canonical JSON byte representation.
    ///
    /// # Errors
    ///
    /// Returns an error string if canonical serialization fails.
    pub fn sign_payload(
        &self,
        mut payload: ExecutionAttestationPayload,
    ) -> Result<SignedExecutionAttestation, String> {
        payload.schema_version = ATTESTATION_SCHEMA_VERSION;
        payload.normalize();
        let canonical = payload
            .canonical_json_bytes()
            .map_err(|err| format!("failed to serialize canonical attestation payload: {err}"))?;
        let payload_sha256 = compute_sha256_hex(&canonical);
        let sig = self.key_pair.sign(&canonical);
        Ok(SignedExecutionAttestation {
            key_id: self.public_key.key_id.clone(),
            algorithm: ATTESTATION_ALGORITHM_ED25519.to_owned(),
            payload,
            payload_sha256,
            signature_base64: encode_base64_standard(sig.as_ref()),
        })
    }
}

/// Pure offline cryptographic verification of a [`SignedExecutionAttestation`]
/// against an [`AttestationKeySet`].
///
/// Verifies:
/// 1. `payload.schema_version == 1` and `algorithm == "ed25519"`,
/// 2. `key_id` exists in `key_set`, uses `"ed25519"`, and had not expired at
///    `payload.finished_at_unix_ms`,
/// 3. `payload_sha256` equals SHA-256 of canonical sorted-key JSON bytes,
/// 4. Ed25519 signature verifies over those exact canonical JSON bytes.
///
/// # Errors
///
/// Returns [`AttestationVerificationError`] explaining the exact verification failure.
pub fn verify_execution_attestation(
    signed: &SignedExecutionAttestation,
    key_set: &AttestationKeySet,
) -> Result<(), AttestationVerificationError> {
    if signed.payload.schema_version != ATTESTATION_SCHEMA_VERSION {
        return Err(AttestationVerificationError::UnsupportedSchemaVersion(
            signed.payload.schema_version,
        ));
    }
    if signed.algorithm != ATTESTATION_ALGORITHM_ED25519 {
        return Err(AttestationVerificationError::UnsupportedAlgorithm(
            signed.algorithm.clone(),
        ));
    }
    let key = key_set
        .find_key(&signed.key_id)
        .ok_or_else(|| AttestationVerificationError::UnknownKeyId(signed.key_id.clone()))?;
    if key.algorithm != ATTESTATION_ALGORITHM_ED25519 {
        return Err(AttestationVerificationError::KeyAlgorithmMismatch {
            key_id: key.key_id.clone(),
            expected: ATTESTATION_ALGORITHM_ED25519.to_owned(),
            found: key.algorithm.clone(),
        });
    }
    if let Some(expires_at) = key.expires_at_unix_ms
        && signed.payload.finished_at_unix_ms > expires_at
    {
        return Err(AttestationVerificationError::KeyExpired {
            key_id: key.key_id.clone(),
            expires_at_unix_ms: expires_at,
            attested_at_unix_ms: signed.payload.finished_at_unix_ms,
        });
    }

    let canonical = signed
        .payload
        .canonical_json_bytes()
        .map_err(|err| AttestationVerificationError::CanonicalizationFailed(err.to_string()))?;
    let actual_sha256 = compute_sha256_hex(&canonical);
    if !constant_time_eq(actual_sha256.as_bytes(), signed.payload_sha256.as_bytes()) {
        return Err(AttestationVerificationError::PayloadHashMismatch {
            expected: signed.payload_sha256.clone(),
            actual: actual_sha256,
        });
    }

    let public_key_bytes = decode_base64_standard(&key.public_key_base64)
        .map_err(AttestationVerificationError::InvalidPublicKeyEncoding)?;
    if public_key_bytes.len() != ED25519_PUBLIC_KEY_LEN {
        return Err(AttestationVerificationError::InvalidPublicKeyEncoding(
            format!(
                "expected {ED25519_PUBLIC_KEY_LEN} bytes for Ed25519 public key, got {}",
                public_key_bytes.len()
            ),
        ));
    }
    let signature_bytes = decode_base64_standard(&signed.signature_base64)
        .map_err(AttestationVerificationError::InvalidSignatureEncoding)?;
    if signature_bytes.len() != ED25519_SIGNATURE_LEN {
        return Err(AttestationVerificationError::InvalidSignatureEncoding(
            format!(
                "expected {ED25519_SIGNATURE_LEN} bytes for Ed25519 signature, got {}",
                signature_bytes.len()
            ),
        ));
    }

    UnparsedPublicKey::new(&ED25519, &public_key_bytes)
        .verify(&canonical, &signature_bytes)
        .map_err(|_| AttestationVerificationError::InvalidSignature)
}

/// Wraps a [`SignedExecutionAttestation`] in a [`TenantScoped`] guard bound to
/// `attestation.payload.tenant` (FVDD `INV-SEC1` non-interference).
///
/// # Errors
///
/// Returns [`TenantScopeError::Empty`] when `attestation.payload.tenant` is empty.
pub fn scope_attestation_for_tenant(
    attestation: SignedExecutionAttestation,
) -> Result<TenantScoped<SignedExecutionAttestation>, TenantScopeError> {
    let owner = TenantScope::new(attestation.payload.tenant.clone())?;
    Ok(TenantScoped::new(owner, attestation))
}

/// Checks that `caller_tenant` owns `attestation` via [`TenantScoped`].
///
/// # Errors
///
/// Returns [`TenantScopeError`] when either tenant scope is empty or mismatched.
pub fn check_attestation_tenant_access(
    attestation: &SignedExecutionAttestation,
    caller_tenant: &str,
) -> Result<(), TenantScopeError> {
    let owner = TenantScope::new(attestation.payload.tenant.clone())?;
    let caller = TenantScope::new(caller_tenant.to_owned())?;
    let scoped = TenantScoped::new(owner, attestation);
    scoped.access(&caller).map(|_| ())
}

fn decode_pkcs8_der_or_pem(raw: &[u8]) -> Result<Vec<u8>, String> {
    if let Ok(text) = std::str::from_utf8(raw)
        && text.contains("-----BEGIN")
    {
        let mut b64 = String::new();
        let mut inside = false;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("-----BEGIN") && trimmed.ends_with("-----") {
                inside = true;
                continue;
            }
            if trimmed.starts_with("-----END") && trimmed.ends_with("-----") {
                break;
            }
            if inside && !trimmed.is_empty() {
                b64.push_str(trimmed);
            }
        }
        if b64.is_empty() {
            return Err("PEM file contained no base64 key body".to_owned());
        }
        return decode_base64_standard(&b64)
            .map_err(|err| format!("failed to decode PEM PKCS#8 base64 body: {err}"));
    }
    Ok(raw.to_vec())
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_exec_payload() -> ExecutionAttestationPayload {
        ExecutionAttestationPayload {
            schema_version: ATTESTATION_SCHEMA_VERSION,
            kind: AttestationKind::Exec,
            tenant: "acme".to_owned(),
            sandbox_id: "sb-attest-1".to_owned(),
            node_id: "node-west-1".to_owned(),
            isolation_class: "micro_vm".to_owned(),
            template_digest: Some(
                "cas:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            ),
            harness_digest: Some(
                "cas:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
            ),
            input_checkpoint_id: Some("cp-001".to_owned()),
            output_checkpoint_id: None,
            command_digest: Some(compute_command_digest(
                "pytest",
                &["-q".to_owned(), "tests/".to_owned()],
                Some("/workspace"),
            )),
            exit_code: Some(0),
            oom_killed: false,
            egress_hosts_observed: vec![
                "PyPI.org:443".to_owned(),
                "api.github.com".to_owned(),
                "pypi.org".to_owned(),
            ],
            started_at_unix_ms: 1_700_000_000_000,
            finished_at_unix_ms: 1_700_000_001_500,
        }
    }

    #[test]
    fn sign_and_verify_exec_and_checkpoint_attestations_and_detect_every_tamper() {
        let signer = AttestationSigner::generate_ephemeral("node-west-1", 1_700_000_000_000)
            .expect("generate ephemeral signer");
        let mut key_set = AttestationKeySet::default();
        key_set.upsert(signer.public_key());

        let receipt = signer
            .sign_payload(sample_exec_payload())
            .expect("sign exec payload");
        assert_eq!(receipt.algorithm, ATTESTATION_ALGORITHM_ED25519);
        assert_eq!(
            receipt.payload.egress_hosts_observed,
            vec!["api.github.com".to_owned(), "pypi.org".to_owned()]
        );
        verify_execution_attestation(&receipt, &key_set).expect("valid exec attestation");

        // Checkpoint receipt also verifies cleanly.
        let mut cp_payload = sample_exec_payload();
        cp_payload.kind = AttestationKind::Checkpoint;
        cp_payload.command_digest = None;
        cp_payload.exit_code = None;
        cp_payload.output_checkpoint_id = Some("cp-002".to_owned());
        let signed_cp = signer.sign_payload(cp_payload).expect("sign checkpoint");
        verify_execution_attestation(&signed_cp, &key_set).expect("valid checkpoint attestation");

        // Tampering with ANY attested field MUST fail verification (both with original
        // payload_sha256 and even if attacker recomputes payload_sha256 without the private key).
        let mutations: &[fn(&mut ExecutionAttestationPayload)] = &[
            |p| p.template_digest = Some("cas:tampered".to_owned()),
            |p| p.harness_digest = Some("cas:tampered".to_owned()),
            |p| p.input_checkpoint_id = Some("cp-evil".to_owned()),
            |p| p.output_checkpoint_id = Some("cp-evil".to_owned()),
            |p| p.command_digest = Some("0000".to_owned()),
            |p| p.exit_code = Some(1),
            |p| p.oom_killed = true,
            |p| p.egress_hosts_observed.push("evil.example".to_owned()),
            |p| p.tenant = "other-tenant".to_owned(),
            |p| p.sandbox_id = "sb-other".to_owned(),
            |p| p.node_id = "node-other".to_owned(),
            |p| p.isolation_class = "container".to_owned(),
            |p| p.started_at_unix_ms += 1,
            |p| p.finished_at_unix_ms += 1,
        ];
        for mutate in mutations {
            let mut tampered = receipt.clone();
            mutate(&mut tampered.payload);
            assert!(
                matches!(
                    verify_execution_attestation(&tampered, &key_set),
                    Err(AttestationVerificationError::PayloadHashMismatch { .. })
                ),
                "tampered payload without updating hash must fail with PayloadHashMismatch"
            );
            // Even if attacker recomputes payload_sha256, Ed25519 signature MUST fail!
            let recomputed = compute_sha256_hex(
                &tampered
                    .payload
                    .canonical_json_bytes()
                    .expect("canonical bytes"),
            );
            tampered.payload_sha256 = recomputed;
            assert_eq!(
                verify_execution_attestation(&tampered, &key_set),
                Err(AttestationVerificationError::InvalidSignature)
            );
        }
    }

    #[test]
    fn key_rotation_and_expiration_and_pkcs8_pem_loading() {
        let pkcs8_der = AttestationSigner::generate_pkcs8_bytes().expect("gen pkcs8");
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            encode_base64_standard(&pkcs8_der)
        );
        let s1_der =
            AttestationSigner::from_pkcs8_bytes("node-1", &pkcs8_der, 100, None).expect("load der");
        let s1_pem = AttestationSigner::from_pkcs8_bytes("node-1", pem.as_bytes(), 100, None)
            .expect("load pem");
        assert_eq!(s1_der.key_id(), s1_pem.key_id());
        assert_eq!(s1_der.public_key(), s1_pem.public_key());

        // Debug representation never leaks private key bytes.
        let dbg = format!("{s1_der:?}");
        assert!(dbg.contains(s1_der.key_id()));
        assert!(!dbg.contains(&encode_base64_standard(&pkcs8_der)));

        // Rotate to key 2 on the same node; both receipts verify against the combined key set.
        let s2 = AttestationSigner::generate_ephemeral("node-1", 200).expect("gen key 2");
        assert_ne!(s1_der.key_id(), s2.key_id());

        let r1 = s1_der
            .sign_payload(sample_exec_payload())
            .expect("sign with key 1");
        let r2 = s2
            .sign_payload(sample_exec_payload())
            .expect("sign with key 2");

        let mut key_set = AttestationKeySet::default();
        key_set.upsert(s1_der.public_key());
        key_set.upsert(s2.public_key());

        verify_execution_attestation(&r1, &key_set).expect("receipt 1 valid after rotation");
        verify_execution_attestation(&r2, &key_set).expect("receipt 2 valid after rotation");

        // Unknown key fails deterministically.
        let empty_keys = AttestationKeySet::default();
        assert_eq!(
            verify_execution_attestation(&r1, &empty_keys),
            Err(AttestationVerificationError::UnknownKeyId(
                s1_der.key_id().to_owned()
            ))
        );

        // Expired key fails deterministically.
        let mut expired_key = s1_der.public_key();
        expired_key.expires_at_unix_ms = Some(r1.payload.finished_at_unix_ms - 1);
        let mut expired_set = AttestationKeySet::default();
        expired_set.upsert(expired_key);
        assert!(matches!(
            verify_execution_attestation(&r1, &expired_set),
            Err(AttestationVerificationError::KeyExpired { .. })
        ));
    }

    #[test]
    fn tenant_scoped_guard_enforces_non_interference() {
        let signer = AttestationSigner::generate_ephemeral("node-1", 100).expect("generate signer");
        let receipt = signer.sign_payload(sample_exec_payload()).expect("sign");

        assert!(check_attestation_tenant_access(&receipt, "acme").is_ok());
        assert_eq!(
            check_attestation_tenant_access(&receipt, "beta"),
            Err(TenantScopeError::CrossTenantAccessDenied)
        );
        let scoped = scope_attestation_for_tenant(receipt).expect("scope");
        let acme = TenantScope::new("acme").expect("acme scope");
        let beta = TenantScope::new("beta").expect("beta scope");
        assert!(scoped.access(&acme).is_ok());
        assert_eq!(
            scoped.access(&beta),
            Err(TenantScopeError::CrossTenantAccessDenied)
        );
    }

    #[test]
    fn command_digest_is_deterministic_and_excludes_secrets() {
        let d1 = compute_command_digest("sh", &["-c".to_owned(), "echo ok".to_owned()], Some("/"));
        let d2 = compute_command_digest("sh", &["-c".to_owned(), "echo ok".to_owned()], Some("/"));
        let d3 =
            compute_command_digest("sh", &["-c".to_owned(), "echo ok".to_owned()], Some("/tmp"));
        assert_eq!(d1, d2);
        assert_ne!(d1, d3);
        assert_eq!(d1.len(), 64);
    }
}
