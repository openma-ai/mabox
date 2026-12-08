//! Zero-lock HMAC-SHA256 preview URL token signing and verification.
//!
//! Tokens bind a preview/WebSocket/noVNC session to an exact `(tenant, sandbox, port, pool)`
//! tuple with an expiration timestamp so wildcard subdomains (`<port>-<sandbox>.<pool>.<domain>`)
//! enforce strict browser Same-Origin Policy and prevent cross-sandbox cookie/token replay.

use std::fmt;

use openssl::hash::MessageDigest;
use openssl::memcmp;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use serde::{Deserialize, Serialize};

/// Default worker pool identifier when none is explicitly configured.
pub const DEFAULT_POOL_ID: &str = "default";

/// Token scope permitting browser/HTTP/WS/VNC/CONNECT preview ingress only.
pub const PREVIEW_SCOPE: &str = "preview";

/// Token scope permitting edge data-plane guest-agent RPCs (`exec`, `fs`, `pty`) only.
pub const AGENT_SCOPE: &str = "agent";

const TOKEN_VERSION_PREFIX: &str = "v1";

fn default_pool_id() -> String {
    DEFAULT_POOL_ID.to_owned()
}

fn default_preview_scope() -> String {
    PREVIEW_SCOPE.to_owned()
}

/// Signed claims embedded inside a preview/ingress URL, scoped cookie, or edge agent token.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PreviewTokenClaims {
    pub tenant: String,
    pub sandbox: String,
    /// Allowed guest TCP port (`0` permits any exposed port on `sandbox` for preview
    /// tokens, or marks a scoped guest-agent token when `scope == "agent"`).
    pub port: u16,
    #[serde(default = "default_pool_id")]
    pub pool: String,
    /// Explicit authorization scope (`"preview"` vs `"agent"`). Defaults to `"preview"`
    /// for backward compatibility with tokens minted prior to Wave 9.
    #[serde(default = "default_preview_scope")]
    pub scope: String,
    /// Expiration timestamp in UNIX seconds.
    pub exp_unix_s: u64,
}

impl PreviewTokenClaims {
    /// Builds claims strictly scoped to browser/TCP preview ingress.
    #[must_use]
    pub fn preview(
        tenant: impl Into<String>,
        sandbox: impl Into<String>,
        port: u16,
        pool: impl Into<String>,
        exp_unix_s: u64,
    ) -> Self {
        Self {
            tenant: tenant.into(),
            sandbox: sandbox.into(),
            port,
            pool: pool.into(),
            scope: PREVIEW_SCOPE.to_owned(),
            exp_unix_s,
        }
    }

    /// Builds claims strictly scoped to edge data-plane guest-agent RPCs (`exec`, `fs`, `pty`).
    #[must_use]
    pub fn agent(
        tenant: impl Into<String>,
        sandbox: impl Into<String>,
        pool: impl Into<String>,
        exp_unix_s: u64,
    ) -> Self {
        Self {
            tenant: tenant.into(),
            sandbox: sandbox.into(),
            port: 0,
            pool: pool.into(),
            scope: AGENT_SCOPE.to_owned(),
            exp_unix_s,
        }
    }
}

/// Signed claims attached via `X-Mabox-Resume-Session` (or configured custom
/// header) when `mabox-edge-proxy` re-attaches a hibernated WebSocket to a
/// resumed backend sandbox.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WsResumeSessionClaims {
    pub tenant: String,
    pub sandbox: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_id: Option<String>,
    pub session_id: String,
    #[serde(default)]
    pub wake_seq: u64,
    pub exp_unix_s: u64,
}

/// Errors produced while signing or verifying a preview or agent token.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PreviewTokenError {
    InvalidFormat,
    InvalidSignature,
    Expired,
    SandboxMismatch,
    PortMismatch,
    PoolMismatch,
    ScopeMismatch,
    Crypto(String),
}

impl fmt::Display for PreviewTokenError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat => formatter.write_str("malformed preview token"),
            Self::InvalidSignature => formatter.write_str("invalid preview token signature"),
            Self::Expired => formatter.write_str("preview token expired"),
            Self::SandboxMismatch => formatter.write_str("preview token sandbox mismatch"),
            Self::PortMismatch => formatter.write_str("preview token port mismatch"),
            Self::PoolMismatch => formatter.write_str("preview token pool mismatch"),
            Self::ScopeMismatch => formatter.write_str("token scope mismatch"),
            Self::Crypto(msg) => write!(formatter, "preview token crypto error: {msg}"),
        }
    }
}

impl std::error::Error for PreviewTokenError {}

/// Signs [`PreviewTokenClaims`] into a compact URL-safe token:
/// `v1.<base64url(json)>.<hex(hmac_sha256)>`.
///
/// # Errors
///
/// Returns [`PreviewTokenError`] when serialization or HMAC signing fails.
pub fn sign_preview_token(
    secret: &str,
    claims: &PreviewTokenClaims,
) -> Result<String, PreviewTokenError> {
    if secret.is_empty() {
        return Err(PreviewTokenError::Crypto(
            "preview signing secret must not be empty".to_owned(),
        ));
    }
    let payload_json =
        serde_json::to_vec(claims).map_err(|err| PreviewTokenError::Crypto(err.to_string()))?;
    let payload_b64 = base64url_encode(&payload_json);
    let signing_input = format!("{TOKEN_VERSION_PREFIX}.{payload_b64}");
    let mac = hmac_sha256(secret.as_bytes(), signing_input.as_bytes())?;
    Ok(format!("{signing_input}.{}", hex_encode(&mac)))
}

/// Verifies a preview token against `secret`, `now_unix_s`, and target scope.
///
/// Rejects tokens whose scope is not `"preview"` (for example `"agent"` tokens).
///
/// # Errors
///
/// Returns [`PreviewTokenError`] when signature, expiry, scope, sandbox, port,
/// or pool validation fails.
pub fn verify_preview_token(
    secret: &str,
    token: &str,
    expected_sandbox: &str,
    expected_port: u16,
    expected_pool: Option<&str>,
    now_unix_s: u64,
) -> Result<PreviewTokenClaims, PreviewTokenError> {
    let claims = decode_and_verify_claims(secret, token, now_unix_s)?;
    if claims.scope != PREVIEW_SCOPE {
        return Err(PreviewTokenError::ScopeMismatch);
    }
    if claims.sandbox != expected_sandbox {
        return Err(PreviewTokenError::SandboxMismatch);
    }
    if claims.port != 0 && claims.port != expected_port {
        return Err(PreviewTokenError::PortMismatch);
    }
    if let Some(pool) = expected_pool
        && !pool.is_empty()
        && claims.pool != pool
    {
        return Err(PreviewTokenError::PoolMismatch);
    }
    Ok(claims)
}

/// Verifies a guest-agent data-plane token (`scope == "agent"`) against `secret`,
/// `now_unix_s`, `expected_sandbox`, and `expected_pool`.
///
/// Strictly rejects `"preview"` tokens so untrusted browser preview sessions can
/// never invoke guest `exec`, `fs`, or `pty` endpoints.
///
/// # Errors
///
/// Returns [`PreviewTokenError`] when signature, expiry, scope, sandbox, or pool
/// validation fails.
pub fn verify_agent_token(
    secret: &str,
    token: &str,
    expected_sandbox: &str,
    expected_pool: Option<&str>,
    now_unix_s: u64,
) -> Result<PreviewTokenClaims, PreviewTokenError> {
    let claims = decode_and_verify_claims(secret, token, now_unix_s)?;
    if claims.scope != AGENT_SCOPE {
        return Err(PreviewTokenError::ScopeMismatch);
    }
    if claims.sandbox != expected_sandbox {
        return Err(PreviewTokenError::SandboxMismatch);
    }
    if let Some(pool) = expected_pool
        && !pool.is_empty()
        && claims.pool != pool
    {
        return Err(PreviewTokenError::PoolMismatch);
    }
    Ok(claims)
}

/// Signs [`WsResumeSessionClaims`] into a compact HMAC-SHA256 session resume token:
/// `v1.<base64url(json)>.<hex(hmac_sha256)>`.
///
/// # Errors
///
/// Returns [`PreviewTokenError`] when serialization or HMAC signing fails.
pub fn sign_ws_resume_token(
    secret: &str,
    claims: &WsResumeSessionClaims,
) -> Result<String, PreviewTokenError> {
    if secret.is_empty() {
        return Err(PreviewTokenError::Crypto(
            "resume signing secret must not be empty".to_owned(),
        ));
    }
    let payload_json =
        serde_json::to_vec(claims).map_err(|err| PreviewTokenError::Crypto(err.to_string()))?;
    let payload_b64 = base64url_encode(&payload_json);
    let signing_input = format!("{TOKEN_VERSION_PREFIX}.{payload_b64}");
    let mac = hmac_sha256(secret.as_bytes(), signing_input.as_bytes())?;
    Ok(format!("{signing_input}.{}", hex_encode(&mac)))
}

/// Verifies an HMAC-SHA256 signed WebSocket session resume token against `secret`,
/// `expected_sandbox`, and `now_unix_s`.
///
/// # Errors
///
/// Returns [`PreviewTokenError`] when format, signature, expiry, or sandbox
/// binding validation fails.
pub fn verify_ws_resume_token(
    secret: &str,
    token: &str,
    expected_sandbox: &str,
    now_unix_s: u64,
) -> Result<WsResumeSessionClaims, PreviewTokenError> {
    if secret.is_empty() {
        return Err(PreviewTokenError::Crypto(
            "resume signing secret must not be empty".to_owned(),
        ));
    }
    let mut parts = token.trim().split('.');
    let version = parts.next().ok_or(PreviewTokenError::InvalidFormat)?;
    let payload_b64 = parts.next().ok_or(PreviewTokenError::InvalidFormat)?;
    let sig_hex = parts.next().ok_or(PreviewTokenError::InvalidFormat)?;
    if version != TOKEN_VERSION_PREFIX || parts.next().is_some() {
        return Err(PreviewTokenError::InvalidFormat);
    }

    let provided_sig = hex_decode(sig_hex).ok_or(PreviewTokenError::InvalidFormat)?;
    let signing_input = format!("{version}.{payload_b64}");
    let expected_sig = hmac_sha256(secret.as_bytes(), signing_input.as_bytes())?;
    if provided_sig.len() != expected_sig.len() || !memcmp::eq(&provided_sig, &expected_sig) {
        return Err(PreviewTokenError::InvalidSignature);
    }

    let payload_bytes = base64url_decode(payload_b64).ok_or(PreviewTokenError::InvalidFormat)?;
    let claims: WsResumeSessionClaims =
        serde_json::from_slice(&payload_bytes).map_err(|_| PreviewTokenError::InvalidFormat)?;
    if now_unix_s > claims.exp_unix_s {
        return Err(PreviewTokenError::Expired);
    }
    if !expected_sandbox.is_empty() && claims.sandbox != expected_sandbox {
        return Err(PreviewTokenError::SandboxMismatch);
    }
    Ok(claims)
}

fn decode_and_verify_claims(
    secret: &str,
    token: &str,
    now_unix_s: u64,
) -> Result<PreviewTokenClaims, PreviewTokenError> {
    if secret.is_empty() {
        return Err(PreviewTokenError::Crypto(
            "preview signing secret must not be empty".to_owned(),
        ));
    }
    let mut parts = token.trim().split('.');
    let version = parts.next().ok_or(PreviewTokenError::InvalidFormat)?;
    let payload_b64 = parts.next().ok_or(PreviewTokenError::InvalidFormat)?;
    let sig_hex = parts.next().ok_or(PreviewTokenError::InvalidFormat)?;
    if version != TOKEN_VERSION_PREFIX || parts.next().is_some() {
        return Err(PreviewTokenError::InvalidFormat);
    }

    let provided_sig = hex_decode(sig_hex).ok_or(PreviewTokenError::InvalidFormat)?;
    let signing_input = format!("{version}.{payload_b64}");
    let expected_sig = hmac_sha256(secret.as_bytes(), signing_input.as_bytes())?;
    if provided_sig.len() != expected_sig.len() || !memcmp::eq(&provided_sig, &expected_sig) {
        return Err(PreviewTokenError::InvalidSignature);
    }

    let payload_bytes = base64url_decode(payload_b64).ok_or(PreviewTokenError::InvalidFormat)?;
    let claims: PreviewTokenClaims =
        serde_json::from_slice(&payload_bytes).map_err(|_| PreviewTokenError::InvalidFormat)?;
    if now_unix_s > claims.exp_unix_s {
        return Err(PreviewTokenError::Expired);
    }
    Ok(claims)
}

fn hmac_sha256(secret: &[u8], data: &[u8]) -> Result<Vec<u8>, PreviewTokenError> {
    let key = PKey::hmac(secret).map_err(|err| PreviewTokenError::Crypto(err.to_string()))?;
    let mut signer = Signer::new(MessageDigest::sha256(), &key)
        .map_err(|err| PreviewTokenError::Crypto(err.to_string()))?;
    signer
        .update(data)
        .map_err(|err| PreviewTokenError::Crypto(err.to_string()))?;
    signer
        .sign_to_vec()
        .map_err(|err| PreviewTokenError::Crypto(err.to_string()))
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = input.get(i + 1).copied().unwrap_or(0);
        let b2 = input.get(i + 2).copied().unwrap_or(0);
        let triple = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(char::from(B64_TABLE[((triple >> 18) & 0x3F) as usize]));
        out.push(char::from(B64_TABLE[((triple >> 12) & 0x3F) as usize]));
        if i + 1 < input.len() {
            out.push(char::from(B64_TABLE[((triple >> 6) & 0x3F) as usize]));
        }
        if i + 2 < input.len() {
            out.push(char::from(B64_TABLE[(triple & 0x3F) as usize]));
        }
        i += 3;
    }
    out
}

fn base64url_val(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0;
    while i < bytes.len() {
        let rem = bytes.len() - i;
        let v0 = u32::from(base64url_val(bytes[i])?);
        let v1 = u32::from(base64url_val(bytes[i + 1])?);
        let v2 = if rem >= 3 {
            u32::from(base64url_val(bytes[i + 2])?)
        } else {
            0
        };
        let v3 = if rem >= 4 {
            u32::from(base64url_val(bytes[i + 3])?)
        } else {
            0
        };
        let triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(u8::try_from((triple >> 16) & 0xFF).ok()?);
        if rem >= 3 {
            out.push(u8::try_from((triple >> 8) & 0xFF).ok()?);
        }
        if rem >= 4 {
            out.push(u8::try_from(triple & 0xFF).ok()?);
        }
        i += 4;
    }
    Some(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[(b >> 4) as usize]));
        out.push(char::from(HEX[(b & 0x0F) as usize]));
    }
    out
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn hex_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_token_round_trips_and_enforces_sandbox_port_pool_and_expiry() {
        let secret = "super-secret-preview-signing-key-2026";
        let claims =
            PreviewTokenClaims::preview("acme", "sb-vnc-1", 6080, "gcp-us-central1", 2_000);
        let token = sign_preview_token(secret, &claims).expect("sign");
        let verified = verify_preview_token(
            secret,
            &token,
            "sb-vnc-1",
            6080,
            Some("gcp-us-central1"),
            1_500,
        )
        .expect("verify");
        assert_eq!(verified, claims);

        assert_eq!(
            verify_preview_token(
                secret,
                &token,
                "sb-other",
                6080,
                Some("gcp-us-central1"),
                1_500
            ),
            Err(PreviewTokenError::SandboxMismatch)
        );
        assert_eq!(
            verify_preview_token(
                secret,
                &token,
                "sb-vnc-1",
                3000,
                Some("gcp-us-central1"),
                1_500
            ),
            Err(PreviewTokenError::PortMismatch)
        );
        assert_eq!(
            verify_preview_token(secret, &token, "sb-vnc-1", 6080, Some("hetzner-eu"), 1_500),
            Err(PreviewTokenError::PoolMismatch)
        );
        assert_eq!(
            verify_preview_token(
                secret,
                &token,
                "sb-vnc-1",
                6080,
                Some("gcp-us-central1"),
                2_001
            ),
            Err(PreviewTokenError::Expired)
        );
        assert_eq!(
            verify_preview_token(
                "wrong-secret",
                &token,
                "sb-vnc-1",
                6080,
                Some("gcp-us-central1"),
                1_500
            ),
            Err(PreviewTokenError::InvalidSignature)
        );

        // Strict cross-scope isolation: preview token must be rejected by agent verifier,
        // and agent token must be rejected by preview verifier!
        assert_eq!(
            verify_agent_token(secret, &token, "sb-vnc-1", Some("gcp-us-central1"), 1_500),
            Err(PreviewTokenError::ScopeMismatch)
        );

        let agent_claims = PreviewTokenClaims::agent("acme", "sb-vnc-1", "gcp-us-central1", 2_000);
        let agent_tok = sign_preview_token(secret, &agent_claims).expect("sign agent");
        assert_eq!(
            verify_agent_token(
                secret,
                &agent_tok,
                "sb-vnc-1",
                Some("gcp-us-central1"),
                1_500
            )
            .expect("verify agent"),
            agent_claims
        );
        assert_eq!(
            verify_preview_token(
                secret,
                &agent_tok,
                "sb-vnc-1",
                6080,
                Some("gcp-us-central1"),
                1_500
            ),
            Err(PreviewTokenError::ScopeMismatch)
        );
        assert_eq!(
            verify_agent_token(
                secret,
                &agent_tok,
                "sb-other",
                Some("gcp-us-central1"),
                1_500
            ),
            Err(PreviewTokenError::SandboxMismatch)
        );
    }

    #[test]
    fn preview_and_agent_tokens_reject_empty_secret_and_empty_pool() {
        let secret = "super-secret-preview-signing-key-2026";
        let preview_tok = sign_preview_token(
            secret,
            &PreviewTokenClaims::preview("acme", "sb-vnc-1", 6080, "gcp-us-central1", 2_000),
        )
        .expect("sign preview");
        let agent_tok = sign_preview_token(
            secret,
            &PreviewTokenClaims::agent("acme", "sb-vnc-1", "gcp-us-central1", 2_000),
        )
        .expect("sign agent");

        // Empty secret must fail closed.
        assert!(matches!(
            verify_preview_token(
                "",
                &preview_tok,
                "sb-vnc-1",
                6080,
                Some("gcp-us-central1"),
                1_500
            ),
            Err(PreviewTokenError::Crypto(_))
        ));
        assert!(matches!(
            verify_agent_token("", &agent_tok, "sb-vnc-1", Some("gcp-us-central1"), 1_500),
            Err(PreviewTokenError::Crypto(_))
        ));

        // Empty `claims.pool` must not bypass a non-empty `expected_pool`.
        let empty_pool_preview = sign_preview_token(
            secret,
            &PreviewTokenClaims::preview("acme", "sb-vnc-1", 6080, "", 2_000),
        )
        .expect("sign empty pool preview");
        assert_eq!(
            verify_preview_token(
                secret,
                &empty_pool_preview,
                "sb-vnc-1",
                6080,
                Some("gcp-us-central1"),
                1_500
            ),
            Err(PreviewTokenError::PoolMismatch)
        );
        let empty_pool_agent = sign_preview_token(
            secret,
            &PreviewTokenClaims::agent("acme", "sb-vnc-1", "", 2_000),
        )
        .expect("sign empty pool agent");
        assert_eq!(
            verify_agent_token(
                secret,
                &empty_pool_agent,
                "sb-vnc-1",
                Some("gcp-us-central1"),
                1_500
            ),
            Err(PreviewTokenError::PoolMismatch)
        );
    }

    #[test]
    fn ws_resume_token_round_trips_and_enforces_signature_sandbox_and_expiry() {
        let secret = "ws-resume-hmac-secret-2026";
        let claims = WsResumeSessionClaims {
            tenant: "acme".to_owned(),
            sandbox: "sb-ws-1".to_owned(),
            service_id: Some("ide-ws".to_owned()),
            session_id: "sess-123".to_owned(),
            wake_seq: 1,
            exp_unix_s: 2_000,
        };
        let token = sign_ws_resume_token(secret, &claims).expect("sign resume");
        assert_eq!(
            verify_ws_resume_token(secret, &token, "sb-ws-1", 1_500).expect("verify"),
            claims
        );
        assert_eq!(
            verify_ws_resume_token("wrong", &token, "sb-ws-1", 1_500),
            Err(PreviewTokenError::InvalidSignature)
        );
        assert_eq!(
            verify_ws_resume_token(secret, &token, "sb-other", 1_500),
            Err(PreviewTokenError::SandboxMismatch)
        );
        assert_eq!(
            verify_ws_resume_token(secret, &token, "sb-ws-1", 2_001),
            Err(PreviewTokenError::Expired)
        );
    }
}
