//! Portable wire types for protocol-aware Connection Parking (`Issue #95`).
//!
//! Shared across control plane, guest applications, CLI, and SDK consumers
//! with zero cryptographic crate dependencies and strict `#[serde(default)]`
//! backward compatibility.

use serde::{Deserialize, Serialize};

/// Default HTTP header name carrying the HMAC-SHA256 signed WebSocket session
/// resume token attached by `mabox-edge-proxy` on reconnect after hibernation.
pub const DEFAULT_RESUME_SESSION_HEADER: &str = "X-Mabox-Resume-Session";

/// Default idle duration (milliseconds) before parking a clean idle connection.
pub const DEFAULT_IDLE_PARK_TIMEOUT_MS: u64 = 30_000;

/// Default maximum wake-triggering client payload buffered per parked socket (64 KiB).
pub const DEFAULT_MAX_WAKE_BUFFER_BYTES: usize = 65_536;

/// Signed payload claims embedded inside `X-Mabox-Resume-Session` (`v1.<base64url(json)>.<hmac_hex>`)
/// when `mabox-edge-proxy` re-attaches a hibernated WebSocket to a resumed backend sandbox.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WsResumeSessionClaims {
    /// Owning tenant identifier.
    pub tenant: String,
    /// Target sandbox identifier (replica or direct sandbox).
    pub sandbox: String,
    /// Optional `ADR-014` service identifier when routed via a Serverless Service domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_id: Option<String>,
    /// Stable proxy-minted WebSocket session identifier preserved across hibernate/wake cycles.
    pub session_id: String,
    /// Monotonically increasing reconnect sequence (`0` on initial connect, `>= 1` after hibernation wake).
    #[serde(default)]
    pub wake_seq: u64,
    /// Expiration timestamp in UNIX seconds.
    pub exp_unix_s: u64,
}

impl WsResumeSessionClaims {
    /// Returns `true` when this handshake represents a post-hibernation resume
    /// rather than the initial client upgrade.
    #[must_use]
    pub const fn is_resumed(&self) -> bool {
        self.wake_seq > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_resume_session_claims_round_trip_and_default_compatibility() {
        let initial = WsResumeSessionClaims {
            tenant: "acme".to_owned(),
            sandbox: "sb-ws-1".to_owned(),
            service_id: Some("ide-term".to_owned()),
            session_id: "sess-0001".to_owned(),
            wake_seq: 0,
            exp_unix_s: 1_900_000_000,
        };
        assert!(!initial.is_resumed());
        let json = serde_json::to_string(&initial).expect("serialize");
        let parsed: WsResumeSessionClaims = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, initial);

        let resumed: WsResumeSessionClaims = serde_json::from_str(
            r#"{"tenant":"acme","sandbox":"sb-ws-1","session_id":"sess-0001","wake_seq":2,"exp_unix_s":1900000000}"#,
        )
        .expect("deserialize minimal");
        assert!(resumed.is_resumed());
        assert_eq!(resumed.service_id, None);
    }
}
