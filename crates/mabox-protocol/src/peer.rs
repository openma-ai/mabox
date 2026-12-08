//! Portable wire types for AZ-aware Peer CAS topology and dedicated Tier-2
//! `CacheOnly` nodes (Issue #85).
//!
//! Shared across `mabox-control`, `mabox-node`, and `mabox-vfs` with strict
//! `#[serde(default)]` backward compatibility.

use serde::{Deserialize, Serialize};

/// Role of a registered cluster node in `mabox-node-agent`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeRole {
    /// Standard compute worker running sandboxes (default).
    #[default]
    Compute,
    /// Dedicated Tier-2 AZ shared cache node (`capacity_cpu = 0`, never accepts
    /// sandbox placements, enables singleflight upstream OSS fetch on peer misses).
    #[serde(alias = "cache-only")]
    CacheOnly,
}

impl NodeRole {
    /// Returns `true` when this role is the default [`Self::Compute`].
    #[must_use]
    pub const fn is_default(&self) -> bool {
        matches!(self, Self::Compute)
    }

    /// Returns `true` when this node is a dedicated [`Self::CacheOnly`] Tier-2 cache node.
    #[must_use]
    pub const fn is_cache_only(self) -> bool {
        matches!(self, Self::CacheOnly)
    }

    /// Returns the canonical wire / database string label (`"compute"` or `"cache_only"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compute => "compute",
            Self::CacheOnly => "cache_only",
        }
    }

    /// Parses a node role from CLI/env/database text (`"compute"`, `"cache-only"`, `"cache_only"`).
    ///
    /// # Errors
    ///
    /// Returns a descriptive error string when `raw` is unrecognized.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "compute" | "worker" => Ok(Self::Compute),
            "cache-only" | "cache_only" | "cache" => Ok(Self::CacheOnly),
            other => Err(format!(
                "unsupported node role {other:?}; expected 'compute' or 'cache-only'"
            )),
        }
    }
}

/// Healthy same-AZ Tier-2 `CacheOnly` node descriptor returned to workers in
/// heartbeat / `/v1/node/poll` responses for client-side Rendezvous Hashing.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct CacheNodeInfo {
    pub node_id: String,
    pub peer_advertise_addr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability_zone: Option<String>,
}

/// Normalizes an optional cloud `availability_zone` label (trimmed lowercase
/// ASCII `[a-z0-9._-]`, rejecting empty strings or control characters).
#[must_use]
pub fn normalize_availability_zone(raw: Option<String>) -> Option<String> {
    let raw = raw?;
    normalize_availability_zone_str(&raw)
}

/// Normalizes a string slice `availability_zone` label.
#[must_use]
pub fn normalize_availability_zone_str(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Returns `true` iff `candidate_az` is allowed to serve ordinary same-AZ
/// cache-acceleration peer fetches for a node in `requester_az`.
///
/// Semantics (Issue #85 Phase 0):
/// - `(None, None)` -> `true` (zero-config single-AZ / local dev compatibility).
/// - `(Some(a), Some(b))` -> `true` iff normalized `a == b`.
/// - `(Some(_), None)` or `(None, Some(_))` -> `false` (fail closed whenever
///   either node declares an availability zone to prevent accidental cross-AZ traffic).
#[must_use]
pub fn availability_zones_compatible_for_peer_cache(
    requester_az: Option<&str>,
    candidate_az: Option<&str>,
) -> bool {
    let req = requester_az.and_then(normalize_availability_zone_str);
    let cand = candidate_az.and_then(normalize_availability_zone_str);
    req == cand
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_role_parses_and_round_trips() {
        assert_eq!(NodeRole::parse("compute").unwrap(), NodeRole::Compute);
        assert_eq!(NodeRole::parse("cache-only").unwrap(), NodeRole::CacheOnly);
        assert_eq!(NodeRole::parse("cache_only").unwrap(), NodeRole::CacheOnly);
        assert!(NodeRole::parse("invalid").is_err());

        let decoded: NodeRole = serde_json::from_str("\"cache-only\"").unwrap();
        assert_eq!(decoded, NodeRole::CacheOnly);
        let encoded = serde_json::to_string(&NodeRole::CacheOnly).unwrap();
        assert_eq!(encoded, "\"cache_only\"");
    }

    #[test]
    fn availability_zone_compatibility_fails_closed_on_mismatch() {
        assert!(availability_zones_compatible_for_peer_cache(None, None));
        assert!(availability_zones_compatible_for_peer_cache(
            Some("us-east-1a"),
            Some("US-EAST-1A"),
        ));
        assert!(!availability_zones_compatible_for_peer_cache(
            Some("us-east-1a"),
            Some("us-east-1b"),
        ));
        assert!(!availability_zones_compatible_for_peer_cache(
            Some("us-east-1a"),
            None,
        ));
        assert!(!availability_zones_compatible_for_peer_cache(
            None,
            Some("us-east-1a"),
        ));
    }
}
