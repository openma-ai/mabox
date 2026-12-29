//! Generic, domain-agnostic `mabox-node` lifecycle event stream wire contract
//! (Issue #235).
//!
//! Serves billing, audit, observability, and external adapters (`#237`) with
//! zero domain-specific (LLM/RL/PyTorch) logic inside `mabox-protocol`,
//! `mabox-core`, `mabox-control`, or `mabox-node`.

use std::io;

use serde::{Deserialize, Serialize};

use crate::EvacuationTier;

/// Fail-closed hard ceiling on a single NDJSON lifecycle event line (`64 KiB`).
pub const MAX_LIFECYCLE_EVENT_LINE_BYTES: usize = 65_536;

/// Host memory/resource pressure level reported by [`NodeLifecycleEvent::MemoryPressure`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryPressureLevel {
    #[default]
    Normal,
    SoftReclaim,
    HardCordon,
    SurplusOverflow,
}

/// Domain-agnostic node lifecycle event payload emitted by `mabox-node`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NodeLifecycleEvent {
    /// Emitted when a sandbox transitions to `Running` on this node.
    SandboxStarted {
        sandbox_id: String,
        tenant: String,
        isolation_class: String,
        generation: u64,
    },
    /// Emitted deterministically as soon as a guest `exec` command completes.
    ExecExited {
        sandbox_id: String,
        tenant: String,
        operation_id: String,
        exit_code: i32,
        duration_ms: u64,
    },
    /// Emitted when host physical memory/surplus pressure transitions levels.
    MemoryPressure {
        host_memory_used_pct: u8,
        host_cpu_used_pct: u8,
        level: MemoryPressureLevel,
        active_surplus_sandboxes: u32,
    },
    /// Emitted when preemption, drain, or GPU-host surplus pressure triggers
    /// evacuation for a co-located sandbox.
    EvacuationTriggered {
        sandbox_id: String,
        tenant: String,
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_tier: Option<EvacuationTier>,
    },
}

/// Sequenced envelope wrapping one [`NodeLifecycleEvent`] on local/cluster streams.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeLifecycleEventEnvelope {
    /// Strictly monotonic per-node sequence number starting at `1`.
    pub seq: u64,
    /// Stable node identifier emitting this event.
    pub node_id: String,
    /// Unix timestamp in milliseconds when the event was published.
    pub timestamp_unix_ms: u64,
    /// Structured domain-agnostic lifecycle event payload.
    pub event: NodeLifecycleEvent,
}

/// Encodes one [`NodeLifecycleEventEnvelope`] as a single bounded NDJSON line
/// (terminated by `'\n'`).
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidData`] if serialization fails or the encoded
/// line exceeds [`MAX_LIFECYCLE_EVENT_LINE_BYTES`].
pub fn encode_lifecycle_event_ndjson(envelope: &NodeLifecycleEventEnvelope) -> io::Result<Vec<u8>> {
    let mut line = serde_json::to_vec(envelope)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    line.push(b'\n');
    if line.len() > MAX_LIFECYCLE_EVENT_LINE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "lifecycle event line exceeds {MAX_LIFECYCLE_EVENT_LINE_BYTES} bytes ({} bytes)",
                line.len()
            ),
        ));
    }
    Ok(line)
}

/// Decodes one NDJSON line into a [`NodeLifecycleEventEnvelope`] fail-closed.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidData`] if the line is empty, exceeds
/// [`MAX_LIFECYCLE_EVENT_LINE_BYTES`], or fails JSON decoding.
pub fn decode_lifecycle_event_ndjson(line: &[u8]) -> io::Result<NodeLifecycleEventEnvelope> {
    if line.len() > MAX_LIFECYCLE_EVENT_LINE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "lifecycle event line size {} exceeds max {MAX_LIFECYCLE_EVENT_LINE_BYTES}",
                line.len()
            ),
        ));
    }
    serde_json::from_slice(line).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_all_node_lifecycle_events_over_ndjson() {
        let cases = vec![
            NodeLifecycleEvent::SandboxStarted {
                sandbox_id: "sb-1".to_owned(),
                tenant: "t-1".to_owned(),
                isolation_class: "micro_vm".to_owned(),
                generation: 3,
            },
            NodeLifecycleEvent::ExecExited {
                sandbox_id: "sb-1".to_owned(),
                tenant: "t-1".to_owned(),
                operation_id: "op-9".to_owned(),
                exit_code: 0,
                duration_ms: 42,
            },
            NodeLifecycleEvent::MemoryPressure {
                host_memory_used_pct: 84,
                host_cpu_used_pct: 61,
                level: MemoryPressureLevel::SurplusOverflow,
                active_surplus_sandboxes: 12,
            },
            NodeLifecycleEvent::EvacuationTriggered {
                sandbox_id: "sb-1".to_owned(),
                tenant: "t-1".to_owned(),
                reason: "gpu_host_surplus_pressure".to_owned(),
                target_tier: Some(EvacuationTier::Tier2Nvme),
            },
        ];

        for (idx, event) in cases.into_iter().enumerate() {
            let env = NodeLifecycleEventEnvelope {
                seq: (idx as u64) + 1,
                node_id: "node-gpu-1".to_owned(),
                timestamp_unix_ms: 1_700_000_000_000 + (idx as u64),
                event,
            };
            let encoded = encode_lifecycle_event_ndjson(&env).expect("encode");
            assert!(encoded.ends_with(b"\n"));
            let decoded = decode_lifecycle_event_ndjson(&encoded).expect("decode");
            assert_eq!(decoded, env);
        }
    }

    #[test]
    fn rejects_empty_oversized_and_malformed_ndjson_lines() {
        assert_eq!(MAX_LIFECYCLE_EVENT_LINE_BYTES, 65_536);
        assert_eq!(
            decode_lifecycle_event_ndjson(b"").unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            decode_lifecycle_event_ndjson(b"{not-json\n")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );

        // Construct an envelope whose encoded NDJSON line is EXACTLY MAX_LIFECYCLE_EVENT_LINE_BYTES.
        let base = NodeLifecycleEventEnvelope {
            seq: 1,
            node_id: "n".to_owned(),
            timestamp_unix_ms: 1,
            event: NodeLifecycleEvent::EvacuationTriggered {
                sandbox_id: "sb".to_owned(),
                tenant: "t".to_owned(),
                reason: String::new(),
                target_tier: None,
            },
        };
        let base_len = encode_lifecycle_event_ndjson(&base).expect("base").len();
        let exact_pad = MAX_LIFECYCLE_EVENT_LINE_BYTES - base_len;
        let exact_env = NodeLifecycleEventEnvelope {
            event: NodeLifecycleEvent::EvacuationTriggered {
                sandbox_id: "sb".to_owned(),
                tenant: "t".to_owned(),
                reason: "a".repeat(exact_pad),
                target_tier: None,
            },
            ..base.clone()
        };
        let exact_encoded = encode_lifecycle_event_ndjson(&exact_env)
            .expect("exact max size line must encode cleanly");
        assert_eq!(exact_encoded.len(), MAX_LIFECYCLE_EVENT_LINE_BYTES);
        assert_eq!(
            decode_lifecycle_event_ndjson(&exact_encoded)
                .expect("exact max size line must decode cleanly"),
            exact_env
        );

        // One byte over max fails encode AND valid-JSON decode (plus +2 bytes kills > -> ==).
        let over_one = NodeLifecycleEventEnvelope {
            event: NodeLifecycleEvent::EvacuationTriggered {
                sandbox_id: "sb".to_owned(),
                tenant: "t".to_owned(),
                reason: "a".repeat(exact_pad + 1),
                target_tier: None,
            },
            ..base
        };
        assert_eq!(
            encode_lifecycle_event_ndjson(&over_one).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let mut valid_over_one = exact_encoded.clone();
        valid_over_one.push(b' ');
        assert_eq!(
            decode_lifecycle_event_ndjson(&valid_over_one)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let mut valid_over_two = valid_over_one;
        valid_over_two.push(b' ');
        assert_eq!(
            decode_lifecycle_event_ndjson(&valid_over_two)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
}
