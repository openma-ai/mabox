//! Integration tests for durable upstream proxy policy intent, validation,
//! backward-compatible deserialization, `Debug` redaction, and `pause`/`resume`
//! vs `fork` sticky-session isolation across `ControlPlane`, `LsmStore`, and
//! `SqliteStore`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_control::{
    CheckpointRef, ControlPlane, CreateRequest, IdempotencyKey, LsmStore, MemoryStore,
    NetworkAction, NetworkPolicy, NodeEvent, NodeId, SandboxKey, SandboxPolicy, SandboxStateWire,
    SqliteStore, UpstreamProxyPolicy, anonymize_upstream_proxy_endpoint, derive_fork_session_key,
    validate_upstream_proxy_policy,
};
use mabox_core::{SandboxId, SandboxSpec};

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!(
        "mabox-ctrl-up-{label}-{}-{nanos}",
        std::process::id()
    ))
}

fn sample_spec() -> SandboxSpec {
    SandboxSpec {
        image_ref: "oci://example/browser:latest".to_owned(),
        vcpu_count: 2,
        memory_mib: 1024,
        hard_ttl: Some(Duration::from_secs(3600)),
        lease_ttl: Some(Duration::from_secs(600)),
        renewal_window: Duration::from_secs(60),
    }
}

fn sample_upstream_policy(session_key: Option<&str>) -> UpstreamProxyPolicy {
    UpstreamProxyPolicy {
        endpoint: "socks5h://res-gw.vendor.example:1080".to_owned(),
        route_id: Some("us-res-sticky".to_owned()),
        username: Some("cust-acme-session-{session_key}".to_owned()),
        password_secret_ref: Some("env://VENDOR_PROXY_PASS".to_owned()),
        session_key: session_key.map(str::to_owned),
        bypass_hosts: vec![
            "*.internal.example".to_owned(),
            "direct.api.example".to_owned(),
        ],
        ..UpstreamProxyPolicy::default()
    }
}

#[test]
fn legacy_network_policy_json_deserializes_with_none_upstream_proxy() {
    let legacy_json = r#"{
        "default_ingress": "Deny",
        "default_egress": "Allow",
        "rules": [],
        "allowed_hosts": ["api.openai.com"]
    }"#;
    let parsed: NetworkPolicy = serde_json::from_str(legacy_json).expect("legacy JSON");
    assert_eq!(parsed.default_egress, NetworkAction::Allow);
    assert_eq!(parsed.allowed_hosts, vec!["api.openai.com"]);
    assert!(parsed.upstream_proxy.is_none());
}

#[test]
fn upstream_proxy_policy_validation_and_debug_redaction() {
    let valid = sample_upstream_policy(Some("sticky-secret-session-42"));
    assert!(validate_upstream_proxy_policy(&valid).is_ok());
    assert_eq!(
        valid.anonymized_endpoint().as_deref(),
        Some("socks5h://res-gw.vendor.example:1080")
    );
    assert_eq!(
        anonymize_upstream_proxy_endpoint("HTTPS://gw.corp.example/").as_deref(),
        Some("https://gw.corp.example:443")
    );

    // Debug must redact session_key.
    let dbg = format!("{valid:?}");
    assert!(dbg.contains("socks5h://res-gw.vendor.example:1080"));
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("sticky-secret-session-42"));

    // Reject embedded credentials user:pass@ in endpoint.
    let mut embedded_creds = valid.clone();
    embedded_creds.endpoint = "http://user:pass@proxy.example.com:8080".to_owned();
    assert!(validate_upstream_proxy_policy(&embedded_creds).is_err());

    // Reject unsupported scheme.
    let mut bad_scheme = valid.clone();
    bad_scheme.endpoint = "ftp://proxy.example.com:21".to_owned();
    assert!(validate_upstream_proxy_policy(&bad_scheme).is_err());

    // Reject CRLF injection in session_key or headers.
    let mut bad_session = valid.clone();
    bad_session.session_key = Some("ok\r\nX-Bad: 1".to_owned());
    assert!(validate_upstream_proxy_policy(&bad_session).is_err());

    let mut bad_hdr = valid.clone();
    bad_hdr.extra_headers = BTreeMap::from([("Host".to_owned(), "evil.com".to_owned())]);
    assert!(validate_upstream_proxy_policy(&bad_hdr).is_err());

    // Reject unpaired mTLS cert / key ref.
    let mut unpaired_mtls = valid;
    unpaired_mtls.client_cert_pem = Some("-----BEGIN CERTIFICATE-----\n...".to_owned());
    assert!(validate_upstream_proxy_policy(&unpaired_mtls).is_err());
}

#[test]
#[allow(clippy::too_many_lines)]
fn pause_resume_retains_sticky_session_while_fork_isolates_children_across_all_local_stores() {
    let now = 1_700_000_000_000_u64;
    let parent_policy = SandboxPolicy {
        network: NetworkPolicy {
            default_egress: NetworkAction::Allow,
            upstream_proxy: Some(sample_upstream_policy(Some("sticky-parent-01"))),
            ..NetworkPolicy::default()
        },
        ..SandboxPolicy::default()
    };

    // 1. ControlPlane (MemoryStore)
    {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let node = NodeId::new("node-1").unwrap();
        plane.heartbeat(node.clone(), 16, 32_768, now).unwrap();

        let parent_key = SandboxKey::new("acme", SandboxId::new("sb-parent").unwrap()).unwrap();
        let created = plane
            .create_with_policy(
                CreateRequest {
                    key: parent_key.clone(),
                    spec: sample_spec(),
                    idempotency_key: IdempotencyKey::new("create-parent").unwrap(),
                    now_unix_ms: now,
                },
                parent_policy.clone(),
            )
            .unwrap();

        let assign = plane
            .assign_node(
                &parent_key,
                &node,
                created.sandbox.revision,
                IdempotencyKey::new("assign-parent").unwrap(),
            )
            .unwrap();
        let running = plane
            .apply_node_event(
                &parent_key,
                NodeEvent {
                    operation_id: assign.operation_id,
                    sandbox: "sb-parent".to_owned(),
                    generation: assign.generation,
                    fence_token: assign.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .unwrap();
        assert_eq!(
            running
                .policy
                .network
                .upstream_proxy
                .as_ref()
                .unwrap()
                .session_key
                .as_deref(),
            Some("sticky-parent-01")
        );

        // Snapshot (pause) + Resume preserves parent sticky session key!
        let snap = plane
            .pause(
                &parent_key,
                running.revision,
                IdempotencyKey::new("snap-parent").unwrap(),
                "cp-golden-1",
            )
            .unwrap();
        let snap_cmd = snap.command.unwrap();
        let paused = plane
            .apply_node_event(
                &parent_key,
                NodeEvent {
                    operation_id: snap_cmd.operation_id,
                    sandbox: "sb-parent".to_owned(),
                    generation: snap_cmd.generation,
                    fence_token: snap_cmd.fence_token,
                    observed: SandboxStateWire::Paused,
                    checkpoint: Some(CheckpointRef {
                        source_sandbox: "sb-parent".to_owned(),
                        checkpoint_id: "cp-golden-1".to_owned(),
                    }),
                    error: None,
                    attestation: None,
                },
            )
            .unwrap();
        assert_eq!(
            paused
                .policy
                .network
                .upstream_proxy
                .as_ref()
                .unwrap()
                .session_key
                .as_deref(),
            Some("sticky-parent-01")
        );

        let resumed_op = plane
            .resume(
                &parent_key,
                paused.revision,
                IdempotencyKey::new("resume-parent").unwrap(),
            )
            .unwrap();
        let resume_cmd = resumed_op.command.unwrap();
        let resumed = plane
            .apply_node_event(
                &parent_key,
                NodeEvent {
                    operation_id: resume_cmd.operation_id,
                    sandbox: "sb-parent".to_owned(),
                    generation: resume_cmd.generation,
                    fence_token: resume_cmd.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .unwrap();
        assert_eq!(
            resumed
                .policy
                .network
                .upstream_proxy
                .as_ref()
                .unwrap()
                .session_key
                .as_deref(),
            Some("sticky-parent-01"),
            "pause/resume MUST retain the parent's sticky session key"
        );

        // Fork 2 children without policy_override -> distinct per-child session keys!
        let c1_key = SandboxKey::new("acme", SandboxId::new("sb-child-1").unwrap()).unwrap();
        let c2_key = SandboxKey::new("acme", SandboxId::new("sb-child-2").unwrap()).unwrap();
        let f1 = plane
            .fork(
                &parent_key,
                c1_key,
                IdempotencyKey::new("fork-1").unwrap(),
                now + 10,
            )
            .unwrap();
        let f2 = plane
            .fork(
                &parent_key,
                c2_key,
                IdempotencyKey::new("fork-2").unwrap(),
                now + 11,
            )
            .unwrap();

        let k1 = f1
            .sandbox
            .policy
            .network
            .upstream_proxy
            .as_ref()
            .unwrap()
            .session_key
            .as_deref()
            .unwrap();
        let k2 = f2
            .sandbox
            .policy
            .network
            .upstream_proxy
            .as_ref()
            .unwrap()
            .session_key
            .as_deref()
            .unwrap();
        assert_ne!(k1, "sticky-parent-01");
        assert_ne!(k2, "sticky-parent-01");
        assert_ne!(k1, k2);
        assert_eq!(
            k1,
            derive_fork_session_key(
                "sticky-parent-01",
                "sb-child-1",
                f1.sandbox.runtime_generation
            )
        );

        // Explicit policy_override on fork is honored verbatim.
        let mut custom_policy = parent_policy.clone();
        custom_policy
            .network
            .upstream_proxy
            .as_mut()
            .unwrap()
            .session_key = Some("caller-explicit-key".to_owned());
        let c3_key = SandboxKey::new("acme", SandboxId::new("sb-child-3").unwrap()).unwrap();
        let f3 = plane
            .fork_with_policy(
                &parent_key,
                c3_key,
                IdempotencyKey::new("fork-3").unwrap(),
                now + 12,
                Some(custom_policy),
            )
            .unwrap();
        assert_eq!(
            f3.sandbox
                .policy
                .network
                .upstream_proxy
                .as_ref()
                .unwrap()
                .session_key
                .as_deref(),
            Some("caller-explicit-key")
        );

        // Durable network policy rotation persists on parent.
        let mut rotated = resumed.policy.network.clone();
        rotated.upstream_proxy.as_mut().unwrap().session_key = Some("rotated-key-2".to_owned());
        let updated = plane
            .update_sandbox_network_policy(&parent_key, &rotated, now + 20)
            .unwrap();
        assert_eq!(
            updated
                .policy
                .network
                .upstream_proxy
                .as_ref()
                .unwrap()
                .session_key
                .as_deref(),
            Some("rotated-key-2")
        );
    }

    // 2. LsmStore & SqliteStore produce identical fork session keys (4-Backend Differential parity)
    let lsm_dir = unique_temp_dir("lsm");
    let sqlite_path = unique_temp_dir("sqlite").join("ctrl.db");
    std::fs::create_dir_all(sqlite_path.parent().unwrap()).unwrap();

    let lsm = LsmStore::open(&lsm_dir).expect("open lsm");
    let sqlite = SqliteStore::open(&sqlite_path).expect("open sqlite");

    let node = NodeId::new("node-1").unwrap();
    let parent_key = SandboxKey::new("acme", SandboxId::new("sb-parent").unwrap()).unwrap();
    let child_key = SandboxKey::new("acme", SandboxId::new("sb-child-1").unwrap()).unwrap();

    for (label, store_op) in [
        ("lsm", {
            lsm.heartbeat(&node, 16, 32_768, now).unwrap();
            let c = lsm
                .create_with_policy(
                    &CreateRequest {
                        key: parent_key.clone(),
                        spec: sample_spec(),
                        idempotency_key: IdempotencyKey::new("c").unwrap(),
                        now_unix_ms: now,
                    },
                    &parent_policy,
                )
                .unwrap();
            let a = lsm
                .assign_node(
                    &parent_key,
                    &node,
                    c.sandbox.revision,
                    &IdempotencyKey::new("a").unwrap(),
                )
                .unwrap();
            let r = lsm
                .apply_node_event(
                    &parent_key,
                    &NodeEvent {
                        operation_id: a.operation_id,
                        sandbox: "sb-parent".to_owned(),
                        generation: a.generation,
                        fence_token: a.fence_token,
                        observed: SandboxStateWire::Running,
                        checkpoint: None,
                        error: None,
                        attestation: None,
                    },
                )
                .unwrap();
            let s = lsm
                .request_node_command(
                    &parent_key,
                    r.revision,
                    &IdempotencyKey::new("s").unwrap(),
                    mabox_control::OperationKind::Snapshot,
                    mabox_control::DesiredState::Paused,
                    &mabox_control::NodeCommandKind::Snapshot {
                        checkpoint_id: "cp-1".to_owned(),
                    },
                )
                .unwrap();
            let sc = s.command.unwrap();
            lsm.apply_node_event(
                &parent_key,
                &NodeEvent {
                    operation_id: sc.operation_id,
                    sandbox: "sb-parent".to_owned(),
                    generation: sc.generation,
                    fence_token: sc.fence_token,
                    observed: SandboxStateWire::Paused,
                    checkpoint: Some(CheckpointRef {
                        source_sandbox: "sb-parent".to_owned(),
                        checkpoint_id: "cp-1".to_owned(),
                    }),
                    error: None,
                    attestation: None,
                },
            )
            .unwrap();
            lsm.fork(
                &parent_key,
                &child_key,
                &IdempotencyKey::new("f").unwrap(),
                now + 5,
            )
            .unwrap()
        }),
        ("sqlite", {
            sqlite.heartbeat(&node, 16, 32_768, now).unwrap();
            let c = sqlite
                .create_with_policy(
                    &CreateRequest {
                        key: parent_key.clone(),
                        spec: sample_spec(),
                        idempotency_key: IdempotencyKey::new("c").unwrap(),
                        now_unix_ms: now,
                    },
                    &parent_policy,
                )
                .unwrap();
            let a = sqlite
                .assign_node(
                    &parent_key,
                    &node,
                    c.sandbox.revision,
                    &IdempotencyKey::new("a").unwrap(),
                )
                .unwrap();
            let r = sqlite
                .apply_node_event(
                    &parent_key,
                    &NodeEvent {
                        operation_id: a.operation_id,
                        sandbox: "sb-parent".to_owned(),
                        generation: a.generation,
                        fence_token: a.fence_token,
                        observed: SandboxStateWire::Running,
                        checkpoint: None,
                        error: None,
                        attestation: None,
                    },
                )
                .unwrap();
            let s = sqlite
                .request_node_command(
                    &parent_key,
                    r.revision,
                    &IdempotencyKey::new("s").unwrap(),
                    mabox_control::OperationKind::Snapshot,
                    mabox_control::DesiredState::Paused,
                    &mabox_control::NodeCommandKind::Snapshot {
                        checkpoint_id: "cp-1".to_owned(),
                    },
                )
                .unwrap();
            let sc = s.command.unwrap();
            sqlite
                .apply_node_event(
                    &parent_key,
                    &NodeEvent {
                        operation_id: sc.operation_id,
                        sandbox: "sb-parent".to_owned(),
                        generation: sc.generation,
                        fence_token: sc.fence_token,
                        observed: SandboxStateWire::Paused,
                        checkpoint: Some(CheckpointRef {
                            source_sandbox: "sb-parent".to_owned(),
                            checkpoint_id: "cp-1".to_owned(),
                        }),
                        error: None,
                        attestation: None,
                    },
                )
                .unwrap();
            sqlite
                .fork(
                    &parent_key,
                    &child_key,
                    &IdempotencyKey::new("f").unwrap(),
                    now + 5,
                )
                .unwrap()
        }),
    ] {
        let forked_key = store_op
            .sandbox
            .policy
            .network
            .upstream_proxy
            .as_ref()
            .unwrap()
            .session_key
            .as_deref()
            .unwrap();
        assert_ne!(
            forked_key, "sticky-parent-01",
            "{label}: forked child must not reuse parent sticky key"
        );
        assert_eq!(
            forked_key,
            derive_fork_session_key(
                "sticky-parent-01",
                "sb-child-1",
                store_op.sandbox.runtime_generation
            ),
            "{label}: fork session key must match deterministic derivation"
        );
    }

    let _ = std::fs::remove_dir_all(&lsm_dir);
    let _ = std::fs::remove_dir_all(sqlite_path.parent().unwrap());
}
