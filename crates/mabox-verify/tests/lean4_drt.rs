//! Slot 4: Rust <-> Lean 4 Differential Random Testing (DRT).
//!
//! Generates 4,000 deterministic randomized vectors across all four unbounded
//! Lean 4 proof domains (`Auth`, `Isolation`, `Egress`, and arbitrary-depth
//! `CheckpointDag` up to depth 25), executes them against:
//! 1. The production pure Rust core (`mabox_core::fsm::policy::*`), AND
//! 2. The compiled Lean 4 oracle (`MaboxProofs.DrtRunner`, when
//!    `MABOX_LEAN_ORACLE_BIN` is set — enforced in `scripts/verify-lean.sh` and CI).
//!
//! Asserts 100% bit-exact agreement on every single vector, closing the
//! refinement gap between the Lean 4 mathematical proofs and the Rust implementation.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::process::{Command, Stdio};

use mabox_core::fsm::policy::{
    AuthDecision, AuthDenyReason, CheckpointDagState, EgressHostKind, EgressPolicyInput,
    EgressVerdict, PolicyAction, PolicyPrincipal, PolicyRole, evaluate_authorization,
    evaluate_egress_decision, evaluate_isolation_match,
};
use mabox_core::{IsolationClass, IsolationUpgradePolicy, RuntimeCapability};
use mabox_verify::DeterministicRng;

const ALL_ROLES: [PolicyRole; 4] = [
    PolicyRole::Admin,
    PolicyRole::Tenant,
    PolicyRole::Builder,
    PolicyRole::ReadOnly,
];

const ALL_ACTIONS: [PolicyAction; 4] = [
    PolicyAction::Read,
    PolicyAction::BuildTemplate,
    PolicyAction::MutateSandbox,
    PolicyAction::ClusterAdmin,
];

const ALL_CLASSES: [IsolationClass; 5] = [
    IsolationClass::Isolate,
    IsolationClass::Container,
    IsolationClass::UserKernel,
    IsolationClass::MicroVm,
    IsolationClass::DedicatedVm,
];

const ALL_CAPS: [RuntimeCapability; 8] = [
    RuntimeCapability::InvokeHttp,
    RuntimeCapability::PosixExec,
    RuntimeCapability::FilesystemRpc,
    RuntimeCapability::Pty,
    RuntimeCapability::MemoryCheckpoint,
    RuntimeCapability::CrossSandboxFork,
    RuntimeCapability::TapNetworking,
    RuntimeCapability::GuestFuse,
];

const ALL_HOST_KINDS: [EgressHostKind; 4] = [
    EgressHostKind::Public,
    EgressHostKind::PrivateOrLoopback,
    EgressHostKind::LinkLocalOrMetadata,
    EgressHostKind::Invalid,
];

fn fmt_role(r: PolicyRole) -> &'static str {
    match r {
        PolicyRole::Admin => "admin",
        PolicyRole::Tenant => "tenant",
        PolicyRole::Builder => "builder",
        PolicyRole::ReadOnly => "read_only",
    }
}

fn fmt_action(a: PolicyAction) -> &'static str {
    match a {
        PolicyAction::Read => "read",
        PolicyAction::BuildTemplate => "build_template",
        PolicyAction::MutateSandbox => "mutate_sandbox",
        PolicyAction::ClusterAdmin => "cluster_admin",
    }
}

fn fmt_auth(dec: &AuthDecision) -> String {
    match dec {
        AuthDecision::Allow {
            effective_tenant: None,
        } => "ALLOW:-".to_owned(),
        AuthDecision::Allow {
            effective_tenant: Some(t),
        } => format!("ALLOW:{t}"),
        AuthDecision::Deny(AuthDenyReason::Unauthenticated) => "DENY:unauthenticated".to_owned(),
        AuthDecision::Deny(AuthDenyReason::MissingBoundTenant) => {
            "DENY:missing_bound_tenant".to_owned()
        }
        AuthDecision::Deny(AuthDenyReason::CrossTenantForbidden) => {
            "DENY:cross_tenant_forbidden".to_owned()
        }
        AuthDecision::Deny(AuthDenyReason::InsufficientRole) => "DENY:insufficient_role".to_owned(),
    }
}

fn fmt_class(c: IsolationClass) -> &'static str {
    c.as_str()
}

fn fmt_policy(p: IsolationUpgradePolicy) -> &'static str {
    p.as_str()
}

fn fmt_host_kind(k: EgressHostKind) -> &'static str {
    match k {
        EgressHostKind::Public => "public",
        EgressHostKind::PrivateOrLoopback => "private_or_loopback",
        EgressHostKind::LinkLocalOrMetadata => "link_local_or_metadata",
        EgressHostKind::Invalid => "invalid",
    }
}

fn fmt_egress(v: EgressVerdict) -> &'static str {
    match v {
        EgressVerdict::Allow => "allow",
        EgressVerdict::DenyFenced => "deny_fenced",
        EgressVerdict::DenyInvalidHost => "deny_invalid_host",
        EgressVerdict::DenySsrf => "deny_ssrf",
        EgressVerdict::DenyBlockedHost => "deny_blocked_host",
        EgressVerdict::DenyDefault => "deny_default",
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn differential_random_testing_rust_policy_matches_lean4_oracle() {
    let mut rng = DeterministicRng::new(0x4D41_424F_585F_4452);
    let mut wire_lines = Vec::with_capacity(4_000);
    let mut rust_expected = Vec::with_capacity(4_000);

    // 1. 1,000 Auth RBAC + multi-tenant non-interference vectors
    let tenants: [Option<&str>; 6] = [
        None,
        Some(""),
        Some("   "),
        Some("acme"),
        Some("beta"),
        Some(" acme "),
    ];
    for _ in 0..1_000 {
        let authenticated = rng.next_bool();
        let role = ALL_ROLES[rng.next_usize(ALL_ROLES.len())];
        let bound_opt = tenants[rng.next_usize(tenants.len())];
        let action = ALL_ACTIONS[rng.next_usize(ALL_ACTIONS.len())];
        let req_opt = tenants[rng.next_usize(tenants.len())];

        let principal = PolicyPrincipal {
            authenticated,
            role,
            bound_tenant: bound_opt.map(ToOwned::to_owned),
        };
        let dec = evaluate_authorization(&principal, action, req_opt);
        // Self-check INV-SEC1 & INV-SEC2 directly on every random Rust vector:
        if !authenticated {
            assert_eq!(dec, AuthDecision::Deny(AuthDenyReason::Unauthenticated));
        }
        if role == PolicyRole::ReadOnly && action != PolicyAction::Read {
            assert!(matches!(dec, AuthDecision::Deny(_)));
        }

        let b_wire = bound_opt.unwrap_or("-");
        let r_wire = req_opt.unwrap_or("-");
        wire_lines.push(format!(
            "AUTH|{}|{}|{}|{}|{}",
            u8::from(authenticated),
            fmt_role(role),
            b_wire,
            fmt_action(action),
            r_wire
        ));
        rust_expected.push(fmt_auth(&dec));
    }

    // 2. 1,000 Isolation tier & capability negotiation vectors
    for _ in 0..1_000 {
        let min_c = ALL_CLASSES[rng.next_usize(ALL_CLASSES.len())];
        let max_c = if rng.next_bool() {
            Some(ALL_CLASSES[rng.next_usize(ALL_CLASSES.len())])
        } else {
            None
        };
        let policy = if rng.next_bool() {
            IsolationUpgradePolicy::AutoUpgrade
        } else {
            IsolationUpgradePolicy::PinExact
        };
        let req_len = rng.next_usize(4);
        let mut req_caps = Vec::with_capacity(req_len);
        let mut req_cap_ids = Vec::with_capacity(req_len);
        for _ in 0..req_len {
            let idx = rng.next_usize(ALL_CAPS.len());
            req_caps.push(ALL_CAPS[idx]);
            req_cap_ids.push(idx.to_string());
        }
        let node_cls_len = rng.next_usize(5);
        let mut node_classes = Vec::with_capacity(node_cls_len);
        let mut node_cls_names = Vec::with_capacity(node_cls_len);
        for _ in 0..node_cls_len {
            let c = ALL_CLASSES[rng.next_usize(ALL_CLASSES.len())];
            node_classes.push(c);
            node_cls_names.push(fmt_class(c));
        }
        let node_cap_len = rng.next_usize(8);
        let mut node_caps = Vec::with_capacity(node_cap_len);
        let mut node_cap_ids = Vec::with_capacity(node_cap_len);
        for _ in 0..node_cap_len {
            let idx = rng.next_usize(ALL_CAPS.len());
            node_caps.push(ALL_CAPS[idx]);
            node_cap_ids.push(idx.to_string());
        }

        let matched =
            evaluate_isolation_match(min_c, max_c, policy, &req_caps, &node_classes, &node_caps);
        if let Some(m) = matched {
            assert!(m >= min_c);
            if let Some(mx) = max_c {
                assert!(m <= mx);
            }
            if policy == IsolationUpgradePolicy::PinExact {
                assert_eq!(m, min_c);
            }
            assert!(!(min_c == IsolationClass::Isolate && m == IsolationClass::Container));
        }

        wire_lines.push(format!(
            "ISO|{}|{}|{}|{}|{}|{}",
            fmt_class(min_c),
            max_c.map_or("-", fmt_class),
            fmt_policy(policy),
            if req_cap_ids.is_empty() {
                "-".to_owned()
            } else {
                req_cap_ids.join(",")
            },
            if node_cls_names.is_empty() {
                "-".to_owned()
            } else {
                node_cls_names.join(",")
            },
            if node_cap_ids.is_empty() {
                "-".to_owned()
            } else {
                node_cap_ids.join(",")
            },
        ));
        rust_expected.push(match matched {
            None => "NONE".to_owned(),
            Some(c) => format!("SOME:{}", fmt_class(c)),
        });
    }

    // 3. 1,000 Egress / SSRF policy vectors
    for _ in 0..1_000 {
        let input = EgressPolicyInput {
            egress_fenced: rng.next_bool(),
            host_kind: ALL_HOST_KINDS[rng.next_usize(ALL_HOST_KINDS.len())],
            allow_private_ips: rng.next_bool(),
            default_allow: rng.next_bool(),
            matched_blocklist: rng.next_bool(),
            matched_allowlist: rng.next_bool(),
        };
        let verdict = evaluate_egress_decision(input);
        if input.host_kind == EgressHostKind::LinkLocalOrMetadata {
            assert!(!verdict.is_allowed());
        }
        if input.matched_blocklist {
            assert!(!verdict.is_allowed());
        }

        wire_lines.push(format!(
            "EGRESS|{}|{}|{}|{}|{}|{}",
            u8::from(input.egress_fenced),
            fmt_host_kind(input.host_kind),
            u8::from(input.allow_private_ips),
            u8::from(input.default_allow),
            u8::from(input.matched_blocklist),
            u8::from(input.matched_allowlist),
        ));
        rust_expected.push(fmt_egress(verdict).to_owned());
    }

    // 4. 1,000 Deep Checkpoint DAG vectors (depths 1..=25 — far beyond bounded TLC!)
    for _ in 0..1_000 {
        let node_count = 1 + rng.next_usize(25);
        let mut parents = BTreeMap::new();
        let mut edge_wire = Vec::with_capacity(node_count);
        for id in 1..=u32::try_from(node_count).unwrap() {
            let parent = if id == 1 || rng.next_usize(4) == 0 {
                None
            } else {
                Some(1 + u32::try_from(rng.next_usize((id - 1) as usize)).unwrap())
            };
            parents.insert(id, parent);
            match parent {
                None => edge_wire.push(format!("{id}:none")),
                Some(p) => edge_wire.push(format!("{id}:{p}")),
            }
        }
        let pin_count = rng.next_usize(4);
        let mut live_pins = BTreeSet::new();
        for _ in 0..pin_count {
            let pin = 1 + u32::try_from(rng.next_usize(node_count)).unwrap();
            live_pins.insert(pin);
        }
        let dag = CheckpointDagState {
            parents,
            live_pins: live_pins.clone(),
        };
        let query = 1 + u32::try_from(rng.next_usize(node_count + 2)).unwrap();
        let prot = dag.is_protected(query);
        let elig = dag.is_gc_eligible(query);
        assert!(
            !(prot && elig),
            "INV-S4: protected node must never be GC eligible"
        );

        let pins_wire = if live_pins.is_empty() {
            "-".to_owned()
        } else {
            live_pins
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        };
        wire_lines.push(format!(
            "DAG|{}|{}|{}",
            edge_wire.join(","),
            pins_wire,
            query
        ));
        rust_expected.push(format!("DAG:{}:{}", u8::from(prot), u8::from(elig)));
    }

    // If the compiled Lean 4 oracle binary is supplied (as in `scripts/verify-lean.sh` & CI),
    // verify 100% bit-exact differential agreement across all 4,000 vectors!
    let Ok(oracle_bin) = std::env::var("MABOX_LEAN_ORACLE_BIN") else {
        eprintln!(
            "lean4_drt: validated 4,000 Rust vectors locally (set MABOX_LEAN_ORACLE_BIN or run scripts/verify-lean.sh for live Lean 4 oracle diff)"
        );
        return;
    };

    let mut child = Command::new(&oracle_bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn Lean 4 oracle {oracle_bin}: {e}"));

    {
        let mut stdin = child.stdin.take().expect("oracle stdin");
        for line in &wire_lines {
            writeln!(stdin, "{line}").expect("write vector to Lean 4 oracle");
        }
    }
    let output = child.wait_with_output().expect("wait for Lean 4 oracle");
    assert!(
        output.status.success(),
        "Lean 4 oracle exited with {:?}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let lean_lines: Vec<String> = String::from_utf8(output.stdout)
        .expect("Lean 4 oracle stdout utf8")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(ToOwned::to_owned)
        .collect();
    assert_eq!(
        lean_lines.len(),
        rust_expected.len(),
        "Lean 4 oracle output line count mismatch"
    );
    for (idx, ((wire, rust_out), lean_out)) in wire_lines
        .iter()
        .zip(rust_expected.iter())
        .zip(lean_lines.iter())
        .enumerate()
    {
        assert_eq!(
            rust_out, lean_out,
            "DRT mismatch at vector #{idx} ({wire}): Rust={rust_out:?} vs Lean4={lean_out:?}"
        );
    }
    eprintln!(
        "lean4_drt: 4,000/4,000 randomized vectors matched bit-for-bit between Rust and Lean 4!"
    );
}
