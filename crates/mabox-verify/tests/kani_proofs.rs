//! Slot 3b: Bounded Symbolic Model Checking Harnesses (`Kani` + Compile-Checked Mirrors).
//!
//! Run symbolically with:
//!   `cargo kani -p mabox-verify --tests`
//!
//! Also executed as deterministic boundary unit tests under standard
//! `cargo test -p mabox-verify --locked` so harnesses never bit-rot.

use mabox_core::fsm::checkpoint::{
    CheckpointDurabilityKind, CheckpointLifecycleStatus, DurabilityTransition,
    evaluate_checkpoint_durability_transition,
};
use mabox_core::fsm::guest_vfs::{GuestVfsFenceDecision, evaluate_guest_vfs_fence};
use mabox_core::fsm::policy::{
    AuthDecision, AuthDenyReason, EgressHostKind, EgressPolicyInput, EgressVerdict, PolicyAction,
    PolicyPrincipal, PolicyRole, evaluate_authorization, evaluate_egress_decision,
    evaluate_isolation_match,
};
use mabox_core::fsm::tunnel::{
    RESERVED_GUEST_AGENT_MUX_PORT, ReplicaTunnelPhase, TunnelOpenDecision,
    evaluate_tunnel_stream_open,
};
use mabox_core::fsm::{FenceStamp, TenantScope, TenantScoped};
use mabox_core::{IsolationClass, IsolationUpgradePolicy, RuntimeCapability, SandboxState};

fn verify_fence_monotonicity_for(g1: u64, f1: u64, g2: u64, f2: u64) {
    let cur = FenceStamp::new(g1, f1);
    let inc = FenceStamp::new(g2, f2);
    let stale = inc.is_older_than(cur);
    assert_eq!(stale, (g2, f2) < (g1, f1));

    let vfs_dec = evaluate_guest_vfs_fence(g1, f1, g2, f2);
    if g2 < g1 || f2 < f1 {
        assert_eq!(vfs_dec, GuestVfsFenceDecision::RejectStaleFence);
    } else {
        assert_eq!(vfs_dec, GuestVfsFenceDecision::Accept);
    }
}

#[allow(clippy::fn_params_excessive_bools)]
fn verify_egress_ssrf_dominance_for(
    fenced: bool,
    host_kind: EgressHostKind,
    allow_priv: bool,
    default_allow: bool,
    matched_block: bool,
    matched_allow: bool,
) {
    let verdict = evaluate_egress_decision(EgressPolicyInput {
        egress_fenced: fenced,
        host_kind,
        allow_private_ips: allow_priv,
        default_allow,
        matched_blocklist: matched_block,
        matched_allowlist: matched_allow,
    });
    if fenced {
        assert_eq!(verdict, EgressVerdict::DenyFenced);
    }
    if host_kind == EgressHostKind::LinkLocalOrMetadata {
        assert!(!verdict.is_allowed());
    }
    if host_kind == EgressHostKind::PrivateOrLoopback && !allow_priv {
        assert!(!verdict.is_allowed());
    }
    if matched_block {
        assert!(!verdict.is_allowed());
    }
    if !default_allow && !matched_allow {
        assert!(!verdict.is_allowed());
    }
}

fn verify_durability_monotonicity_for(
    status: CheckpointLifecycleStatus,
    confirmed: bool,
    incoming: CheckpointDurabilityKind,
) {
    let res = evaluate_checkpoint_durability_transition(status, confirmed, incoming);
    match status {
        CheckpointLifecycleStatus::Deleting => assert!(res.is_err()),
        CheckpointLifecycleStatus::Active => {
            if confirmed && !incoming.is_durable() {
                assert_eq!(res, Ok(DurabilityTransition::IgnoreMonotonicRegression));
            } else {
                assert_eq!(res, Ok(DurabilityTransition::Apply));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_tunnel_open_safety_for(
    is_browser: bool,
    port: u16,
    phase: ReplicaTunnelPhase,
    dormant: bool,
    active: u32,
    cap: Option<u32>,
    exp_fence: Option<u64>,
    obs_fence: u64,
) {
    let dec = evaluate_tunnel_stream_open(
        is_browser, port, phase, dormant, active, cap, exp_fence, obs_fence,
    );
    if is_browser && port == RESERVED_GUEST_AGENT_MUX_PORT {
        assert_eq!(dec, TunnelOpenDecision::RejectReservedGuestAgentPort);
    }
    assert!(
        !(phase == ReplicaTunnelPhase::Draining && dec == TunnelOpenDecision::Admit),
        "draining replica must never admit new streams"
    );
    assert!(
        !(phase == ReplicaTunnelPhase::Closed && dec == TunnelOpenDecision::Admit),
        "closed replica must never admit new streams"
    );
    if dormant && port != RESERVED_GUEST_AGENT_MUX_PORT {
        assert_ne!(dec, TunnelOpenDecision::Admit);
    }
    if dormant && obs_fence > 0 && exp_fence != Some(obs_fence) {
        assert_ne!(dec, TunnelOpenDecision::Admit);
    }
    if let Some(limit) = cap
        && active >= limit
    {
        assert_ne!(dec, TunnelOpenDecision::Admit);
    }
}

#[cfg(kani)]
#[kani::proof]
fn kani_fence_stamp_and_guest_vfs_monotonicity() {
    let g1: u64 = kani::any();
    let f1: u64 = kani::any();
    let g2: u64 = kani::any();
    let f2: u64 = kani::any();
    verify_fence_monotonicity_for(g1, f1, g2, f2);
}

#[cfg(kani)]
#[kani::proof]
fn kani_egress_ssrf_and_blocklist_dominance() {
    let fenced: bool = kani::any();
    let kind_idx: u8 = kani::any();
    kani::assume(kind_idx < 4);
    let host_kind = match kind_idx {
        0 => EgressHostKind::Public,
        1 => EgressHostKind::PrivateOrLoopback,
        2 => EgressHostKind::LinkLocalOrMetadata,
        _ => EgressHostKind::Invalid,
    };
    verify_egress_ssrf_dominance_for(
        fenced,
        host_kind,
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
    );
}

#[cfg(kani)]
#[kani::proof]
fn kani_checkpoint_durability_monotonicity() {
    let status = if kani::any() {
        CheckpointLifecycleStatus::Active
    } else {
        CheckpointLifecycleStatus::Deleting
    };
    let inc_idx: u8 = kani::any();
    kani::assume(inc_idx < 4);
    let incoming = match inc_idx {
        0 => CheckpointDurabilityKind::LocalOnly,
        1 => CheckpointDurabilityKind::Uploading,
        2 => CheckpointDurabilityKind::Durable,
        _ => CheckpointDurabilityKind::Failed,
    };
    verify_durability_monotonicity_for(status, kani::any(), incoming);
}

#[cfg(kani)]
#[kani::proof]
fn kani_tunnel_open_never_violates_port0_drain_or_cap() {
    let phase_idx: u8 = kani::any();
    kani::assume(phase_idx < 3);
    let phase = match phase_idx {
        0 => ReplicaTunnelPhase::Active,
        1 => ReplicaTunnelPhase::Draining,
        _ => ReplicaTunnelPhase::Closed,
    };
    verify_tunnel_open_safety_for(
        kani::any(),
        kani::any(),
        phase,
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn bounded_symbolic_mirror_tests_pass_exhaustively() {
    // Exhaustive over all 4x2x2x2x2x2 = 128 egress boolean combinations.
    for fenced in [false, true] {
        for kind in [
            EgressHostKind::Public,
            EgressHostKind::PrivateOrLoopback,
            EgressHostKind::LinkLocalOrMetadata,
            EgressHostKind::Invalid,
        ] {
            for allow_priv in [false, true] {
                for default_allow in [false, true] {
                    for blk in [false, true] {
                        for alw in [false, true] {
                            verify_egress_ssrf_dominance_for(
                                fenced,
                                kind,
                                allow_priv,
                                default_allow,
                                blk,
                                alw,
                            );
                        }
                    }
                }
            }
        }
    }

    // Exhaustive over all 2x2x4 = 16 durability combinations.
    for status in [
        CheckpointLifecycleStatus::Active,
        CheckpointLifecycleStatus::Deleting,
    ] {
        for confirmed in [false, true] {
            for incoming in [
                CheckpointDurabilityKind::LocalOnly,
                CheckpointDurabilityKind::Uploading,
                CheckpointDurabilityKind::Durable,
                CheckpointDurabilityKind::Failed,
            ] {
                verify_durability_monotonicity_for(status, confirmed, incoming);
            }
        }
    }

    // Boundary u64 values for fence monotonicity.
    let vals = [0_u64, 1, 2, u64::MAX - 1, u64::MAX];
    for &g1 in &vals {
        for &f1 in &vals {
            for &g2 in &vals {
                for &f2 in &vals {
                    verify_fence_monotonicity_for(g1, f1, g2, f2);
                }
            }
        }
    }

    // Tunnel open admission boundaries.
    for is_browser in [false, true] {
        for port in [0_u16, 80, 8080, u16::MAX] {
            for phase in [
                ReplicaTunnelPhase::Active,
                ReplicaTunnelPhase::Draining,
                ReplicaTunnelPhase::Closed,
            ] {
                for dormant in [false, true] {
                    for active in [0_u32, 1, 2] {
                        verify_tunnel_open_safety_for(
                            is_browser,
                            port,
                            phase,
                            dormant,
                            active,
                            Some(2),
                            Some(5),
                            5,
                        );
                    }
                }
            }
        }
    }

    // SandboxState never permits Paused -> Dormant (INV-S2).
    assert!(!SandboxState::Paused.can_transition_to(SandboxState::Dormant));

    // TenantScoped non-interference (INV-SEC1).
    let scope_a = TenantScope::new("tenant-a").unwrap();
    let scope_b = TenantScope::new("tenant-b").unwrap();
    let wrapped = TenantScoped::new(scope_a.clone(), 42_u64);
    assert_eq!(wrapped.access(&scope_a), Ok(&42));
    assert!(wrapped.access(&scope_b).is_err());

    // Isolation match never downgrades across all 5x5 class pairs (INV-SEC3).
    let all = [
        IsolationClass::Isolate,
        IsolationClass::Container,
        IsolationClass::UserKernel,
        IsolationClass::MicroVm,
        IsolationClass::DedicatedVm,
    ];
    for &min_c in &all {
        for &cand in &all {
            if let Some(m) = evaluate_isolation_match(
                min_c,
                None,
                IsolationUpgradePolicy::AutoUpgrade,
                &[RuntimeCapability::InvokeHttp],
                &[cand],
                &[RuntimeCapability::InvokeHttp],
            ) {
                assert!(m >= min_c);
                assert!(!(min_c == IsolationClass::Isolate && m == IsolationClass::Container));
            }
        }
    }

    // Unauthenticated principal always denied (INV-SEC1).
    let unauth = PolicyPrincipal {
        authenticated: false,
        role: PolicyRole::Admin,
        bound_tenant: None,
    };
    assert_eq!(
        evaluate_authorization(&unauth, PolicyAction::ClusterAdmin, None),
        AuthDecision::Deny(AuthDenyReason::Unauthenticated)
    );
}
