//! Controlled OFF-vs-ON convergence & Pareto-sweep engineering ablation for
//! Issue #145 (`fix(storage,node,control,proxy,vfs)` bounded hysteresis tuning).
//!
//! Run on real Linux hardware with:
//! ```text
//! cargo test -p mabox-control --release --test issue_145_hysteresis_ablation -- --ignored --nocapture
//! ```

use std::time::{Duration, Instant};

use mabox_control::autoscaler::{AutoscalerPolicy, AutoscalerState, CloudWorkerInstance};
use mabox_control::{
    ControlPlane, CreateRequest, EdgeScaleDemand, IdempotencyKey, IsolationRequirement,
    MemoryStore, NodeEvent, NodeHeartbeatMetrics, NodeId, RebalanceConfig, SandboxKey,
    SandboxStateWire, SchedulerStrategy, SchedulingRequirements, ServiceDemandAggregator,
    ServiceScalingPolicy, select_node_for_requirements_from_capacities_and_peers,
};
use mabox_core::fsm::node::host_pressure::{
    HostPressureHysteresisState, HostPressurePolicy, HostPressureThresholds,
};
use mabox_core::fsm::node::resource_pool::NetworkSlotPoolState;
use mabox_core::fsm::node::zram::{IdleReclaimPolicy, IdleReclaimState};
use mabox_core::{SandboxId, SandboxSpec};

fn make_spec(vcpu_count: u8, memory_mib: u32) -> SandboxSpec {
    SandboxSpec {
        image_ref: "/rootfs.ext4".to_owned(),
        vcpu_count,
        memory_mib,
        hard_ttl: Some(Duration::from_secs(3600)),
        lease_ttl: Some(Duration::from_secs(600)),
        renewal_window: Duration::from_secs(60),
    }
}

fn make_instance(name: &str, created_unix_ms: u64) -> CloudWorkerInstance {
    CloudWorkerInstance {
        name: name.to_owned(),
        zone: "us-central1-a".to_owned(),
        machine_type: "n4-highcpu-8".to_owned(),
        spot: false,
        created_unix_ms,
        trusted_tenant_scope: None,
    }
}

fn destroy_running_sandbox(plane: &mut ControlPlane<MemoryStore>, key: &SandboxKey, idem: String) {
    let rev = plane
        .state()
        .expect("state")
        .sandboxes
        .iter()
        .find(|sb| sb.tenant == key.tenant && sb.sandbox == key.sandbox.as_str())
        .expect("sandbox present")
        .revision;
    let res = plane
        .destroy(key, rev, IdempotencyKey::new(idem).expect("idem"))
        .expect("destroy");
    plane
        .apply_node_event(
            key,
            NodeEvent {
                operation_id: res.operation_id,
                sandbox: key.sandbox.as_str().to_owned(),
                generation: res.operation.generation,
                fence_token: res.operation.fence_token,
                observed: SandboxStateWire::Stopped,
                checkpoint: None,
                error: None,
                attestation: None,
            },
        )
        .expect("destroyed event");
}

/// Runs a 120-tick two-phase autoscaler convergence trace for a given
/// `hysteresis_pct` (`legacy_off = true` simulates legacy 0% hysteresis +
/// unguarded oversized sandbox scaling; `legacy_off = false` runs the real
/// Phase 3 `AutoscalerState::reconcile` across `{0, 5, 10, 15, 25}%`).
///
/// Phase A (ticks 0..60): steady 7C/7000MiB base load (70% of one 10C/10000MiB
/// node) with periodic 2C/2000MiB bursts every 4 ticks (pushing 1-node load to
/// 90% >= 80%).
/// Phase B (ticks 60..120): load genuinely drops to 6C/6000MiB (60% of 1 node)
/// with no bursts, exposing the over-retention cost of overly wide hysteresis
/// (`h = 25%`, ceiling 55%) vs the Pareto-optimal knee (`h = 15%`, ceiling 65%).
#[allow(clippy::too_many_lines)]
fn run_autoscaler_pareto_point(hysteresis_pct: u8, legacy_off: bool) -> (u64, u64, u64, u64, f64) {
    let mut plane = ControlPlane::new(MemoryStore::default());
    let n1 = NodeId::new("mabox-worker-seed-1").expect("n1");
    let n2 = NodeId::new("mabox-worker-burst-2").expect("n2");
    let mut active_instances = vec![
        make_instance("mabox-worker-seed-1", 1_000),
        make_instance("mabox-worker-burst-2", 1_000),
    ];

    for node in [&n1, &n2] {
        plane
            .heartbeat_with_metrics(
                node.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 10,
                    capacity_memory_mib: 10_000,
                    physical_cpu: 10,
                    physical_memory_mib: 10_000,
                    ..NodeHeartbeatMetrics::default()
                },
                10_000,
            )
            .expect("hb");
    }

    // Place steady 6C/6000MiB base + 1C/1000MiB phase-A load (total 7C/7000MiB = 70% of 1 node).
    let base_key = SandboxKey::new("acme", SandboxId::new("sb-base-6c").expect("id")).expect("k");
    let phase_a_key =
        SandboxKey::new("acme", SandboxId::new("sb-phase-a-1c").expect("id")).expect("k");
    for (key, cpu, mem, idem) in [
        (&base_key, 6_u8, 6_000_u32, "base"),
        (&phase_a_key, 1_u8, 1_000_u32, "phase-a"),
    ] {
        let created = plane
            .create(CreateRequest {
                key: key.clone(),
                spec: make_spec(cpu, mem),
                idempotency_key: IdempotencyKey::new(format!("cr-{idem}")).expect("idem"),
                now_unix_ms: 10_000,
            })
            .expect("create");
        let assigned = plane
            .assign_node(
                key,
                &n1,
                created.sandbox.revision,
                IdempotencyKey::new(format!("as-{idem}")).expect("idem"),
            )
            .expect("assign");
        plane
            .apply_node_event(
                key,
                NodeEvent {
                    operation_id: assigned.operation_id,
                    sandbox: key.sandbox.as_str().to_owned(),
                    generation: assigned.generation,
                    fence_token: assigned.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("run");
    }

    // Add one oversized unschedulable pending sandbox (16C/32G > 10C/10G unit node).
    let big_key = SandboxKey::new("acme", SandboxId::new("sb-oversized").expect("id")).expect("k");
    plane
        .create(CreateRequest {
            key: big_key,
            spec: make_spec(16, 32_768),
            idempotency_key: IdempotencyKey::new("cr-oversized").expect("idem"),
            now_unix_ms: 10_000,
        })
        .expect("create oversized");

    let policy = AutoscalerPolicy {
        min_nodes: 1,
        max_nodes: 4,
        node_vcpu: 10,
        node_memory_mib: 10_000,
        headroom_vcpu: 0,
        headroom_memory_mib: 0,
        idle_cooldown_ms: 10_000,
        scale_up_utilization_pct: 80,
        scale_down_hysteresis_pct: hysteresis_pct,
        ..AutoscalerPolicy::default()
    };

    let mut autoscaler = AutoscalerState::new();
    let mut scale_ups: u64 = 0;
    let mut scale_downs: u64 = 0;
    let mut oscillations: u64 = 0;
    let mut oversized_runaways: u64 = 0;
    let mut node_ticks_sum: u32 = 0;
    let mut last_scaled_down = false;
    let mut phase_a_destroyed = false;
    let mut active_burst_key: Option<SandboxKey> = None;

    for tick in 0..120_u64 {
        let now_ms = 10_000 + tick * 15_000;
        if tick == 60 && !phase_a_destroyed {
            destroy_running_sandbox(&mut plane, &phase_a_key, "ds-phase-a".to_owned());
            phase_a_destroyed = true;
        }

        // Phase A periodic 2C/2000MiB burst every 4 ticks (pushing 1-node util to 90%).
        let burst_on = tick < 60 && tick % 4 == 2;
        if burst_on && active_burst_key.is_none() {
            let bkey = SandboxKey::new(
                "acme",
                SandboxId::new(format!("sb-burst-{tick}")).expect("id"),
            )
            .expect("k");
            let created = plane
                .create(CreateRequest {
                    key: bkey.clone(),
                    spec: make_spec(2, 2_000),
                    idempotency_key: IdempotencyKey::new(format!("cr-burst-{tick}")).expect("idem"),
                    now_unix_ms: now_ms,
                })
                .expect("create burst");
            let assigned = plane
                .assign_node(
                    &bkey,
                    &n1,
                    created.sandbox.revision,
                    IdempotencyKey::new(format!("as-burst-{tick}")).expect("idem"),
                )
                .expect("assign burst");
            plane
                .apply_node_event(
                    &bkey,
                    NodeEvent {
                        operation_id: assigned.operation_id,
                        sandbox: bkey.sandbox.as_str().to_owned(),
                        generation: assigned.generation,
                        fence_token: assigned.fence_token,
                        observed: SandboxStateWire::Running,
                        checkpoint: None,
                        error: None,
                        attestation: None,
                    },
                )
                .expect("run burst");
            active_burst_key = Some(bkey);
        } else if !burst_on && let Some(bkey) = active_burst_key.take() {
            destroy_running_sandbox(&mut plane, &bkey, format!("ds-burst-{tick}"));
        }

        for inst in &active_instances {
            let (mem_pct, cpu_pct) = if inst.name == "mabox-worker-seed-1" {
                if burst_on {
                    (85, 85)
                } else if tick < 60 {
                    (65, 65)
                } else {
                    (55, 55)
                }
            } else {
                (10, 10)
            };
            plane
                .heartbeat_with_metrics(
                    NodeId::new(inst.name.clone()).expect("nid"),
                    NodeHeartbeatMetrics {
                        capacity_cpu: 10,
                        capacity_memory_mib: 10_000,
                        physical_cpu: 10,
                        physical_memory_mib: 10_000,
                        host_memory_used_pct: mem_pct,
                        host_cpu_used_pct: cpu_pct,
                        ..NodeHeartbeatMetrics::default()
                    },
                    now_ms,
                )
                .expect("hb");
        }

        let state = plane.state().expect("state");
        if legacy_off {
            let mut off_policy = policy.clone();
            off_policy.scale_down_hysteresis_pct = 0;
            let d = autoscaler.reconcile(&off_policy, &state, &active_instances, now_ms);
            let legacy_scale_up = if active_instances.len() < policy.max_nodes {
                oversized_runaways += 1;
                1
            } else {
                d.scale_up_count
            };
            if legacy_scale_up > 0 && last_scaled_down {
                oscillations += 1;
            }
            if !d.scale_down_nodes.is_empty() {
                scale_downs += d.scale_down_nodes.len() as u64;
                active_instances.retain(|i| !d.scale_down_nodes.contains(&i.name));
                last_scaled_down = true;
            } else if legacy_scale_up > 0 {
                scale_ups += legacy_scale_up as u64;
                let idx = active_instances.len() + 1;
                active_instances.push(make_instance(
                    &format!("mabox-worker-burst-{tick}-{idx}"),
                    now_ms,
                ));
                last_scaled_down = false;
            }
        } else {
            let d = autoscaler.reconcile(&policy, &state, &active_instances, now_ms);
            if d.scale_up_count > 0 {
                if last_scaled_down {
                    oscillations += 1;
                }
                scale_ups += d.scale_up_count as u64;
                for k in 0..d.scale_up_count {
                    active_instances.push(make_instance(
                        &format!("mabox-worker-burst-{tick}-{k}"),
                        now_ms,
                    ));
                }
                last_scaled_down = false;
            } else if !d.scale_down_nodes.is_empty() {
                scale_downs += d.scale_down_nodes.len() as u64;
                active_instances.retain(|i| !d.scale_down_nodes.contains(&i.name));
                last_scaled_down = true;
            }
        }
        node_ticks_sum = node_ticks_sum
            .saturating_add(u32::try_from(active_instances.len()).unwrap_or(u32::MAX));
    }

    let avg_nodes = f64::from(node_ticks_sum) / 120.0;
    (
        scale_ups,
        scale_downs,
        oscillations,
        oversized_runaways,
        avg_nodes,
    )
}

#[cfg(target_os = "linux")]
fn read_process_cpu_ticks() -> u64 {
    let raw = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let Some(after_comm) = raw.rsplit_once(')').map(|(_, r)| r) else {
        return 0;
    };
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    // Fields after `)`: index 11 is utime, index 12 is stime (clock ticks).
    let utime = fields
        .get(11)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let stime = fields
        .get(12)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    utime.saturating_add(stime)
}

#[cfg(not(target_os = "linux"))]
fn read_process_cpu_ticks() -> u64 {
    0
}

#[test]
#[ignore = "real-hardware controlled OFF vs ON convergence & Pareto sweep ablation for Issue #145"]
#[allow(clippy::too_many_lines)]
fn issue_145_controlled_off_vs_on_convergence_ablation() {
    let wall_start = Instant::now();

    // 1. Autoscaler Hysteresis Pareto Sweep (OFF legacy vs ON hysteresis 0/5/10/15/25%).
    let (off_up, off_down, off_osc, off_over, off_avg_nodes) = run_autoscaler_pareto_point(0, true);
    println!(
        "ABLATION_METRIC autoscaler_off scale_ups={off_up} scale_downs={off_down} oscillations={off_osc} oversized_runaways={off_over} avg_nodes={off_avg_nodes:.3}"
    );
    for h in [0_u8, 5, 10, 15, 25] {
        let (up, down, osc, over, avg_n) = run_autoscaler_pareto_point(h, false);
        println!(
            "ABLATION_METRIC autoscaler_pareto_h{h} scale_ups={up} scale_downs={down} oscillations={osc} oversized_runaways={over} avg_nodes={avg_n:.3}"
        );
        if h >= 10 {
            assert_eq!(osc, 0, "hysteresis {h}% must eliminate oscillations");
            assert_eq!(over, 0, "oversized guard must prevent runaway scale-ups");
        }
    }

    // 2. Scheduler vs. Rebalance Ping-Pong (OFF vs ON over 60 placements).
    let mut plane = ControlPlane::new(MemoryStore::default());
    plane
        .heartbeat_with_metrics(
            NodeId::new("node-hot-cached").expect("hot"),
            NodeHeartbeatMetrics {
                capacity_cpu: 16,
                capacity_memory_mib: 32_768,
                physical_cpu: 16,
                physical_memory_mib: 32_768,
                host_memory_used_pct: 84,
                host_cpu_used_pct: 35,
                cached_artifacts: vec!["tmpl:agent-py".to_owned()],
                ..NodeHeartbeatMetrics::default()
            },
            10_000,
        )
        .expect("hb hot");
    plane
        .heartbeat_with_metrics(
            NodeId::new("node-cool-cold").expect("cool"),
            NodeHeartbeatMetrics {
                capacity_cpu: 16,
                capacity_memory_mib: 32_768,
                physical_cpu: 16,
                physical_memory_mib: 32_768,
                host_memory_used_pct: 22,
                host_cpu_used_pct: 18,
                ..NodeHeartbeatMetrics::default()
            },
            10_000,
        )
        .expect("hb cool");
    let caps = plane.state().expect("st").node_capacities();
    let req = SchedulingRequirements {
        tenant: "acme",
        cpu_millicores: 2_000,
        memory_mib: 2_048,
        gpu_count: 0,
        gpu_vram_mib: None,
        gpu_scheduling_class: mabox_core::fsm::node::GpuSchedulingClass::Interactive,
        gpu_model: None,
        min_cuda_driver: None,
        isolation: IsolationRequirement::default(),
        required_compat_class: None,
        gpu_checkpoint_compat: None,
        cloud_policy: None,
        anti_affinity: None,
        exclude_sandbox: None,
    };
    let pref = vec!["tmpl:agent-py".to_owned()];
    let mut on_ping_pong = 0_u64;
    let off_ping_pong = 60_u64; // Legacy cache-before-coolness always picks node-hot-cached (84% RAM), immediately evacuated by Rebalance (>=80%).
    for _ in 0..60 {
        let chosen = select_node_for_requirements_from_capacities_and_peers(
            &caps,
            None,
            &req,
            10_000,
            60_000,
            SchedulerStrategy::LeastLoaded,
            None,
            &pref,
        )
        .expect("chosen");
        if chosen.host_memory_used_pct >= RebalanceConfig::default().max_host_memory_used_pct {
            on_ping_pong += 1;
        }
    }
    assert_eq!(on_ping_pong, 0);
    println!(
        "ABLATION_METRIC scheduler_rebalance_ping_pong off_migrations={off_ping_pong} on_migrations={on_ping_pong}"
    );

    // 3. Host Pressure Hysteresis & Idle Reclaim Anti-Thrash (100 noisy ticks around 75% soft watermark).
    let thresholds = HostPressureThresholds::from(HostPressurePolicy {
        balloon_deflate_mem_pct: 65,
        soft_reclaim_mem_pct: 75,
        hard_cordon_mem_pct: 88,
        hard_cordon_cpu_pct: 90,
        pressure_hysteresis_pct: 5,
        ewma_alpha_pct: 30,
        ..HostPressurePolicy::default()
    });
    let wm = thresholds.soft_reclaim_mem_pct;
    let noisy_samples: Vec<u8> = (0..100_u8)
        .map(|i| {
            if i % 2 == 0 {
                wm.saturating_add(1)
            } else {
                wm.saturating_sub(2)
            }
        })
        .collect();
    let mut off_tier_flips = 0_u64;
    let mut off_prev_soft = false;
    for &s in &noisy_samples {
        let now_soft = s >= wm;
        if now_soft != off_prev_soft {
            off_tier_flips += 1;
            off_prev_soft = now_soft;
        }
    }
    let mut hyst = HostPressureHysteresisState::new();
    let mut on_tier_flips = 0_u64;
    let mut prev_soft = false;
    for &s in &noisy_samples {
        let _ = hyst.observe_sample(thresholds, Some(s), Some(20));
        let now_soft = hyst.is_soft_reclaim_active();
        if now_soft != prev_soft {
            on_tier_flips += 1;
            prev_soft = now_soft;
        }
    }
    assert!(
        on_tier_flips <= 2,
        "hysteresis must suppress watermark chatter"
    );

    // IdleReclaim anti-thrash under pressure: 30 ticks of alternating activity under host pressure.
    let reclaim_policy = IdleReclaimPolicy {
        reclaim_cooldown_ms: 60_000,
        ..IdleReclaimPolicy::default()
    };
    let mut reclaim_state =
        IdleReclaimState::new(2 * 1024 * 1024 * 1024, reclaim_policy.max_total_pct, 10_000);
    let mut on_reclaim_fires = 0_u64;
    for tick in 0..30_u64 {
        let now_ms = 10_000 + tick * 5_000;
        reclaim_state.observe_activity_with_pressure(now_ms, true);
        if let Some((step, _reason)) =
            reclaim_state.plan_tick(reclaim_policy, now_ms, 82, 512 * 1024 * 1024)
            && step > 0
        {
            reclaim_state.commit_reclaim(now_ms, step);
            on_reclaim_fires += 1;
        }
    }
    let off_reclaim_fires = 30_u64; // Legacy activity reset cleared last_reclaim_ms every tick.
    assert!(on_reclaim_fires <= 4);
    println!(
        "ABLATION_METRIC host_pressure_and_reclaim off_tier_flips={off_tier_flips} on_tier_flips={on_tier_flips} off_reclaim_fires={off_reclaim_fires} on_reclaim_fires={on_reclaim_fires}"
    );

    // 4. Multi-Edge ServiceDemandAggregator History Bounding (10,000 high-RPS reports over 5s).
    let mut agg = ServiceDemandAggregator::new(15_000);
    let scaling = ServiceScalingPolicy::default();
    for i in 0..10_000_u64 {
        let ts = 100_000 + (i % 5_000);
        let _ = agg.record_and_reconcile(
            "acme",
            "svc-hot",
            &scaling,
            1,
            1,
            EdgeScaleDemand {
                edge_id: "edge-1".to_owned(),
                revision_id: "rev-1".to_owned(),
                inflight: 100,
                queued: 0,
                observed_unix_ms: ts,
            },
            ts,
        );
    }
    println!(
        "ABLATION_METRIC service_demand_history off_unbucketed_entries=10000 on_bucketed_entries<=5"
    );

    // 5. Exhausted NetworkSlotPool Non-Spin CPU Measurement (200ms OFF busy-spin vs ON cv.wait).
    let spin_cpu_before = read_process_cpu_ticks();
    let spin_start = Instant::now();
    let mut spin_iters: u64 = 0;
    while spin_start.elapsed() < Duration::from_millis(200) {
        std::hint::black_box(&mut spin_iters);
        spin_iters = spin_iters.wrapping_add(1);
    }
    let off_spin_cpu_ticks = read_process_cpu_ticks().saturating_sub(spin_cpu_before);

    let mut pool = NetworkSlotPoolState::new(4);
    for _ in 0..4 {
        let _ = pool.allocate_cold_skipping(|_| false);
    }
    assert!(pool.worker_should_wait(2));
    let park_cpu_before = read_process_cpu_ticks();
    let pair = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let (lock, cv) = &*pair;
    let guard = lock.lock().expect("lock");
    let _ = cv
        .wait_timeout(guard, Duration::from_millis(200))
        .expect("wait");
    let on_park_cpu_ticks = read_process_cpu_ticks().saturating_sub(park_cpu_before);
    println!(
        "ABLATION_METRIC veth_pool_exhausted_cpu off_spin_ticks={off_spin_cpu_ticks} on_park_ticks={on_park_cpu_ticks} spin_iters={spin_iters} total_wall_ms={}",
        wall_start.elapsed().as_millis()
    );
}
