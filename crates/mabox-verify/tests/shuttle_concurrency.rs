//! Slot 5a: AWS `Shuttle` Randomized Concurrency Schedule Exploration.
//!
//! Explores hundreds of adversarial thread interleavings over:
//! 1. Concurrent monotonic fence CAS updates (`INV-S1`, `INV-S7`)
//! 2. Concurrent guest VFS bridge FUSE requests + quiesce + disconnect watchdog (`INV-S7`, `INV-L4`)
//! 3. Concurrent reverse-tunnel stream open/cancel/close + replica drain (`INV-S8`, `INV-L3`)
//!
//! Proves zero data races, zero deadlocks, zero concurrency-cap overshoots,
//! and zero leaked streams across randomized weak-scheduling interleavings.

use std::sync::Arc;

use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::checkpoint::{
    InFlightFetchEffect, InFlightFetchEvent, InFlightFetchFsm, InFlightFetchPhase, UploadQueueState,
};
use mabox_core::fsm::guest_vfs::{
    GuestVfsBridgeEvent, GuestVfsBridgeFsm, GuestVfsBridgeState, GuestVfsFenceDecision,
    evaluate_guest_vfs_fence,
};
use mabox_core::fsm::node::{
    CompletedOpCacheState, InstanceFencePlan, InstancePausePlan, InstanceResumePlan,
    NetworkSlotPoolState, RuntimeInstancePhase, TapSlotSecurityPhase, VzReserveDecision,
    VzSlotTableState,
};
use mabox_core::fsm::persistence::{
    CommitWaiterEffect, CommitWaiterEvent, CommitWaiterFsm, CommitWaiterPhase,
};
use mabox_core::fsm::service::{KeepAlivePoolKey, TenantKeepAlivePoolState, TokenBucketState};
use mabox_core::fsm::tunnel::{
    DrainBarrierEffect, DrainBarrierEvent, DrainBarrierFsm, DrainBarrierState, MuxStreamFlowState,
    TunnelReplicaEvent, TunnelReplicaFsm, TunnelReplicaState,
};
use mabox_core::fsm::vfs::{
    PureVfsDiffKind, TenantChunkLruState, VfsStagingState, WriteHandleFinalizeAction,
    WriteHandlePhase,
};
use shuttle::sync::{Condvar, Mutex};
use shuttle::thread;

#[test]
fn shuttle_concurrent_fence_updates_are_strictly_monotonic() {
    shuttle::check_random(
        || {
            let fence = Arc::new(Mutex::new((1_u64, 1_u64)));
            let mut handles = Vec::new();
            for tid in 0..4_u64 {
                let fence = Arc::clone(&fence);
                handles.push(thread::spawn(move || {
                    for step in 0..3_u64 {
                        let incoming_gen = 1 + ((tid + step) % 3);
                        let incoming_tok = 1 + tid + step;
                        let mut guard = fence.lock().unwrap();
                        let prev = *guard;
                        let dec =
                            evaluate_guest_vfs_fence(prev.0, prev.1, incoming_gen, incoming_tok);
                        if dec == GuestVfsFenceDecision::Accept {
                            assert!(incoming_gen >= prev.0);
                            assert!(incoming_tok >= prev.1);
                            *guard = (incoming_gen, incoming_tok);
                        } else {
                            assert!(incoming_gen < prev.0 || incoming_tok < prev.1);
                        }
                    }
                }));
            }
            for h in handles {
                h.join().unwrap();
            }
            let final_fence = *fence.lock().unwrap();
            assert!(final_fence.0 >= 1 && final_fence.1 >= 1);
        },
        200,
    );
}

#[test]
fn shuttle_concurrent_guest_vfs_bridge_preserves_invariants_under_quiesce_and_disconnect() {
    shuttle::check_random(
        || {
            let mut init = GuestVfsBridgeState::new(3);
            init = GuestVfsBridgeFsm::step(
                &init,
                &GuestVfsBridgeEvent::HostConnect {
                    generation: 1,
                    fence_token: 1,
                },
            )
            .unwrap()
            .state;
            init =
                GuestVfsBridgeFsm::step(&init, &GuestVfsBridgeEvent::MountAttach { mount_id: 1 })
                    .unwrap()
                    .state;
            let state = Arc::new(Mutex::new(init));

            // Thread 1 & 2: Guest FUSE request threads (begin + complete).
            let s1 = Arc::clone(&state);
            let t_req1 = thread::spawn(move || {
                for _ in 0..2 {
                    let started = {
                        let mut st = s1.lock().unwrap();
                        let ok =
                            GuestVfsBridgeFsm::step(&st, &GuestVfsBridgeEvent::BeginFuseRequest);
                        if let Ok(out) = ok {
                            *st = out.state;
                            GuestVfsBridgeFsm::check_invariants(&st).unwrap();
                            true
                        } else {
                            false
                        }
                    };
                    if started {
                        let mut st = s1.lock().unwrap();
                        if let Ok(out) =
                            GuestVfsBridgeFsm::step(&st, &GuestVfsBridgeEvent::CompleteFuseRequest)
                        {
                            *st = out.state;
                        }
                        GuestVfsBridgeFsm::check_invariants(&st).unwrap();
                    }
                }
            });

            // Thread 3: Host quiesce / disconnect / watchdog / restore.
            let s2 = Arc::clone(&state);
            let t_host = thread::spawn(move || {
                for step_idx in 0..5 {
                    let mut st = s2.lock().unwrap();
                    let ev = match step_idx {
                        0 => GuestVfsBridgeEvent::QuiesceReq { fence_token: 2 },
                        1 => GuestVfsBridgeEvent::QuiesceDrainDeadlineExpired,
                        2 => GuestVfsBridgeEvent::HostDisconnect,
                        3 => GuestVfsBridgeEvent::WatchdogExpired {
                            expected_epoch: st.disconnect_epoch,
                        },
                        _ => GuestVfsBridgeEvent::ResumeAfterRestore {
                            generation: 2,
                            fence_token: 3,
                        },
                    };
                    if let Ok(out) = GuestVfsBridgeFsm::step(&st, &ev) {
                        *st = out.state;
                    }
                    GuestVfsBridgeFsm::check_invariants(&st).unwrap();
                }
            });

            t_req1.join().unwrap();
            t_host.join().unwrap();

            let final_st = state.lock().unwrap();
            GuestVfsBridgeFsm::check_invariants(&final_st).unwrap();
        },
        200,
    );
}

#[test]
fn shuttle_concurrent_tunnel_open_cancel_and_drain_never_overshoots_or_leaks() {
    shuttle::check_random(
        || {
            let state = Arc::new(Mutex::new(TunnelReplicaState::new(2, 7)));
            let mut handles = Vec::new();

            // 3 concurrent stream callers competing for hard_concurrency = 2.
            for sid in 1..=3_u32 {
                let st = Arc::clone(&state);
                handles.push(thread::spawn(move || {
                    let opened = {
                        let mut guard = st.lock().unwrap();
                        if let Ok(out) = TunnelReplicaFsm::step(
                            &guard,
                            &TunnelReplicaEvent::BeginOpen {
                                stream_id: sid,
                                guest_port: 8080,
                                is_browser_preview: true,
                                fence: 7,
                            },
                        ) {
                            *guard = out.state;
                            TunnelReplicaFsm::check_invariants(&guard).unwrap();
                            true
                        } else {
                            false
                        }
                    };
                    if opened {
                        // Even streams cancel mid-open; odd streams ack and close cleanly.
                        let mut guard = st.lock().unwrap();
                        if sid % 2 == 0 {
                            let out = TunnelReplicaFsm::step(
                                &guard,
                                &TunnelReplicaEvent::CancelOpen { stream_id: sid },
                            )
                            .expect("pending stream cancel must succeed");
                            *guard = out.state;
                        } else {
                            let ack = TunnelReplicaFsm::step(
                                &guard,
                                &TunnelReplicaEvent::AckOpen { stream_id: sid },
                            )
                            .expect("pending stream ack must succeed");
                            *guard = ack.state;
                            TunnelReplicaFsm::check_invariants(&guard).unwrap();
                            let closed = TunnelReplicaFsm::step(
                                &guard,
                                &TunnelReplicaEvent::CloseStream { stream_id: sid },
                            )
                            .expect("active stream close must succeed");
                            *guard = closed.state;
                        }
                        TunnelReplicaFsm::check_invariants(&guard).unwrap();
                    }
                }));
            }

            // Concurrent replica drain thread.
            let st_drain = Arc::clone(&state);
            handles.push(thread::spawn(move || {
                let mut guard = st_drain.lock().unwrap();
                if let Ok(out) = TunnelReplicaFsm::step(&guard, &TunnelReplicaEvent::BeginDrain) {
                    *guard = out.state;
                    TunnelReplicaFsm::check_invariants(&guard).unwrap();
                }
            }));

            for h in handles {
                h.join().unwrap();
            }

            // Once all streams closed and drain began, FinishDrain MUST succeed cleanly with 0 leaks.
            let mut guard = state.lock().unwrap();
            let finished = TunnelReplicaFsm::step(&guard, &TunnelReplicaEvent::FinishDrain)
                .expect("after all streams close, FinishDrain must converge");
            *guard = finished.state;
            TunnelReplicaFsm::check_invariants(&guard).unwrap();
            assert_eq!(guard.in_flight_count(), 0);
        },
        200,
    );
}

#[test]
fn shuttle_concurrent_vz_slot_coordinator_preserves_cap_and_atomic_eviction_transfer() {
    shuttle::check_random(
        || {
            let table = Arc::new(Mutex::new(VzSlotTableState::<u8>::new(2)));
            let mut handles = Vec::new();
            for sb_id in 1..=4_u8 {
                let tbl = Arc::clone(&table);
                handles.push(thread::spawn(move || {
                    let decision = {
                        let mut guard = tbl.lock().unwrap();
                        let d = guard.reserve_step(sb_id);
                        guard.check_invariants().unwrap();
                        d
                    };
                    match decision {
                        VzReserveDecision::AllocatedFreeSlot
                        | VzReserveDecision::ReusedExisting => {
                            let mut guard = tbl.lock().unwrap();
                            guard.commit_slot(sb_id, false);
                            guard.check_invariants().unwrap();
                            if guard.acquire_exec(&sb_id).is_ok() {
                                guard.check_invariants().unwrap();
                                drop(guard);
                                let mut guard2 = tbl.lock().unwrap();
                                let _ = guard2.release_exec(&sb_id);
                                guard2.check_invariants().unwrap();
                            }
                        }
                        VzReserveDecision::EvictVictim(victim) => {
                            // Simulates I/O freeze/save/stop outside the lock, followed by
                            // atomic `finish_eviction_and_reserve` under one mutex (Bug #3 fix).
                            let claimed = {
                                let mut guard = tbl.lock().unwrap();
                                let ok = guard.finish_eviction_and_reserve(&victim, sb_id);
                                guard.check_invariants().unwrap();
                                ok
                            };
                            if claimed {
                                let mut guard = tbl.lock().unwrap();
                                guard.commit_slot(sb_id, true);
                                guard.check_invariants().unwrap();
                            }
                        }
                        VzReserveDecision::AllSlotsBusy => {}
                    }
                }));
            }
            for h in handles {
                h.join().unwrap();
            }
            let guard = table.lock().unwrap();
            guard.check_invariants().unwrap();
            assert!(guard.active.len() <= 2);
        },
        200,
    );
}

#[test]
fn shuttle_concurrent_vfs_lru_and_completed_op_cache_preserve_bijection() {
    shuttle::check_random(
        || {
            let lru = Arc::new(Mutex::new(TenantChunkLruState::<u8>::new(12)));
            let ops = Arc::new(Mutex::new(CompletedOpCacheState::<u8>::new(3)));
            let mut handles = Vec::new();
            for tid in 1..=4_u8 {
                let lru = Arc::clone(&lru);
                let ops = Arc::clone(&ops);
                handles.push(thread::spawn(move || {
                    for round in 0..3_u8 {
                        let key = 1 + ((tid + round) % 4);
                        {
                            let mut g = lru.lock().unwrap();
                            let _ = g.put(key, 5);
                            g.check_invariants().unwrap();
                            let _ = g.touch(&key);
                            g.check_invariants().unwrap();
                            if round == 2 {
                                let _ = g.remove(&key);
                                g.check_invariants().unwrap();
                            }
                        }
                        {
                            let mut o = ops.lock().unwrap();
                            let _ = o.insert(tid * 10 + round);
                            o.check_invariants().unwrap();
                        }
                    }
                }));
            }
            for h in handles {
                h.join().unwrap();
            }
            lru.lock().unwrap().check_invariants().unwrap();
            ops.lock().unwrap().check_invariants().unwrap();
        },
        200,
    );
}

#[test]
fn shuttle_concurrent_upload_queue_conserves_bytes_across_duplicates_and_shutdown() {
    shuttle::check_random(
        || {
            let mut init = UploadQueueState::<u8>::new(12, 4);
            init.set_workers_alive(true);
            let queue = Arc::new(Mutex::new(init));
            let mut handles = Vec::new();

            // 3 concurrent producers admitting reservations and enqueueing colliding keys
            // (verifies Bug #4 reservation leaks are impossible under any interleaving).
            for pid in 1..=3_u8 {
                let q = Arc::clone(&queue);
                handles.push(thread::spawn(move || {
                    let key = 1 + (pid % 2);
                    {
                        let mut g = q.lock().unwrap();
                        let _ = g.admit(100, 4, 50);
                        g.check_invariants().unwrap();
                    }
                    let mut g = q.lock().unwrap();
                    let _ = g.enqueue(110, key, 4);
                    g.check_invariants().unwrap();
                }));
            }

            // 1 background worker claiming and completing queued uploads.
            let q_worker = Arc::clone(&queue);
            handles.push(thread::spawn(move || {
                for _ in 0..3 {
                    let claimed = {
                        let mut g = q_worker.lock().unwrap();
                        let c = g.claim_next();
                        g.check_invariants().unwrap();
                        c
                    };
                    if let Some(key) = claimed {
                        let mut g = q_worker.lock().unwrap();
                        let _ = g.complete(&key, true, None);
                        g.check_invariants().unwrap();
                    }
                }
            }));

            // 1 concurrent shutdown thread.
            let q_shut = Arc::clone(&queue);
            handles.push(thread::spawn(move || {
                let mut g = q_shut.lock().unwrap();
                g.request_shutdown();
                g.check_invariants().unwrap();
            }));

            for h in handles {
                h.join().unwrap();
            }
            let mut g = queue.lock().unwrap();
            g.prune_expired_reservations(200);
            g.check_invariants().unwrap();
            assert_eq!(g.reserved_bytes, 0);
        },
        200,
    );
}

#[test]
fn shuttle_concurrent_network_slot_pool_and_tap_security_prevent_double_alloc_and_residue() {
    shuttle::check_random(
        || {
            let pool = Arc::new(Mutex::new(NetworkSlotPoolState::new(2)));
            let mut handles = Vec::new();

            // 2 concurrent acquire/fence/release workers + 1 recycle worker + 1 reattach racer
            // (verifies Bug #16 mid-recycle double-alloc and cross-tenant firewall residue are impossible).
            for tid in 0..2_u8 {
                let p = Arc::clone(&pool);
                handles.push(thread::spawn(move || {
                    let acquired = {
                        let mut g = p.lock().unwrap();
                        let slot = g
                            .pop_ready_for_use()
                            .or_else(|| g.allocate_cold_skipping(|_| false));
                        g.check_invariants().unwrap();
                        slot
                    };
                    if let Some(slot) = acquired {
                        let mut sec = TapSlotSecurityPhase::CleanReady;
                        assert!(sec.begin_acquire());
                        if tid == 0 {
                            sec.mark_custom_firewall();
                            sec.mark_fenced(false);
                        }
                        sec.release_for_sanitize();
                        // Failed firewall reset MUST destroy rather than re-enter CleanReady.
                        if tid == 0 {
                            sec.complete_firewall_reset(false);
                            sec.complete_unfence(true);
                            assert!(!sec.finish_sanitize(true, true));
                            assert!(!sec.is_clean_ready());
                        }
                        let mut g = p.lock().unwrap();
                        let _ = g.release_to_recycle(slot, true);
                        g.check_invariants().unwrap();
                    }
                }));
            }

            let p_rec = Arc::clone(&pool);
            handles.push(thread::spawn(move || {
                for _ in 0..2 {
                    let slot = {
                        let mut g = p_rec.lock().unwrap();
                        let s = g.begin_recycle();
                        g.check_invariants().unwrap();
                        s
                    };
                    if let Some(s) = slot {
                        // Mid-recycle: slot MUST remain in active_slot_ids so no cold alloc steals it.
                        {
                            let g = p_rec.lock().unwrap();
                            assert!(g.active_slot_ids().contains(&s));
                        }
                        let mut g = p_rec.lock().unwrap();
                        let _ = g.finish_recycle(s, true, true);
                        g.check_invariants().unwrap();
                    }
                }
            }));

            let p_reattach = Arc::clone(&pool);
            handles.push(thread::spawn(move || {
                let mut g = p_reattach.lock().unwrap();
                let _ = g.reserve_reattached(1);
                g.check_invariants().unwrap();
            }));

            for h in handles {
                h.join().unwrap();
            }
            pool.lock().unwrap().check_invariants().unwrap();
        },
        200,
    );
}

#[test]
fn shuttle_concurrent_vfs_staging_rename_flush_and_write_handle_preserve_quotas() {
    shuttle::check_random(
        || {
            let staging = Arc::new(Mutex::new(VfsStagingState::<u8, u8>::new(12, 2)));
            let handle_phase = Arc::new(Mutex::new(WriteHandlePhase::Open));
            let mut handles = Vec::new();

            // Writer thread: charges open handle bytes, checks phase, commits or aborts.
            let s1 = Arc::clone(&staging);
            let hp1 = Arc::clone(&handle_phase);
            handles.push(thread::spawn(move || {
                let charged = {
                    let mut st = s1.lock().unwrap();
                    let ok = st.charge_open_handle_bytes(6).is_ok();
                    st.check_invariants().unwrap();
                    ok
                };
                if charged {
                    let mut st = s1.lock().unwrap();
                    let mut ph = hp1.lock().unwrap();
                    match ph.begin_finalize(false) {
                        WriteHandleFinalizeAction::Commit => {
                            if st
                                .commit_write_handle(
                                    1,
                                    PureVfsDiffKind::Create,
                                    10,
                                    6,
                                    6,
                                    None,
                                    true,
                                    100,
                                )
                                .is_err()
                            {
                                st.release_open_handle_bytes(6);
                            }
                        }
                        WriteHandleFinalizeAction::AbortFailed
                        | WriteHandleFinalizeAction::AbortStaleFence => {
                            st.release_open_handle_bytes(6);
                        }
                        WriteHandleFinalizeAction::AlreadyFinalizedNoOp => {}
                    }
                    st.check_invariants().unwrap();
                }
            }));

            // Concurrent rename + unlink + flush-ack thread (Bug #7 quota/TOCTOU check).
            let s2 = Arc::clone(&staging);
            let hp2 = Arc::clone(&handle_phase);
            handles.push(thread::spawn(move || {
                {
                    let mut ph = hp2.lock().unwrap();
                    ph.mark_failed();
                }
                let mut st = s2.lock().unwrap();
                let _ = st.stage_rename_staged_source(&1, 2, false, None);
                st.check_invariants().unwrap();
                let seq = st.next_mutation_seq.saturating_sub(1);
                let _ = st.ack_flushed_entry(&2, seq);
                st.check_invariants().unwrap();
                let _ = st.rollback_all();
                st.check_invariants().unwrap();
            }));

            for h in handles {
                h.join().unwrap();
            }
            let st = staging.lock().unwrap();
            st.check_invariants().unwrap();
            assert!(st.used_staging_bytes() <= st.max_staging_bytes);
            assert!(st.staged.len() <= 2);
        },
        200,
    );
}

#[test]
fn shuttle_concurrent_runtime_instance_lifecycle_preserves_quarantine_and_fence_consistency() {
    shuttle::check_random(
        || {
            // Mirrors per-sandbox serialized `&mut self` runtime control across
            // concurrent command threads (`fence_egress`, `pause`, `resume`).
            let state = Arc::new(Mutex::new((RuntimeInstancePhase::RunningOpen, false)));
            let mut handles = Vec::new();

            // Thread 1: Explicit security quarantine (`fence_egress`) with transient
            // host failure on attempt 0 followed by retry on attempt 1 (Bug #20).
            let s1 = Arc::clone(&state);
            handles.push(thread::spawn(move || {
                for attempt in 0..2 {
                    let mut g = s1.lock().unwrap();
                    if matches!(g.0.plan_fence(), Ok(InstanceFencePlan::ApplyFence)) && attempt == 1
                    {
                        g.1 = true;
                        g.0.commit_quarantine_fence().unwrap();
                    }
                    assert!(!g.0.is_egress_fenced() || g.1);
                }
            }));

            // Thread 2: `pause()` whose runtime call fails on round 0 and succeeds on round 1
            // (verifies Bug #24: never drops explicit quarantine on failed pause; rolls back
            // only temporary pause fence when started from RunningOpen).
            let s2 = Arc::clone(&state);
            handles.push(thread::spawn(move || {
                for round in 0..2 {
                    let mut g = s2.lock().unwrap();
                    if let Ok(plan) = g.0.plan_pause()
                        && plan != InstancePausePlan::AlreadyPausedNoOp
                    {
                        if plan.should_fence_before_pause() {
                            g.1 = true;
                        }
                        if round == 0 {
                            if plan.rollback_unfence_on_failure() {
                                g.1 = false;
                            }
                        } else {
                            g.0.commit_paused().unwrap();
                        }
                    }
                    assert!(!g.0.is_egress_fenced() || g.1);
                    assert!(!g.0.is_paused() || g.0.is_egress_fenced());
                }
            }));

            // Thread 3: `resume()` with transient host unfence failure on round 0
            // (verifies Bug #21: transitions to RunningQuarantined when unfence fails,
            // and never lifts explicit quarantine on AlreadyRunningNoOp).
            let s3 = Arc::clone(&state);
            handles.push(thread::spawn(move || {
                for round in 0..2 {
                    let mut g = s3.lock().unwrap();
                    if matches!(g.0.plan_resume(), Ok(InstanceResumePlan::ResumeThenUnfence)) {
                        let unfence_ok = round == 1;
                        if unfence_ok {
                            g.1 = false;
                        }
                        g.0.commit_resumed(unfence_ok).unwrap();
                    }
                    assert!(!g.0.is_egress_fenced() || g.1);
                    assert!(!g.0.is_paused() || g.0.is_egress_fenced());
                }
            }));

            for h in handles {
                h.join().unwrap();
            }

            let final_g = *state.lock().unwrap();
            assert_eq!(
                final_g.0.is_egress_fenced(),
                final_g.1,
                "lifecycle phase and host kernel fence MUST remain bit-exact synchronized"
            );
            assert!(!final_g.0.is_paused() || final_g.0.is_egress_fenced());
        },
        200,
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn shuttle_concurrent_single_flight_chunk_load_never_orphans_or_amplifies_failures() {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum SlotState {
        Pending,
        Ready(u8),
        Failed,
    }

    struct FlightSlot {
        state: Mutex<SlotState>,
        ready: Condvar,
    }

    shuttle::check_random(
        || {
            // Mirrors `mabox-ublk::SharedPageCache::get_or_load_chunk` driven by
            // `InFlightFetchFsm`: 4 concurrent threads fault on chunk 0 across
            // both failing and succeeding leaders (Bug #27 concurrency check).
            let in_flight: Arc<Mutex<std::collections::HashMap<u64, Arc<FlightSlot>>>> =
                Arc::new(Mutex::new(std::collections::HashMap::new()));
            let backend_calls = Arc::new(Mutex::new(0_usize));
            let mut handles = Vec::new();

            for tid in 0..4_u8 {
                let in_flight = Arc::clone(&in_flight);
                let backend_calls = Arc::clone(&backend_calls);
                handles.push(thread::spawn(move || {
                    let (slot, is_leader) = {
                        let mut map = in_flight.lock().unwrap();
                        if let Some(existing) = map.get(&0) {
                            (Arc::clone(existing), false)
                        } else {
                            let created = Arc::new(FlightSlot {
                                state: Mutex::new(SlotState::Pending),
                                ready: Condvar::new(),
                            });
                            map.insert(0, Arc::clone(&created));
                            (created, true)
                        }
                    };

                    if !is_leader {
                        let mut st = slot.state.lock().unwrap();
                        while *st == SlotState::Pending {
                            st = slot.ready.wait(st).unwrap();
                        }
                        let outcome = *st;
                        drop(st);
                        // Invariant (Bug #27): settled slot MUST already be removed
                        // from `in_flight` BEFORE waking followers.
                        let still_same_slot = in_flight
                            .lock()
                            .unwrap()
                            .get(&0)
                            .is_some_and(|cur| Arc::ptr_eq(cur, &slot));
                        assert!(
                            !still_same_slot,
                            "settled single-flight slot must be removed before notifying followers"
                        );
                        assert_ne!(outcome, SlotState::Pending);
                        return;
                    }

                    // Leader executes storage read; even tids fail, odd tids succeed.
                    let mut phase = InFlightFetchPhase::Pending;
                    let mut calls = backend_calls.lock().unwrap();
                    *calls += 1;
                    drop(calls);

                    let mut value = None;
                    if tid % 2 == 1 {
                        let (next, _) =
                            InFlightFetchFsm::transition(phase, InFlightFetchEvent::SetReady);
                        phase = next;
                        value = Some(42_u8);
                    }

                    // Drop-guard settlement driven by `InFlightFetchFsm`.
                    let (final_phase, effect) =
                        InFlightFetchFsm::transition(phase, InFlightFetchEvent::DropLeader);
                    let terminal = match effect.expect("pending/ready leader must emit effect") {
                        InFlightFetchEffect::RemoveAndPublishReady => {
                            assert_eq!(final_phase, InFlightFetchPhase::SettledReady);
                            SlotState::Ready(value.expect("ready value"))
                        }
                        InFlightFetchEffect::RemoveAndPublishFailed => {
                            assert_eq!(final_phase, InFlightFetchPhase::SettledFailed);
                            SlotState::Failed
                        }
                    };
                    // Remove from `in_flight` FIRST, then publish and notify.
                    {
                        let mut map = in_flight.lock().unwrap();
                        if map.get(&0).is_some_and(|cur| Arc::ptr_eq(cur, &slot)) {
                            map.remove(&0);
                        }
                    }
                    {
                        let mut st = slot.state.lock().unwrap();
                        *st = terminal;
                    }
                    slot.ready.notify_all();
                }));
            }

            for h in handles {
                h.join().unwrap();
            }

            assert_eq!(
                in_flight.lock().unwrap().len(),
                0,
                "in_flight map must be empty after all threads finish"
            );
            assert!(
                *backend_calls.lock().unwrap() <= 4,
                "single-flight must never amplify beyond thread count"
            );
        },
        200,
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn shuttle_concurrent_group_commit_waiter_shutdown_never_hangs_or_double_settles() {
    use shuttle::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

    struct ShuttleWaiter {
        state: AtomicU8,
        settled_notifications: AtomicUsize,
        ready: (Mutex<bool>, Condvar),
    }

    impl ShuttleWaiter {
        fn new() -> Self {
            Self {
                state: AtomicU8::new(CommitWaiterPhase::Pending.as_u8()),
                settled_notifications: AtomicUsize::new(0),
                ready: (Mutex::new(false), Condvar::new()),
            }
        }

        fn settle(&self, event: CommitWaiterEvent) {
            let mut raw = self.state.load(Ordering::Acquire);
            loop {
                let cur = CommitWaiterPhase::from_u8(raw);
                let (_, effect) = CommitWaiterFsm::transition(cur, event);
                let Some(CommitWaiterEffect::PublishAndUnpark(target)) = effect else {
                    return;
                };
                match self.state.compare_exchange_weak(
                    raw,
                    target.as_u8(),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        self.settled_notifications.fetch_add(1, Ordering::AcqRel);
                        let mut done = self.ready.0.lock().unwrap();
                        *done = true;
                        self.ready.1.notify_all();
                        return;
                    }
                    Err(actual) => raw = actual,
                }
            }
        }

        fn wait(&self) -> CommitWaiterPhase {
            let mut done = self.ready.0.lock().unwrap();
            while !*done {
                done = self.ready.1.wait(done).unwrap();
            }
            CommitWaiterPhase::from_u8(self.state.load(Ordering::Acquire))
        }
    }

    shuttle::check_random(
        || {
            // Mirrors SQLite/Fjall writer thread racing commit completion vs
            // shutdown drain guard (Bug #29): every waiter MUST settle exactly once.
            let queue: Arc<Mutex<(bool, Vec<Arc<ShuttleWaiter>>)>> =
                Arc::new(Mutex::new((false, Vec::new())));
            let mut caller_handles = Vec::new();
            let mut all_waiters = Vec::new();

            for _ in 0..3 {
                let q = Arc::clone(&queue);
                let w = Arc::new(ShuttleWaiter::new());
                all_waiters.push(Arc::clone(&w));
                caller_handles.push(thread::spawn(move || {
                    let mut g = q.lock().unwrap();
                    if g.0 {
                        drop(g);
                        w.settle(CommitWaiterEvent::AbortOnShutdownOrDrop);
                    } else {
                        g.1.push(Arc::clone(&w));
                        drop(g);
                    }
                    let phase = w.wait();
                    assert!(phase.is_settled());
                }));
            }

            // Writer thread commits first batch, then shuts down and drains all remaining waiters.
            let q_writer = Arc::clone(&queue);
            let writer = thread::spawn(move || {
                let first_batch = {
                    let mut g = q_writer.lock().unwrap();
                    std::mem::take(&mut g.1)
                };
                for w in first_batch {
                    w.settle(CommitWaiterEvent::CompleteOk);
                }
                // Shutdown closes intake and drains any racing waiters via AbortOnShutdownOrDrop.
                let trailing = {
                    let mut g = q_writer.lock().unwrap();
                    g.0 = true;
                    std::mem::take(&mut g.1)
                };
                for w in trailing {
                    w.settle(CommitWaiterEvent::AbortOnShutdownOrDrop);
                }
            });

            for h in caller_handles {
                h.join().unwrap();
            }
            writer.join().unwrap();

            for w in all_waiters {
                assert_eq!(
                    w.settled_notifications.load(Ordering::Acquire),
                    1,
                    "every group-commit waiter must settle and wake exactly once"
                );
            }
        },
        200,
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn shuttle_concurrent_mux_flow_drain_barrier_pool_and_token_bucket_preserve_invariants() {
    use shuttle::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    shuttle::check_random(
        || {
            // 1) Packed `DrainBarrierFsm` CAS under concurrent Enter/Leave/BeginDrain.
            let barrier = Arc::new(AtomicU64::new(DrainBarrierState::new().to_packed()));
            let zero_notifies = Arc::new(AtomicUsize::new(0));
            // 2) `MuxStreamFlowState` under concurrent inbound/outbound credit + half-close.
            let flow = Arc::new(Mutex::new(MuxStreamFlowState::new(8, 16)));
            let registry_removes = Arc::new(AtomicUsize::new(0));
            // 3) Packed `TokenBucketState` CAS under concurrent jittered timestamps (Bug #30).
            let bucket = Arc::new(AtomicU64::new(
                TokenBucketState::new(10, Some(2), 100).to_packed(),
            ));
            // 4) `TenantKeepAlivePoolState` under concurrent checkin/checkout/drain.
            let pool = Arc::new(Mutex::new(TenantKeepAlivePoolState::<u8, u8>::new(2, 10)));

            let step_barrier = |b: &AtomicU64, n: &AtomicUsize, ev: DrainBarrierEvent| {
                let mut raw = b.load(Ordering::Acquire);
                loop {
                    let cur = DrainBarrierState::from_packed(raw);
                    let (next, eff) = DrainBarrierFsm::transition(cur, ev);
                    match b.compare_exchange_weak(
                        raw,
                        next.to_packed(),
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => {
                            if eff == Some(DrainBarrierEffect::NotifyActiveZero) {
                                n.fetch_add(1, Ordering::AcqRel);
                            }
                            return next;
                        }
                        Err(actual) => raw = actual,
                    }
                }
            };

            let mut handles = Vec::new();
            for tid in 0..2_u8 {
                let b = Arc::clone(&barrier);
                let n = Arc::clone(&zero_notifies);
                let f = Arc::clone(&flow);
                let rm = Arc::clone(&registry_removes);
                let bk = Arc::clone(&bucket);
                let pl = Arc::clone(&pool);
                handles.push(thread::spawn(move || {
                    let _ = step_barrier(&b, &n, DrainBarrierEvent::Enter);
                    {
                        let mut fg = f.lock().unwrap();
                        let _ = fg.consume_recv_credit(4);
                        let _ = fg.record_inbound_delivered(4, 4);
                        let _ = fg.apply_window_update(if tid == 0 { 0 } else { 100 });
                        let _ = fg.take_send_credit(6, 4);
                        fg.check_invariants().unwrap();
                        if fg.close_half() {
                            rm.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    // Concurrent token-bucket consume with intentionally jittered timestamp.
                    let ts = if tid == 0 { 95 } else { 105 };
                    loop {
                        let prev = bk.load(Ordering::Acquire);
                        let cur = TokenBucketState::from_packed(10, 2, prev);
                        match cur.try_consume(ts) {
                            Ok(next) => {
                                assert!(next.last_ms >= cur.last_ms);
                                if bk
                                    .compare_exchange_weak(
                                        prev,
                                        next.to_packed(),
                                        Ordering::AcqRel,
                                        Ordering::Acquire,
                                    )
                                    .is_ok()
                                {
                                    break;
                                }
                            }
                            Err(rej) => {
                                assert!(rej.retry_after_ms >= 1);
                                break;
                            }
                        }
                    }
                    {
                        let mut pg = pl.lock().unwrap();
                        let key = KeepAlivePoolKey::new(tid + 1, 1, 1);
                        let _ = pg.checkin(key.clone(), tid + 1, 5);
                        let _ = pg.checkout(&key, 8);
                        if tid == 1 {
                            let _ = pg.mark_draining(1);
                        }
                        pg.check_invariants().unwrap();
                    }
                    let _ = step_barrier(&b, &n, DrainBarrierEvent::Leave);
                }));
            }

            let b_drain = Arc::clone(&barrier);
            let n_drain = Arc::clone(&zero_notifies);
            handles.push(thread::spawn(move || {
                let _ = step_barrier(&b_drain, &n_drain, DrainBarrierEvent::BeginDrain);
            }));

            for h in handles {
                h.join().unwrap();
            }

            let final_barrier = DrainBarrierState::from_packed(barrier.load(Ordering::Acquire));
            assert!(final_barrier.is_drained());
            assert!(zero_notifies.load(Ordering::Acquire) >= 1);
            assert_eq!(
                registry_removes.load(Ordering::Acquire),
                1,
                "two-half stream close MUST remove stream from registry exactly once"
            );
            let final_bucket = TokenBucketState::from_packed(10, 2, bucket.load(Ordering::Acquire));
            assert!(final_bucket.last_ms >= 100);
            final_bucket.check_invariants().unwrap();
            pool.lock().unwrap().check_invariants().unwrap();
        },
        200,
    );
}
