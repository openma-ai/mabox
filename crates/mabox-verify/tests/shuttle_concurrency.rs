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
use mabox_core::fsm::guest_vfs::{
    GuestVfsBridgeEvent, GuestVfsBridgeFsm, GuestVfsBridgeState, GuestVfsFenceDecision,
    evaluate_guest_vfs_fence,
};
use mabox_core::fsm::node::{CompletedOpCacheState, VzReserveDecision, VzSlotTableState};
use mabox_core::fsm::tunnel::{TunnelReplicaEvent, TunnelReplicaFsm, TunnelReplicaState};
use mabox_core::fsm::vfs::TenantChunkLruState;
use shuttle::sync::Mutex;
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
