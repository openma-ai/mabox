# Mabox TLA+ Formal Verification Suite

This directory contains **12 TLA+ formal specifications** (Leslie Lamport's Temporal Logic of Actions) exhaustively model-checked with **TLC v2.19** against every hidden and implicit state machine discovered across all 17 crates of `mabox`.

## Running Verification

```bash
# 1. Verify all 12 fixed specifications (expect 0 invariant / liveness / deadlock violations)
TLA2TOOLS_JAR=/path/to/tla2tools.jar scripts/verify-tla.sh

# 2. Reproduce pre-fix counterexamples on all 12 models
TLA2TOOLS_JAR=/path/to/tla2tools.jar scripts/verify-tla.sh --reproduce-bugs
```

Each specification exposes `CONSTANT Buggy` (`FALSE` in `<Model>.cfg`, `TRUE` in `bugs/<Model>_Buggy.cfg`) so the exact pre-fix logic bugs and their mathematically verified fixes live side-by-side in one single source of truth.

## Specification Index

| # | TLA+ Specification | Covered Crates & Implicit State Machines | Key Safety & Liveness Invariants |
|---|---|---|---|
| 1 | [SandboxLifecycleFencing.tla](SandboxLifecycleFencing.tla) | `mabox-core`, `mabox-control`, `mabox-node` (`SandboxState`, `(gen, fence)`, `LoopbackNode::fences`, `active_fences`, `evicted_paused`, Dormant `L0` wake, RW volumes) | `NoSplitBrain`, `NoLeakedVmOnStopped`, `NoIllegalTransition`, `NoExecResurrection`, `VolumeExclusiveAndClean`, `NoDormantDataLoss`, `ActiveFencesConsistent` |
| 2 | [CheckpointVolumeGC.tla](CheckpointVolumeGC.tla) | `mabox-control` (`checkpoints.rs`, `volumes.rs`), `mabox-storage` (`lib.rs`, `upload_queue.rs`) | `NoPinnedCompatSnapshotDeleted`, `DurableIsMonotonic`, `NoDoubleUnpinOfActiveUpload`, `UploadBarrierIntegrity`, `NoUnbackedBlobEviction`, `VolumeIntegrity` |
| 3 | [RolloutAutoscalerNodeDrain.tla](RolloutAutoscalerNodeDrain.tla) | `mabox-control` (`releases.rs`, `k8s_rollout.rs`, `autoscaler.rs`, `http_server.rs`) | `WavePercentRespected`, `NoPostRollbackOldNodeDeletion`, `NoRolledBackClobber`, `NoPrematureNodeDeletion`, `AutoscalerLeaseSafety`, `StuckBootingVmEventuallyReaped` |
| 4 | [ServerlessServiceControl.tla](ServerlessServiceControl.tla) | `mabox-control` (`services.rs`, `http_server.rs`), `mabox-proxy` (`service_router.rs`, `edge_proxy.rs`) | `TenantReplicaIsolation`, `ClockIsolation`, `NoOrphanSandboxAfterDelete`, `MaxReplicasRespected`, `HardConcurrencyStrict`, `FailClosedServiceAuth`, `NoPermanentZombieReadyReplica` |
| 5 | [VfsSyncFencePipeline.tla](VfsSyncFencePipeline.tla) | `mabox-vfs` (`engine.rs`, `manager.rs`, `cache.rs`, `s3_backend.rs`) | `V1_NoPostFsyncDataLoss`, `V2_NoMpuTruncation`, `V3_NoBarrierFlushClobbersV2`, `V4_FencedMountNeverMutatesRemote`, `V5_FenceTokenMonotonic`, `V6_NoCrossPrefixCacheLeak` |
| 6 | [ProxyTunnelResumeDrain.tla](ProxyTunnelResumeDrain.tla) | `mabox-proxy` (`ingress_tunnel.rs`, `edge_proxy.rs`, `preview_token.rs`) | `NoLeakedWorkerStream`, `NoAutoResumeWedge`, `EdgeDrainSafety`, `StrictProxyAuthAndFence` |
| 7 | [UblkLeaseAndUffdFaults.tla](UblkLeaseAndUffdFaults.tla) | `mabox-ublk` (`lease.rs`, `linux_ublk.rs`, `rootfs.rs`), `mabox-uffd` (`lib.rs`) | `ActiveGraphAlwaysPinnedAndBacked`, `NeverKillRecycledUblkDevice`, `NoCowOverlayCollision`, `UffdSafety`, `VcpuEventuallyUnblocked` |
| 8 | [ShimSupervisorAndGuestVfsBridge.tla](ShimSupervisorAndGuestVfsBridge.tla) | `mabox-vm-shim` (`supervisor.rs`, `lib.rs`), `mabox-guest-agent` (`vfs_bridge.rs`), `mabox-node` (`vz.rs`) | `SupervisorNeverKillsDrainingPod`, `ShimCleanDestroySafety`, `NoGuestFuseDStateWedge`, `QuiesceEventuallyDrains`, `VzSlotIntegrity` |
| 9 | [WorkspacePatchAndSync.tla](WorkspacePatchAndSync.tla) | `mabox-workspace` (`patch.rs`, `engine.rs`, `git.rs`), `mabox-oci` (`unpack.rs`, `registry.rs`) | `W1_NoPatchHiddenPathBypass`, `W2_SyncPublishConsistency`, `W3_HostDeltaPreserved`, `W4_FailedMergeRolledBack`, `W5_OciUnpackAndPinSafety` |
| 10 | [StorageLsmIdemTransaction.tla](StorageLsmIdemTransaction.tla) | `mabox-control` (`lsm_store.rs`, `sqlite_store.rs`, `normalized_ops.rs`, `normalized_postgres.rs`) | `NoIdemSlotLivelock`, `MemoryDiskConsistency`, `AtomicForkSecretIsolation`, `NodeLifecycleDurable` |
| 11 | [MultiTenantIsolation.tla](MultiTenantIsolation.tla) | Cross-cutting Goguen-Meseguer non-interference across Control Plane, Edge Proxy, Node Agent, and Storage | `MT1_ServiceReplicaTenantIsolation` .. `MT8_TenantScopedNodeArtifacts` |
| 12 | [DcsSlateDbFencing.tla](DcsSlateDbFencing.tla) | `mabox-core` (`dcs_fencing.rs`), `mabox-dcs` (`coordinator.rs`, `store.rs`): Active-Standby OSS takeover, monotonic `local_lease_deadline`, `SlateDB` epoch fencing, & linearizable CAS | `NoFencingStorm`, `ZeroZombieStaleReads`, `ZeroZombieWrites`, `AtMostOneServingActive`, `ServingActiveMatchesLatestFence`, `WatchersNeverAheadOfDurableCommit`, `MonotonicFenceOrder` |

## Architecture Decision Records

- [ADR-017: TLA+ Formal Verification & Implicit State Machine Hardening](../../docs/adr/ADR-017-tla-formal-verification-and-state-machine-invariants.md) — cross-subsystem invariant matrix and TLC verification rules.
- [ADR-018: Formal-Verification-Driven Design (FVDD), Pure Sans-I/O Core & 6-Slot Pareto Verification Matrix](../../docs/adr/ADR-018-fvdd-sans-io-core-and-verification-matrix.md) — pure Rust Sans-I/O `mabox-core::fsm` kernel, structural purity lint (`scripts/check_fvdd.py`), built-in exhaustive BFS checker, 4-backend differential oracle, and async cancel-safety testing.
