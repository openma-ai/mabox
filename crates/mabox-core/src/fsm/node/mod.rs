//! Node Agent & Host Resource Pure Sans-I/O FSM Domain (`INV-S1`, `INV-S2`, `INV-S6`, `INV-S7`, `INV-SEC1`, `INV-SEC4`).
//!
//! Organized hierarchically by sub-domain:
//! - [`worker`]: Sandbox lease phase, command fencing, worker poll capacity, active fence table, drain evacuation, and bounded op cache (`CompletedOpCacheFsm`).
//! - [`vz_slots`]: Apple VZ 2-slot physical macOS VM LRU coordinator (`VzSlotCoordinatorFsm`).
//! - [`resource_pool`]: Grouped NUMA/GPU resource pool (`GroupedResourcePoolFsm`), bounded TAP/veth network slot lifecycle (`NetworkSlotPoolFsm`), and cross-tenant TAP slot security sanitization (`TapSlotSecurityFsm`).
//! - [`dormant`]: Node-local dormant rootfs, wake strategy, exclusive waking barrier, and quiesce lifecycle (`DormantLifecycleFsm`).
//! - [`instance_lifecycle`]: Unified live runtime sandbox instance execution & egress-fencing lifecycle across all 7 host runtimes (`RuntimeInstanceLifecycleFsm`).
//! - [`preemption`]: Cloud-agnostic monotonic preemption latching & network poll-throttling (`PreemptionLatchFsm`).
//! - [`erofs`]: EROFS rootfs auto-promotion policy, shared kernel EROFS domain leases (`ErofsDomainLeaseFsm`), and Linux `/dev/cachefiles` on-demand protocol (`CachefilesDemandFsm`).
//! - [`gpu_checkpoint`]: L2 gVisor `--nvproxy` NVIDIA `cuda-checkpoint` 2-phase pause/rollback/scale-to-zero & GPU compatibility matching (`GpuCheckpointFsm`, `evaluate_gpu_checkpoint_compat`).
//! - [`zram`]: Per-cgroup `zram` swap-cap math, explicit anti-KSM multi-tenant guardrail (`INV-SEC1`), and idle-aware proactive reclaim (`IdleReclaimFsm`).
//! - [`cpu_burst`]: Orthogonal Burstable CPU `QoS` (`cpu.weight` + `cpu.max`) and active-CPU `cpu.stat` (`usage_usec`) accounting.

pub mod cpu_burst;
pub mod dormant;
pub mod erofs;
pub mod gpu_backfill;
pub mod gpu_checkpoint;
pub mod host_pressure;
pub mod instance_lifecycle;
pub mod orphan_reconcile;
pub mod pause_reap_standby;
pub mod post_restore_admission;
pub mod pre_restored_pool;
pub mod preemption;
pub mod resource_pool;
pub mod surplus_oversub;
pub mod vz_slots;
pub mod worker;
pub mod zram;

pub use cpu_burst::*;
pub use dormant::*;
pub use erofs::*;
pub use gpu_backfill::*;
pub use gpu_checkpoint::*;
pub use host_pressure::*;
pub use instance_lifecycle::*;
pub use orphan_reconcile::*;
pub use pause_reap_standby::*;
pub use post_restore_admission::*;
pub use pre_restored_pool::*;
pub use preemption::*;
pub use resource_pool::*;
pub use surplus_oversub::*;
pub use vz_slots::*;
pub use worker::*;
pub use zram::*;
