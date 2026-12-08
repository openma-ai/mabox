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

pub mod dormant;
pub mod erofs;
pub mod instance_lifecycle;
pub mod preemption;
pub mod resource_pool;
pub mod vz_slots;
pub mod worker;

pub use dormant::*;
pub use erofs::*;
pub use instance_lifecycle::*;
pub use preemption::*;
pub use resource_pool::*;
pub use vz_slots::*;
pub use worker::*;
