//! Node Agent & Host Resource Pure Sans-I/O FSM Domain (`INV-S1`, `INV-S6`, `INV-S7`).
//!
//! Organized hierarchically by sub-domain:
//! - [`worker`]: Sandbox lease phase, command fencing, worker poll capacity, active fence table, drain evacuation, and bounded op cache (`CompletedOpCacheFsm`).
//! - [`vz_slots`]: Apple VZ 2-slot physical macOS VM LRU coordinator (`VzSlotCoordinatorFsm`).
//! - [`resource_pool`]: Grouped NUMA/GPU resource pool (`GroupedResourcePoolFsm`) and bounded TAP/veth network slot lifecycle (`NetworkSlotPoolFsm`).
//! - [`dormant`]: Node-local dormant rootfs, wake strategy, exclusive waking barrier, and quiesce lifecycle (`DormantLifecycleFsm`).

pub mod dormant;
pub mod resource_pool;
pub mod vz_slots;
pub mod worker;

pub use dormant::*;
pub use resource_pool::*;
pub use vz_slots::*;
pub use worker::*;
