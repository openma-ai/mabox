//! Storage & Checkpoint Pure Sans-I/O FSM Domain (`INV-S3`, `INV-S5`, `CheckpointVolumeGC.tla`).
//!
//! Organized hierarchically by sub-domain:
//! - [`exchange`]: Coalesced artifact pack staging quotas, tenant isolation, and monotonic writer fencing (`ExchangePackFsm`).
//! - [`lifecycle`]: Checkpoint durability monotonicity, golden pins, and CAS GC eviction (`CheckpointFsm`).
//! - [`upload_queue`]: Disk-admission backpressure, reservation conservation, worker claim, retry, and wait barrier (`UploadQueueFsm`).
//! - [`peer_fetch`]: Single-flight peer blob fetch leader RAII guard (`InFlightFetchFsm`).

pub mod exchange;
pub mod lifecycle;
pub mod peer_fetch;
pub mod upload_queue;

pub use exchange::*;
pub use lifecycle::*;
pub use peer_fetch::*;
pub use upload_queue::*;
