//! Storage & Checkpoint Pure Sans-I/O FSM Domain (`INV-S3`, `INV-S5`, `CheckpointVolumeGC.tla`).
//!
//! Organized hierarchically by sub-domain:
//! - [`exchange`]: Coalesced artifact pack staging quotas, tenant isolation, and monotonic writer fencing (`ExchangePackFsm`).
//! - [`lifecycle`]: Checkpoint durability monotonicity, golden pins, and CAS GC eviction (`CheckpointFsm`).
//! - [`upload_queue`]: Disk-admission backpressure, reservation conservation, worker claim, retry, and wait barrier (`UploadQueueFsm`).
//! - [`peer_fetch`]: Single-flight peer blob fetch leader RAII guard (`InFlightFetchFsm`).
//! - [`tier2_writeback`]: Tier-2 immutable striped write-back, dirty-pin non-eviction, chained quorum, and post-OSS pruning (`Tier2WriteBackFsm`, `INV-S20`, `INV-L7`, ADR-023).
//! - [`volatile_cache`]: Tier-1 Pinned/Unpinned RAM slab hard cap & Tier-2 `VolatileCache` `Pin`/`EvictByTag`/cold-spillover isolation (`VolatileCacheLifecycleFsm`, `INV-S32`, `INV-L19`, Issue #231).

pub mod exchange;
pub mod lifecycle;
pub mod peer_fetch;
pub mod tier2_writeback;
#[allow(
    clippy::all,
    clippy::pedantic,
    dead_code,
    unused_imports,
    unused_variables,
    non_camel_case_types
)]
pub mod tier2_writeback_v1;
pub mod upload_queue;
pub mod volatile_cache;

pub use exchange::*;
pub use lifecycle::*;
pub use peer_fetch::*;
pub use tier2_writeback::*;
pub use upload_queue::*;
pub use volatile_cache::*;
