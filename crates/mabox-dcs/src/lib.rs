//! Lightweight `etcd`-replacement Distributed Configuration Store (`mabox-dcs`)
//! backed by `SlateDB` on OSS / S3 for Patroni & HA leader leases (Issue #89).
//!
//! # Architecture
//!
//! - **Single Source of Truth**: Every read and write goes straight to `SlateDB`
//!   (in-memory `MemTable` + 64 MiB Moka block cache, `DurabilityLevel::Remote`
//!   reads, and `WriteHandle::await_durable()` group-committed writes). There is
//!   **zero external `papaya` mirror state**.
//! - **Active-Standby OSS Takeover**: [`DcsCoordinator`] coordinates 2 stateless
//!   processes across AZs using strictly monotonic conditional creation of
//!   `dcs-leader/epoch-{N:012}.json` (`If-None-Match: *` on S3/GCS/R2/`MinIO`, or
//!   `x-oss-forbid-overwrite: true` on Alibaba Cloud OSS via [`OssCompatObjectStore`]),
//!   delegating all transition logic to the pure Sans-I/O `DcsTakeoverFsm` in
//!   `mabox-core`.
//! - **Zero Zombie Stale Reads & Zero Fencing Storms**: Passive standbys never
//!   open `SlateDB` while Active is healthy; Active checks monotonic
//!   `now_mono_ms < local_lease_deadline_ms` before and after every read and
//!   write, returning `503` + `X-Mabox-Dcs-Leader` and stepping down immediately
//!   if paused or fenced.

pub mod clock;
pub mod coordinator;
pub mod oss_compat;
pub mod server;
pub mod store;

pub use clock::{DcsClock, ManualDcsClock, SystemDcsClock};
pub use coordinator::{
    DEFAULT_BLOCK_CACHE_BYTES, DEFAULT_FLUSH_INTERVAL_MS, DEFAULT_LEADER_PREFIX,
    DEFAULT_SLATEDB_PREFIX, DEFAULT_STANDBY_POLL_INTERVAL_MS, DcsCoordinator, DcsCoordinatorConfig,
    DcsLeaderLeaseObject,
};
pub use mabox_core::fsm::persistence::dcs_fencing::{DcsNodePhase, DcsNodeState, DcsTimingPolicy};
pub use oss_compat::{
    ConditionalPutMode, CountingObjectStore, OSS_FORBID_OVERWRITE_HEADER, ObjectStoreBackendConfig,
    OssCompatObjectStore, ResolvedConditionalPutMode, S3BackendConfig, build_object_store,
    resolve_conditional_put_mode,
};
pub use server::{DcsHttpServer, LEADER_HINT_HEADER};
pub use store::{
    AcquireLeaderRequest, ClusterSnapshot, DcsEngine, DcsError, DcsRecordView, DeleteKvRequest,
    DeleteOutcome, MAX_WATCH_WAIT_MS, MutateOutcome, PutKvRequest, ReleaseLeaderRequest,
    RenewLeaderRequest, WatchOutcome,
};
