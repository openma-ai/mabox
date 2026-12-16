//! Serverless Service Control & Live Relay Pure Sans-I/O FSM Domain (`INV-S9`).
//!
//! Organized hierarchically by sub-domain:
//! - [`control`]: Replica health sync, multi-Edge demand scaling, and fail-closed Edge auth (`ServiceControlFsm`).
//! - [`relay`]: Live exec stream buffer budget, direct exec terminal absorption, and single-delivery relay slots (`LiveExecStreamFsm`, `RelaySlotFsm`).
//! - [`keepalive_pool`]: Tenant-scoped bounded upstream Keep-Alive connection pool & replica draining (`TenantKeepAlivePoolFsm`).
//! - [`rate_limit`]: Lock-free fixed-point token-bucket API rate limiter with monotonic clock progression (`TokenBucketFsm`).
//! - [`affinity_router`]: Bounded affinity-first consistent-hash routing, `local_soft_cap` spillover, and shared-tenancy fail-closed `cache_salt` gate (`ServiceAffinityRouterFsm`, `INV-S37` / `INV-L24`).

pub mod affinity_router;
pub mod control;
pub mod keepalive_pool;
pub mod rate_limit;
pub mod relay;

pub use affinity_router::*;
pub use control::*;
pub use keepalive_pool::*;
pub use rate_limit::*;
pub use relay::*;
