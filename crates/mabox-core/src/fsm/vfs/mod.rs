//! Host-Managed VFS Pure Sans-I/O FSM Domain (`INV-S7`, `INV-SEC1`, `VfsSyncFencePipeline.tla`).
//!
//! Organized hierarchically by sub-domain:
//! - [`fence`]: Monotonic mount fencing and barrier-flush sequencing (`VfsFenceFsm`, `VfsFsm`).
//! - [`cache`]: Tenant-isolated read-cache prefix authorization and bounded LRU index (`TenantScopeAuthTable`, `TenantChunkLruFsm`).
//! - [`staging`]: `BarrierSync` staging table, byte/file quotas, atomic rename, commit guard, flush ack, and rollback (`VfsStagingFsm`).
//! - [`pmem_slab`]: Per-TrustDomain `virtio-pmem` Chunk Slab lease & anti-ABA epoch fencing (`PmemSlabFsm`, `INV-S21`, `INV-SEC9`, `INV-L8`).

pub mod cache;
pub mod fence;
pub mod inode_table;
pub mod pmem_slab;
pub mod staging;

pub use cache::*;
pub use fence::*;
pub use inode_table::*;
pub use pmem_slab::*;
pub use staging::*;
