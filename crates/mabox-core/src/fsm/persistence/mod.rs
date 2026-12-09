//! Control-Plane Persistence & Schema Engine Pure Sans-I/O FSM Domain (`INV-S9`, `INV-S12`, `INV-S13`, `INV-S19`).
//!
//! Organized hierarchically by sub-domain:
//! - [`dcs_fencing`]: Active-Standby OSS epoch takeover, monotonic `local_lease_deadline` serve guard, `SlateDB` fencing, and linearizable CAS decisions (`DcsTakeoverFsm`, `crates/mabox-dcs`).
//! - [`group_commit`]: Atomic group-commit / WAL-sync waiter settlement barrier (`CommitWaiterFsm`), guaranteeing zero permanently parked callers across shutdown or unwind (`sqlite_store.rs`, `lsm_store.rs`).
//! - [`quorum_wal`]: Fixed-shard `openraft` 2-of-3 `NVMe` Quorum WAL in-Raft epoch fencing, shard-sequential OSS archival/purge watermarking, and fail-closed writer lifecycle (`QuorumWalShardFsm`, `QuorumWalWriterFsm`, `crates/mabox-wal`, `crates/mabox-ublk`).
//! - [`schema_migration`]: Expand-and-Contract versioned schema migration catalog & applied ledger validation (`SchemaLedgerFsm`, `migrations.rs`).

pub mod dcs_fencing;
pub mod group_commit;
pub mod quorum_wal;
#[allow(clippy::all, clippy::pedantic)]
pub mod quorum_wal_v1;
pub mod schema_migration;

pub use dcs_fencing::*;
pub use group_commit::*;
pub use quorum_wal::*;
pub use schema_migration::*;
