//! Control-Plane Persistence & Schema Engine Pure Sans-I/O FSM Domain (`INV-S9`, `INV-S12`).
//!
//! Organized hierarchically by sub-domain:
//! - [`group_commit`]: Atomic group-commit / WAL-sync waiter settlement barrier (`CommitWaiterFsm`), guaranteeing zero permanently parked callers across shutdown or unwind (`sqlite_store.rs`, `lsm_store.rs`).
//! - [`schema_migration`]: Expand-and-Contract versioned schema migration catalog & applied ledger validation (`SchemaLedgerFsm`, `migrations.rs`).

pub mod group_commit;
pub mod schema_migration;

pub use group_commit::*;
pub use schema_migration::*;
