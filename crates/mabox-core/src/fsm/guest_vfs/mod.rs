//! Guest Agent & Guest VFS Bridge Pure Sans-I/O FSM Domain (`INV-S7`, `INV-L4`).
//!
//! Organized hierarchically by sub-domain:
//! - [`bridge`]: Guest-side FUSE-over-vsock VFS bridge quiesce, monotonic host fencing, and D-state disconnect watchdog (`GuestVfsBridgeFsm`).
//! - [`service_proc`]: Guest-agent supervised serverless service process lifecycle (`GuestServiceProcessFsm`).

pub mod bridge;
pub mod service_proc;

pub use bridge::*;
pub use service_proc::*;

// Backwards-compatible re-export for callers importing `NodeSupervisor*` via `fsm::guest_vfs`.
pub use super::shim::supervisor::{
    NodeSupervisorEffect, NodeSupervisorError, NodeSupervisorEvent, NodeSupervisorFsm,
    NodeSupervisorState,
};
