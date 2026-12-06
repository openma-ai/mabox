//! VM Shim & PID-1 Node Supervisor Pure Sans-I/O FSM Domain (`INV-S1`, `INV-S7`).
//!
//! Organized hierarchically by sub-domain:
//! - [`supervisor`]: PID-1 `mabox-node-supervisor` zero-pause handover & drain safety (`NodeSupervisorFsm`).
//! - [`lifecycle`]: Per-sandbox `mabox-vm-shim` lifecycle & monotonic `(generation, fence_token)` control (`ShimLifecycleFsm`).

pub mod lifecycle;
pub mod supervisor;

pub use lifecycle::*;
pub use supervisor::*;
