//! Reverse-Tunnel, Multiplexed Stream Flow-Control, & Graceful Drain Pure Sans-I/O FSM Domain (`INV-S8`, `INV-L3`).
//!
//! Organized hierarchically by sub-domain:
//! - [`session`]: Worker replica tunnel admission/draining (`TunnelReplicaFsm`) and async cancel-safe edge stream open (`EdgeStreamOpenFsm`).
//! - [`stream_flow`]: Bidirectional credit flow control, bounded window replenishment, and two-half close registry cleanup (`MuxStreamFlowFsm`).
//! - [`drain`]: Lock-free packed graceful-drain barrier (`DrainBarrierFsm`) shared by `mabox-edge-proxy` and `mabox-control` HTTP server.

pub mod drain;
pub mod session;
pub mod stream_flow;

pub use drain::*;
pub use session::*;
pub use stream_flow::*;
