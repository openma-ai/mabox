//! Reverse-Tunnel, Multiplexed Stream Flow-Control, Graceful Drain, & Protocol-Aware Connection Parking Pure Sans-I/O FSM Domain (`INV-S8`, `INV-L3`).
//!
//! Organized hierarchically by sub-domain:
//! - [`session`]: Worker replica tunnel admission/draining (`TunnelReplicaFsm`) and async cancel-safe edge stream open (`EdgeStreamOpenFsm`).
//! - [`stream_flow`]: Bidirectional credit flow control, bounded window replenishment, and two-half close registry cleanup (`MuxStreamFlowFsm`).
//! - [`drain`]: Lock-free packed graceful-drain barrier (`DrainBarrierFsm`) shared by `mabox-edge-proxy` and `mabox-control` HTTP server.
//! - [`parking`]: Protocol-aware connection parking (`WsParkingFsm` for RFC 6455 WebSocket hibernation and `PgParkingFsm` for PostgreSQL v3 idle-session hold).
//! - [`dormant_routing`]: Intent-aware `Dormant` edge routing and coalesced auto-wake (`DormantEdgeRoutingFsm`, ADR-020 Stage C).

pub mod dormant_routing;
pub mod drain;
pub mod parking;
pub mod session;
pub mod stream_flow;

pub use dormant_routing::*;
pub use drain::*;
pub use parking::*;
pub use session::*;
pub use stream_flow::*;
