//! Serverless Service Control & Live Relay Pure Sans-I/O FSM Domain (`INV-S9`).
//!
//! Organized hierarchically by sub-domain:
//! - [`control`]: Replica health sync, multi-Edge demand scaling, and fail-closed Edge auth (`ServiceControlFsm`).
//! - [`relay`]: Live exec stream buffer budget, direct exec terminal absorption, and single-delivery relay slots (`LiveExecStreamFsm`, `RelaySlotFsm`).

pub mod control;
pub mod relay;

pub use control::*;
pub use relay::*;
