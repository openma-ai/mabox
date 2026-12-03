//! Lock-free native control-only HTTP server binary.
//!
//! Delegates directly to [`mabox_control::http_server`] so standalone cloud
//! deployments and embedded single-node local setups share the exact same
//! HTTP transport, schemas, and [`mabox_control::ControlPlane`] state machine.

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    mabox_control::observability::init_tracing("mabox-control-server");
    mabox_control::http_server::run_from_env().await
}
