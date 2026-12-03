//! Thin immutable PID-1 supervisor binary (`mabox-node-supervisor`) for
//! Kubernetes `DaemonSet` in-Pod Track A zero-pause agent handover (ADR-012).

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use mabox_vm_shim::supervisor::{NodeSupervisorConfig, run_node_supervisor};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let initial_binary = env::var_os("MABOX_NODE_AGENT_BIN")
        .filter(|v| !v.is_empty())
        .map_or_else(
            || PathBuf::from("/usr/local/bin/mabox-node-agent"),
            PathBuf::from,
        );
    let handover_file = env::var_os("MABOX_SUPERVISOR_HANDOVER_FILE")
        .filter(|v| !v.is_empty())
        .map_or_else(
            || PathBuf::from("/var/lib/mabox/supervisor/handover.json"),
            PathBuf::from,
        );
    let poll_interval = env::var("MABOX_SUPERVISOR_POLL_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v > 0)
        .map_or(Duration::from_millis(500), Duration::from_millis);

    match run_node_supervisor(NodeSupervisorConfig {
        initial_binary,
        agent_args: args,
        handover_file,
        poll_interval,
    })
    .await
    {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(err) => {
            eprintln!("mabox-node-supervisor: {err}");
            ExitCode::from(1)
        }
    }
}
