//! Standalone detached per-sandbox `mabox-vm-shim` binary (ADR-012 Track A).
//!
//! Calls `setsid()` immediately on startup (100% safe via `nix::unistd::setsid`)
//! so the shim and its owned Firecracker child survive `mabox-node-agent`
//! restarts with zero VM pause.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

#[cfg(unix)]
use mabox_vm_shim::ShimServerConfig;
use mabox_vm_shim::{SHIM_STATE_FILE, ShimManagedProcess, read_shim_state};

#[tokio::main]
async fn main() -> ExitCode {
    #[cfg(unix)]
    {
        // Detach into an independent session so restarting `mabox-node-agent`
        // (with systemd `KillMode=process` or `mabox-node-supervisor`) never
        // delivers SIGHUP/SIGTERM to this shim or its Firecracker child.
        let _ = nix::unistd::setsid();
    }

    let args: Vec<String> = env::args().skip(1).collect();
    if let Err(err) = run(&args).await {
        eprintln!("mabox-vm-shim: {err}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

async fn run(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut state_path: Option<PathBuf> = None;
    let mut program: Option<PathBuf> = None;
    let mut workdir: Option<PathBuf> = None;
    let mut child_args: Vec<String> = Vec::new();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--state" => {
                index += 1;
                state_path = Some(PathBuf::from(
                    args.get(index).ok_or("missing value for --state")?,
                ));
                index += 1;
            }
            "--workdir" => {
                index += 1;
                workdir = Some(PathBuf::from(
                    args.get(index).ok_or("missing value for --workdir")?,
                ));
                index += 1;
            }
            "--" => {
                index += 1;
                if let Some(first) = args.get(index) {
                    program = Some(PathBuf::from(first));
                    child_args.extend(args[index + 1..].iter().cloned());
                }
                break;
            }
            other => {
                return Err(format!(
                    "unknown argument {other:?}; usage: mabox-vm-shim --state <shim-state.json> [--workdir <dir>] [-- <program> <args...>]"
                )
                .into());
            }
        }
    }

    let state_path = state_path.unwrap_or_else(|| PathBuf::from(SHIM_STATE_FILE));
    let descriptor = read_shim_state(&state_path)?;
    let managed_process = program.map(|prog| ShimManagedProcess {
        program: prog,
        args: child_args,
        workdir: workdir.unwrap_or_else(|| {
            state_path
                .parent()
                .map_or_else(|| PathBuf::from("."), PathBuf::from)
        }),
    });

    #[cfg(unix)]
    {
        let mut handle = mabox_vm_shim::start_shim_server(ShimServerConfig {
            state_path,
            descriptor,
            managed_process,
            uffd_healthy: true,
            egress_proxy_healthy: true,
        })?;
        // Run until Destroy RPC stops the shim server cleanly or a termination signal arrives.
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let exited = tokio::select! {
            result = handle.wait_for_exit() => Some(result),
            _ = sigterm.recv() => None,
            _ = tokio::signal::ctrl_c() => None,
        };
        match exited {
            Some(result) => result?,
            None => handle.shutdown().await?,
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (state_path, descriptor, managed_process);
        Err("mabox-vm-shim requires Unix".into())
    }
}
