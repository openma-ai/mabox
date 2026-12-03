//! ADR-008 node-local shared-memory `ublk` provider daemon (`mabox-ublk-daemon`).
//!
//! Subcommands:
//! - `serve`: listens on `MABOX_LAZY_MEMORY_SOCKET` (default `/run/mabox/lazy-memory.sock`)
//!   speaking the `mabox_node::UnixLazyMemoryProvider` JSONL v1 protocol, with
//!   optional Prometheus `/metrics` & `/healthz` HTTP server (`MABOX_UBLK_METRICS_ADDR`).
//! - `bench`: runs the reproducible ADR-008 RAM density benchmark comparing per-VM
//!   private UFFD restore against shared-memory ublk template sharing.
//! - `status`: queries a running daemon socket for live graph leases and cache telemetry.

use std::env;
use std::fs;
#[cfg(unix)]
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::thread;
#[cfg(unix)]
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use mabox_storage::LayerStore;
use mabox_ublk::{
    AutoBackendFactory, BackendMode, DEFAULT_GRAPH_CACHE_BYTES, LeaseManager,
    RamDensityBenchConfig, run_ram_density_benchmark, start_metrics_server,
};
#[cfg(unix)]
use mabox_ublk::{LAZY_MEMORY_PROTOCOL_VERSION, UblkProviderServer, is_ublk_supported};

#[cfg(unix)]
static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

fn env_non_empty(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn print_help() {
    println!(
        "mabox-ublk-daemon — ADR-008 shared-memory ublk provider daemon

USAGE
  mabox-ublk-daemon serve
  mabox-ublk-daemon bench [--vms N] [--memory-mib M] [--working-set-pct P] [--dirty-pct D] [--json]
  mabox-ublk-daemon status [--socket PATH]

ENVIRONMENT
  MABOX_LAZY_MEMORY_SOCKET   Unix socket path (default /run/mabox/lazy-memory.sock)
  MABOX_STATE_DIR            Node storage root containing CAS blobs (default /var/lib/mabox)
  MABOX_UBLK_BACKEND         auto (default), ublk, or shared-file
  MABOX_UBLK_CACHE_DIR       Shared page-cache fallback directory (default <state_dir>/ublk-cache)
  MABOX_UBLK_CACHE_MIB       Per-graph in-memory shared chunk cache MiB (default 64)
  MABOX_UBLK_METRICS_ADDR    Optional Prometheus /metrics & /healthz bind address (e.g. 127.0.0.1:9103)
  MABOX_LOG / RUST_LOG       Log level filter (default info)
  MABOX_LOG_FORMAT           compact (default) or json"
    );
}

fn cmd_serve() -> Result<(), String> {
    let socket_path = env_non_empty("MABOX_LAZY_MEMORY_SOCKET").map_or_else(
        || PathBuf::from("/run/mabox/lazy-memory.sock"),
        PathBuf::from,
    );
    let state_dir = env_non_empty("MABOX_STATE_DIR")
        .map_or_else(|| PathBuf::from("/var/lib/mabox"), PathBuf::from);
    let cache_dir = env_non_empty("MABOX_UBLK_CACHE_DIR")
        .map_or_else(|| state_dir.join("ublk-cache"), PathBuf::from);
    let mode = BackendMode::parse(
        env_non_empty("MABOX_UBLK_BACKEND")
            .as_deref()
            .unwrap_or("auto"),
    )?;
    let graph_cache_bytes = env_non_empty("MABOX_UBLK_CACHE_MIB")
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&v| v > 0)
        .map_or(DEFAULT_GRAPH_CACHE_BYTES, |mib| mib * 1024 * 1024);

    let storage = LayerStore::new(state_dir.join("storage"));
    let factory = Arc::new(AutoBackendFactory::new(mode, &cache_dir));
    let manager =
        Arc::new(LeaseManager::new(storage, factory).with_graph_cache_bytes(graph_cache_bytes));

    let _metrics_handle = if let Some(raw_addr) = env_non_empty("MABOX_UBLK_METRICS_ADDR") {
        let addr: SocketAddr = raw_addr
            .parse()
            .map_err(|e| format!("invalid MABOX_UBLK_METRICS_ADDR {raw_addr:?}: {e}"))?;
        let handle = start_metrics_server(addr, Arc::clone(&manager))
            .map_err(|e| format!("failed to bind metrics server on {addr}: {e}"))?;
        tracing::info!(
            address = %handle.local_addr(),
            "mabox-ublk-daemon metrics server listening"
        );
        Some(handle)
    } else {
        None
    };

    #[cfg(unix)]
    {
        let mut server = UblkProviderServer::bind(&socket_path, Arc::clone(&manager))
            .map_err(|e| format!("failed to bind {}: {e}", socket_path.display()))?;
        tracing::info!(
            socket = %server.socket_path().display(),
            backend_mode = mode.as_str(),
            ublk_supported = is_ublk_supported(),
            "mabox-ublk-daemon ready"
        );
        while !STOP_REQUESTED.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(200));
        }
        server.shutdown();
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (&socket_path, &manager);
        Err("mabox-ublk-daemon serve requires Unix domain sockets".to_owned())
    }
}

#[allow(clippy::cast_precision_loss)]
fn cmd_bench(args: &[String]) -> Result<(), String> {
    let mut cfg = RamDensityBenchConfig::default();
    let mut json_output = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--vms" => {
                i += 1;
                let raw = args.get(i).ok_or("--vms requires a value")?;
                cfg.vm_count = raw.parse().map_err(|e| format!("invalid --vms: {e}"))?;
            }
            "--memory-mib" => {
                i += 1;
                let raw = args.get(i).ok_or("--memory-mib requires a value")?;
                cfg.template_memory_mib = raw
                    .parse()
                    .map_err(|e| format!("invalid --memory-mib: {e}"))?;
            }
            "--working-set-pct" => {
                i += 1;
                let raw = args.get(i).ok_or("--working-set-pct requires a value")?;
                cfg.working_set_pct = raw
                    .parse()
                    .map_err(|e| format!("invalid --working-set-pct: {e}"))?;
            }
            "--dirty-pct" => {
                i += 1;
                let raw = args.get(i).ok_or("--dirty-pct requires a value")?;
                cfg.dirty_pct = raw
                    .parse()
                    .map_err(|e| format!("invalid --dirty-pct: {e}"))?;
            }
            "--json" => json_output = true,
            other => return Err(format!("unknown bench flag {other:?}")),
        }
        i += 1;
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let work_dir = env::temp_dir().join(format!("mabox-ublk-bench-{}-{nanos}", std::process::id()));
    let report = run_ram_density_benchmark(&work_dir, &cfg).map_err(|e| e.to_string());
    let _ = fs::remove_dir_all(&work_dir);
    let report = report?;

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        println!("ADR-008 Shared-Memory ublk vs Per-VM Private UFFD RAM Density Benchmark");
        println!(
            "  VMs: {} | Template RAM: {:.1} MiB | Working set/VM: {:.1} MiB | Dirty/VM: {:.2} MiB",
            report.vm_count,
            report.template_memory_bytes as f64 / (1024.0 * 1024.0),
            report.working_set_bytes_per_vm as f64 / (1024.0 * 1024.0),
            report.dirty_bytes_per_vm as f64 / (1024.0 * 1024.0),
        );
        println!(
            "  Per-VM UFFD private RAM : {:.2} MiB",
            report.uffd_private_total_ram_bytes as f64 / (1024.0 * 1024.0)
        );
        println!(
            "  ADR-008 shared ublk RAM : {:.2} MiB ({:.2}x density, {:.2} MiB saved)",
            report.ublk_shared_total_ram_bytes as f64 / (1024.0 * 1024.0),
            report.ram_density_multiplier,
            report.ram_saved_bytes as f64 / (1024.0 * 1024.0),
        );
        println!(
            "  Graphs: {} | Leases: {} (reused {}) | Cache hit ratio: {:.1}% | Read throughput: {:.1} MiB/s",
            report.active_graphs,
            report.active_leases,
            report.reused_leases,
            report.cache_hit_ratio * 100.0,
            report.total_read_throughput_mib_s,
        );
        println!(
            "  Acquire latency         : p50={} us, p95={} us",
            report.acquire_p50_us, report.acquire_p95_us
        );
    }
    Ok(())
}

#[cfg(unix)]
fn cmd_status(args: &[String]) -> Result<(), String> {
    let mut socket_path = env_non_empty("MABOX_LAZY_MEMORY_SOCKET").map_or_else(
        || PathBuf::from("/run/mabox/lazy-memory.sock"),
        PathBuf::from,
    );
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--socket" {
            i += 1;
            socket_path = PathBuf::from(args.get(i).ok_or("--socket requires a value")?);
        }
        i += 1;
    }
    let mut stream = UnixStream::connect(&socket_path)
        .map_err(|e| format!("connect {}: {e}", socket_path.display()))?;
    let req = serde_json::json!({
        "version": LAZY_MEMORY_PROTOCOL_VERSION,
        "operation": "status",
    });
    let mut line = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
    line.push(b'\n');
    stream.write_all(&line).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    let mut resp = String::new();
    reader.read_line(&mut resp).map_err(|e| e.to_string())?;
    let val: serde_json::Value = serde_json::from_str(resp.trim()).map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?
    );
    Ok(())
}

#[cfg(not(unix))]
fn cmd_status(_args: &[String]) -> Result<(), String> {
    Err("status requires Unix domain sockets".to_owned())
}

fn main() -> ExitCode {
    mabox_control::observability::init_tracing("mabox-ublk-daemon");
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        print_help();
        return ExitCode::SUCCESS;
    };
    let result = match cmd.as_str() {
        "serve" => cmd_serve(),
        "bench" => cmd_bench(rest),
        "status" => cmd_status(rest),
        "-h" | "--help" | "help" => {
            print_help();
            Ok(())
        }
        other => Err(format!("unknown subcommand {other:?}; run with --help")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(error = %err, "mabox-ublk-daemon exited with error");
            ExitCode::FAILURE
        }
    }
}
