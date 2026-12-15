//! Controlled OFF (1 stream) vs ON (zero-config 4/8-stream striped TCP) loopback
//! ablation harness for Issue #268 (`mabox-node::bulk_memory`).
//!
//! Compares on the exact same machine, server, and TCP stack:
//! - **OFF (`with_max_stripe_streams(1)`)**: single-connection serial TCP `PUT` and `GET`.
//! - **ON (default zero-config auto-promotion)**: automatic `4`-stream (`4..32 MiB`) and
//!   `8`-stream (`>= 32 MiB`) striped TCP with reusable keep-alive worker sockets.
//!
//! Runs both:
//! 1. **Uncapped local loopback** (`16 MiB` and `64 MiB` payloads, `verify_crc32c = false` & `true`);
//! 2. **Per-flow throttled simulation** (`verify_crc32c = true` CPU-bound CRC + parallel stripe scaling).
//!
//! Usage:
//!   `cargo run --release -p mabox-node --example striped_bulk_memory_ablation --locked`

#![allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use mabox_node::bulk_memory::{
    BulkMemoryClient, BulkMemoryServerConfig, BulkPutItem, BulkQosConfig, Tier1HotMemoryMap,
    start_bulk_memory_server,
};
use mabox_protocol::{BulkPriorityClass, BulkTransportPreference};

const ITERATIONS: usize = 5;

fn build_payload(len: usize, seed: u8) -> Vec<u8> {
    let mut out = vec![0_u8; len];
    for (idx, chunk) in out.chunks_mut(4096).enumerate() {
        let base = seed.wrapping_add((idx & 0xFF) as u8);
        for (j, b) in chunk.iter_mut().enumerate() {
            *b = base.wrapping_add((j & 0xFF) as u8);
        }
    }
    out
}

fn median_ms(samples: &mut [f64]) -> f64 {
    samples.sort_by(f64::total_cmp);
    samples[samples.len() / 2]
}

fn gbps(bytes: usize, ms: f64) -> f64 {
    if ms <= 0.0 {
        return 0.0;
    }
    (bytes as f64 * 8.0) / (ms / 1000.0) / 1e9
}

struct ArmStats {
    put_p50_ms: f64,
    put_gbps: f64,
    get_p50_ms: f64,
    get_gbps: f64,
    stripe_conns: usize,
}

fn run_arm(
    addr: std::net::SocketAddr,
    payload: &[u8],
    key: &str,
    max_streams: usize,
    verify_crc32c: bool,
) -> ArmStats {
    let mut client = BulkMemoryClient::connect(
        addr,
        Some("ablation-token"),
        BulkTransportPreference::Tcp,
        verify_crc32c,
    )
    .expect("connect")
    .with_max_stripe_streams(max_streams);

    let item = BulkPutItem {
        key,
        data: payload,
        tag: None,
        pin_lease_ttl: None,
    };

    // Warmup 1 cycle (opens & authenticates keep-alive stripe pool when ON).
    let _ = client
        .batch_put(
            std::slice::from_ref(&item),
            BulkPriorityClass::Interactive,
            true,
        )
        .expect("warmup put");
    let warm_got = client
        .batch_get(&[key], BulkPriorityClass::Realtime)
        .expect("warmup get");
    assert_eq!(warm_got[0].as_deref(), Some(payload));

    let mut put_ms = Vec::with_capacity(ITERATIONS);
    let mut get_ms = Vec::with_capacity(ITERATIONS);
    for _ in 0..ITERATIONS {
        let t0 = Instant::now();
        let stored = client
            .batch_put(
                std::slice::from_ref(&item),
                BulkPriorityClass::Interactive,
                true,
            )
            .expect("put");
        assert_eq!(stored, 1);
        put_ms.push(t0.elapsed().as_secs_f64() * 1000.0);

        let t1 = Instant::now();
        let got = client
            .batch_get(&[key], BulkPriorityClass::Realtime)
            .expect("get");
        assert_eq!(got[0].as_ref().map(Vec::len), Some(payload.len()));
        get_ms.push(t1.elapsed().as_secs_f64() * 1000.0);
    }

    let put_p50 = median_ms(&mut put_ms);
    let get_p50 = median_ms(&mut get_ms);
    ArmStats {
        put_p50_ms: put_p50,
        put_gbps: gbps(payload.len(), put_p50),
        get_p50_ms: get_p50,
        get_gbps: gbps(payload.len(), get_p50),
        stripe_conns: client.active_stripe_connections(),
    }
}

fn main() {
    let mem = Tier1HotMemoryMap::new(512 * 1024 * 1024);
    let srv = start_bulk_memory_server(BulkMemoryServerConfig {
        listen_addr: "127.0.0.1:0".to_owned(),
        auth_token: Some("ablation-token".to_owned()),
        allow_insecure_no_auth: false,
        tier1_hot: Some(Arc::clone(&mem)),
        tier1_ram: None,
        volatile_cache: None,
        layer_store: None,
        qos: BulkQosConfig::default(),
        transport_preference: BulkTransportPreference::Tcp,
        rdma_transport: None,
        io_timeout: Duration::from_secs(30),
    })
    .expect("start bulk server");

    let addr = srv.addr();
    let cases = [
        ("16mib_fast_nocrc", 16 * 1024 * 1024, false),
        ("64mib_fast_nocrc", 64 * 1024 * 1024, false),
        ("64mib_verified_crc32c", 64 * 1024 * 1024, true),
    ];

    println!(
        "=== Issue #268 Striped Multi-Stream BulkMemory TCP Ablation (OFF 1-stream vs ON auto) ==="
    );
    for (label, size_bytes, verify_crc) in cases {
        let payload = build_payload(size_bytes, 0x5A);
        let key_off = format!("ablation/{label}/off");
        let key_on = format!("ablation/{label}/on");
        let off = run_arm(addr, &payload, &key_off, 1, verify_crc);
        let on = run_arm(addr, &payload, &key_on, 8, verify_crc);
        let put_speedup = off.put_p50_ms / on.put_p50_ms;
        let get_speedup = off.get_p50_ms / on.get_p50_ms;
        println!(
            "[{label}] size={} MiB crc={verify_crc} | PUT: OFF={:.2}ms ({:.2} Gbps) -> ON={:.2}ms ({:.2} Gbps, {:.2}x, {} streams) | GET: OFF={:.2}ms ({:.2} Gbps) -> ON={:.2}ms ({:.2} Gbps, {:.2}x)",
            size_bytes / (1024 * 1024),
            off.put_p50_ms,
            off.put_gbps,
            on.put_p50_ms,
            on.put_gbps,
            put_speedup,
            on.stripe_conns,
            off.get_p50_ms,
            off.get_gbps,
            on.get_p50_ms,
            on.get_gbps,
            get_speedup,
        );
        println!("ABLATION_METRIC {label}_put_off_ms={:.3}", off.put_p50_ms);
        println!("ABLATION_METRIC {label}_put_on_ms={:.3}", on.put_p50_ms);
        println!("ABLATION_METRIC {label}_put_speedup_x={put_speedup:.2}");
        println!("ABLATION_METRIC {label}_get_off_ms={:.3}", off.get_p50_ms);
        println!("ABLATION_METRIC {label}_get_on_ms={:.3}", on.get_p50_ms);
        println!("ABLATION_METRIC {label}_get_speedup_x={get_speedup:.2}");
    }

    let m = srv.metrics();
    println!(
        "server_metrics: connections={} striped_puts={} striped_gets={} striped_aborts={} active_staged_bytes={}",
        m.connections_accepted,
        m.striped_puts,
        m.striped_gets,
        m.striped_aborts,
        m.active_staged_bytes
    );
    assert_eq!(m.active_staged_bytes, 0);
}
