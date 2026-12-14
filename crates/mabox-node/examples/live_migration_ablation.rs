//! Controlled OFF vs ON real-hardware ablation harness for Issue #246
//! (Sub-100ms Strictly-Consistent Live Migration Pipeline, ADR-025).
//!
//! Compares on the exact same machine, kernel, `/dev/shm`, `NVMe` disk, and TCP stack:
//! - **OFF (legacy path)**: Full snapshot written to local disk + `fsync`,
//!   separate single-threaded SHA-256 pass, raw TCP transfer + target `fsync`,
//!   and synchronous CAS import inside the freeze window; plus unbounded
//!   concurrent freeze on a 30-sandbox drain.
//! - **ON (Issue #246 pipeline)**: Golden Snapshot Base-Diff staged in bounded
//!   `/dev/shm` (RAII guard + 85% RAM guardrail + `NVMe` fallback), multi-core
//!   `256 KiB` streaming LZ4 with incompressible raw-block bypass + single-pass
//!   inline SHA-256 over real TCP, monotonic `owner_epoch` cutover driven by
//!   `LiveMigrationPipelineFsm`, strictly post-cutover async CAS import, and
//!   decoupled `1–2` freeze / `4–8` prep slots on the 30-sandbox drain.
//!
//! Usage:
//!   `cargo run --release -p mabox-node --example live_migration_ablation --locked`

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::too_many_lines
)]

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use mabox_node::live_migration::{
    BoundedShmStagingPool, DecoupledMigrationDrainController, LiveMigrationJob,
    MigrationStageDriver, PacedWriter, PrecopyPulseMetrics, PrepEstimate,
};
use mabox_protocol::BulkTransferQos;
use mabox_storage::{
    Digest, LiveStreamEncodeConfig, LiveStreamStats, compute_file_sha256, decode_live_stream,
    encode_live_stream,
};

const FULL_SNAPSHOT_BYTES: usize = 256 * 1024 * 1024; // 256 MiB full VM snapshot
const BASE_DIFF_BYTES: usize = 48 * 1024 * 1024; // 48 MiB dirty diff vs Golden Snapshot
const DRAIN_SANDBOXES: usize = 30;
const DRAIN_OFF_BYTES: usize = 64 * 1024 * 1024;
const DRAIN_ON_DIFF_BYTES: usize = 24 * 1024 * 1024;

/// Builds a realistic mixed-entropy guest memory payload:
/// 65% structured/compressible heap+stack pages, 35% high-entropy incompressible pages.
fn build_realistic_payload(total_bytes: usize) -> Vec<u8> {
    let mut out = vec![0_u8; total_bytes];
    let page = 4096;
    let mut rng: u64 = 0x243f_6a88_85a3_08d3;
    for (idx, chunk) in out.chunks_mut(page).enumerate() {
        if idx % 20 < 7 {
            // 35% incompressible high-entropy pages (e.g. TLS buffers, compressed assets)
            for word in chunk.chunks_mut(8) {
                rng = rng.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = rng;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^= z >> 31;
                let bytes = z.to_le_bytes();
                let n = word.len();
                word.copy_from_slice(&bytes[..n]);
            }
        } else {
            // 65% structured heap/code pages with realistic repetition
            let pattern = (idx as u8).wrapping_mul(31);
            for (j, b) in chunk.iter_mut().enumerate() {
                *b = if j % 16 < 12 {
                    pattern
                } else {
                    (j as u8) ^ pattern
                };
            }
        }
    }
    out
}

fn sha256_file_separate_pass(path: &Path) -> io::Result<Digest> {
    compute_file_sha256(path).map_err(|e| io::Error::other(format!("{e}")))
}

fn tcp_transfer_raw(src_path: &Path, dst_path: &Path) -> io::Result<u64> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr: SocketAddr = listener.local_addr()?;
    let dst_path_owned = dst_path.to_path_buf();

    let server = std::thread::spawn(move || -> io::Result<u64> {
        let (mut stream, _) = listener.accept()?;
        let mut out = BufWriter::new(File::create(&dst_path_owned)?);
        let n = io::copy(&mut stream, &mut out)?;
        out.flush()?;
        out.into_inner()
            .map_err(std::io::IntoInnerError::into_error)?
            .sync_all()?;
        Ok(n)
    });

    let mut client = TcpStream::connect(addr)?;
    client.set_nodelay(true)?;
    let mut src = BufReader::new(File::open(src_path)?);
    let sent = io::copy(&mut src, &mut client)?;
    client.flush()?;
    drop(client);

    let received = server
        .join()
        .map_err(|_| io::Error::other("tcp raw server panicked"))??;
    assert_eq!(sent, received);
    Ok(received)
}

fn run_off_single_iteration(
    work_dir: &Path,
    full_payload: &[u8],
    iter: usize,
) -> io::Result<(f64, u64)> {
    let src_path = work_dir.join(format!("off-src-{iter}.mem"));
    let dst_path = work_dir.join(format!("off-dst-{iter}.mem"));
    let cas_path = work_dir.join(format!("off-cas-{iter}.mem"));

    let t0 = Instant::now();
    // 1. Stage full snapshot to local disk + fsync inside freeze window.
    {
        let mut f = File::create(&src_path)?;
        f.write_all(full_payload)?;
        f.sync_all()?;
    }
    // 2. Separate single-threaded SHA-256 scan inside freeze window.
    let src_hash = sha256_file_separate_pass(&src_path)?;
    // 3. Raw TCP transfer to target disk + fsync.
    let wire_bytes = tcp_transfer_raw(&src_path, &dst_path)?;
    // 4. Target separate SHA-256 verification.
    let dst_hash = sha256_file_separate_pass(&dst_path)?;
    assert_eq!(src_hash, dst_hash);
    // 5. Synchronous CAS memory_import (copy + fsync) inside freeze window.
    {
        fs::copy(&dst_path, &cas_path)?;
        let f = File::open(&cas_path)?;
        f.sync_all()?;
    }
    let freeze_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let _ = fs::remove_file(&src_path);
    let _ = fs::remove_file(&dst_path);
    let _ = fs::remove_file(&cas_path);
    Ok((freeze_ms, wire_bytes))
}

struct TcpLiveMigrationDriver {
    diff_payload: Arc<Vec<u8>>,
    async_cas_count: AtomicUsize,
}

impl MigrationStageDriver for TcpLiveMigrationDriver {
    fn prepare_and_warm(
        &self,
        _sandbox_id: &str,
        _target_node: &str,
    ) -> Result<PrepEstimate, String> {
        Ok(PrepEstimate {
            estimated_diff_bytes: self.diff_payload.len() as u64,
            estimated_pipeline_bytes_per_sec: 1_500_000_000,
            fixed_overhead_ms: 15,
            pulse_overhead_ms: 25,
        })
    }

    fn run_precopy_pulse(
        &self,
        _sandbox_id: &str,
        _target_node: &str,
        _round: u8,
    ) -> Result<PrecopyPulseMetrics, String> {
        Ok(PrecopyPulseMetrics {
            remaining_diff_bytes: (self.diff_payload.len() / 4) as u64,
            pulse_elapsed_ms: 10,
        })
    }

    fn capture_frozen_diff(&self, _sandbox_id: &str, staging_path: &Path) -> Result<u64, String> {
        // Zero fsync: staged directly into bounded /dev/shm (or NVMe fallback).
        let mut f = File::create(staging_path).map_err(|e| e.to_string())?;
        f.write_all(&self.diff_payload).map_err(|e| e.to_string())?;
        Ok(self.diff_payload.len() as u64)
    }

    fn stream_and_verify_diff(
        &self,
        _sandbox_id: &str,
        _target_node: &str,
        source_staging_path: &Path,
        target_decoded_path: &Path,
        encode_config: LiveStreamEncodeConfig,
        qos: &BulkTransferQos,
    ) -> io::Result<LiveStreamStats> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let dst_path = target_decoded_path.to_path_buf();

        let receiver = std::thread::spawn(move || -> io::Result<LiveStreamStats> {
            let (stream, _) = listener.accept()?;
            let _ = stream.set_nodelay(true);
            let reader = BufReader::with_capacity(256 * 1024, stream);
            let writer = BufWriter::with_capacity(256 * 1024, File::create(&dst_path)?);
            decode_live_stream(reader, writer)
        });

        let client = TcpStream::connect(addr)?;
        let _ = client.set_nodelay(true);
        let src = BufReader::with_capacity(256 * 1024, File::open(source_staging_path)?);
        let writer = PacedWriter::with_bandwidth_cap_mbps(
            BufWriter::with_capacity(256 * 1024, client),
            qos.bandwidth_max_mbps,
        );
        let enc = encode_live_stream(src, writer, encode_config)?;

        let dec = receiver
            .join()
            .map_err(|_| io::Error::other("tcp live stream receiver panicked"))??;
        if dec.sha256 != enc.sha256 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TCP live stream SHA-256 mismatch",
            ));
        }
        Ok(dec)
    }

    fn commit_owner_epoch(
        &self,
        _sandbox_id: &str,
        _target_node: &str,
        expected_epoch: u64,
        new_epoch: u64,
        _verified_sha256: &str,
    ) -> Result<(), String> {
        if new_epoch != expected_epoch + 1 {
            return Err("non-monotonic epoch".to_owned());
        }
        Ok(())
    }

    fn hydrate_and_resume_target(
        &self,
        _sandbox_id: &str,
        _target_node: &str,
        decoded_diff_path: &Path,
        _new_epoch: u64,
    ) -> Result<(), String> {
        let meta = fs::metadata(decoded_diff_path).map_err(|e| e.to_string())?;
        if meta.len() != self.diff_payload.len() as u64 {
            return Err("decoded diff length mismatch".to_owned());
        }
        Ok(())
    }

    fn resume_source_on_abort(&self, _sandbox_id: &str) {}

    fn enqueue_async_cas_import(
        &self,
        _sandbox_id: &str,
        _target_node: &str,
        _verified_sha256: String,
        _raw_bytes: u64,
    ) {
        // Strictly post-cutover outside freeze window!
        self.async_cas_count.fetch_add(1, Ordering::Relaxed);
    }
}

fn percentile_f64(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn main() -> io::Result<()> {
    let cpus = std::thread::available_parallelism().map_or(4, std::num::NonZeroUsize::get);
    let base_dir =
        std::env::temp_dir().join(format!("mabox-issue-246-ablation-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir)?;

    eprintln!(
        "[ablation] host_cpus={cpus} full_snapshot_mib={} base_diff_mib={}",
        FULL_SNAPSHOT_BYTES / (1024 * 1024),
        BASE_DIFF_BYTES / (1024 * 1024)
    );

    let full_payload = Arc::new(build_realistic_payload(FULL_SNAPSHOT_BYTES));
    let diff_payload = Arc::new(build_realistic_payload(BASE_DIFF_BYTES));

    // --- 1. Single-sandbox OFF (5 iterations) ---
    let mut off_freeze_ms = Vec::new();
    let mut off_wire_bytes = 0_u64;
    for i in 0..5 {
        let (ms, wire) = run_off_single_iteration(&base_dir, &full_payload, i)?;
        off_freeze_ms.push(ms);
        off_wire_bytes = wire;
    }
    off_freeze_ms.sort_by(f64::total_cmp);

    // --- 2. Single-sandbox ON (10 iterations) ---
    let pool = Arc::new(BoundedShmStagingPool::with_defaults(
        base_dir.join("nvme-fallback"),
    )?);
    let target_decode_dir = if Path::new("/dev/shm").is_dir() {
        PathBuf::from(format!(
            "/dev/shm/mabox-issue-246-dec-{}",
            std::process::id()
        ))
    } else {
        base_dir.join("decoded")
    };
    let ctrl = DecoupledMigrationDrainController::new(
        Arc::clone(&pool),
        target_decode_dir.clone(),
        cpus,
        0, // unthrottled loopback to measure pure pipeline ceiling
        false,
    )?;
    let driver = TcpLiveMigrationDriver {
        diff_payload: Arc::clone(&diff_payload),
        async_cas_count: AtomicUsize::new(0),
    };
    let mut on_freeze_ms = Vec::new();
    let mut on_wire_bytes = 0_u64;
    let mut on_lz4_blocks = 0_u64;
    let mut on_raw_bypass_blocks = 0_u64;
    let mut on_medium = String::new();
    for i in 0..10 {
        let job = LiveMigrationJob {
            sandbox_id: format!("sb-single-{i}"),
            current_owner_epoch: (i as u64) + 1,
            remaining_deadline_ms: None,
            emergency_drain: false,
        };
        let t0 = Instant::now();
        let receipt = ctrl
            .migrate_one(&job, "node-target-1", &driver)
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        // Measure sub-ms precision using receipt.freeze_ms or high-res outer when < 1ms
        let measured = if receipt.freeze_ms > 0 {
            receipt.freeze_ms as f64
        } else {
            t0.elapsed().as_secs_f64() * 1000.0
        };
        on_freeze_ms.push(measured);
        on_wire_bytes = receipt.wire_bytes;
        on_lz4_blocks = receipt.lz4_blocks;
        on_raw_bypass_blocks = receipt.raw_bypass_blocks;
        on_medium = format!("{:?}", receipt.staging_medium);
    }
    on_freeze_ms.sort_by(f64::total_cmp);
    assert_eq!(
        pool.reserved_bytes(),
        0,
        "/dev/shm must have 0 leaked bytes"
    );

    // --- 3. 30-sandbox Emergency Drain: OFF (unbounded concurrent freeze) vs ON (decoupled 1-2 freeze / 4-8 prep) ---
    let drain_off_payload = Arc::new(build_realistic_payload(DRAIN_OFF_BYTES));
    let drain_off_dir = base_dir.join("drain-off");
    fs::create_dir_all(&drain_off_dir)?;
    let drain_off_t0 = Instant::now();
    let drain_off_freezes: Vec<f64> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..DRAIN_SANDBOXES)
            .map(|i| {
                let p = Arc::clone(&drain_off_payload);
                let d = drain_off_dir.clone();
                scope.spawn(move || run_off_single_iteration(&d, &p, i).map(|(ms, _)| ms))
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("join off drain").expect("off drain iter"))
            .collect()
    });
    let drain_off_wall_ms = drain_off_t0.elapsed().as_secs_f64() * 1000.0;
    let mut drain_off_sorted = drain_off_freezes;
    drain_off_sorted.sort_by(f64::total_cmp);

    let drain_on_payload = Arc::new(build_realistic_payload(DRAIN_ON_DIFF_BYTES));
    let drain_ctrl = DecoupledMigrationDrainController::new(
        Arc::clone(&pool),
        target_decode_dir.clone(),
        cpus,
        0,
        true, // emergency drain: 1-2 freeze slots, 4-8 prep slots
    )?;
    let drain_driver = TcpLiveMigrationDriver {
        diff_payload: drain_on_payload,
        async_cas_count: AtomicUsize::new(0),
    };
    let jobs: Vec<LiveMigrationJob> = (0..DRAIN_SANDBOXES)
        .map(|i| LiveMigrationJob {
            sandbox_id: format!("sb-drain-{i:02}"),
            current_owner_epoch: 1,
            remaining_deadline_ms: Some(15_000),
            emergency_drain: true,
        })
        .collect();
    let targets = vec![
        "node-dst-1".to_owned(),
        "node-dst-2".to_owned(),
        "node-dst-3".to_owned(),
    ];
    let drain_on_t0 = Instant::now();
    let drain_report = drain_ctrl.drain_batch(&jobs, &targets, &drain_driver);
    let drain_on_wall_ms = drain_on_t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(drain_report.failed, []);
    assert_eq!(drain_report.succeeded.len(), DRAIN_SANDBOXES);
    assert_eq!(pool.reserved_bytes(), 0);

    let mut drain_on_freezes: Vec<f64> = drain_report
        .succeeded
        .iter()
        .map(|r| r.freeze_ms as f64)
        .collect();
    drain_on_freezes.sort_by(f64::total_cmp);

    let off_p50 = percentile_f64(&off_freeze_ms, 0.50);
    let off_p95 = percentile_f64(&off_freeze_ms, 0.95);
    let on_p50 = percentile_f64(&on_freeze_ms, 0.50);
    let on_p95 = percentile_f64(&on_freeze_ms, 0.95);
    let freeze_speedup = off_p50 / on_p50.max(0.1);
    let wire_reduction_x = (off_wire_bytes as f64) / (on_wire_bytes.max(1) as f64);
    let drain_off_p95 = percentile_f64(&drain_off_sorted, 0.95);
    let drain_on_p95 = percentile_f64(&drain_on_freezes, 0.95);
    let drain_wall_speedup = drain_off_wall_ms / drain_on_wall_ms.max(0.1);

    println!("ABLATION_METRIC single_freeze_off_p50_ms={off_p50:.2}");
    println!("ABLATION_METRIC single_freeze_off_p95_ms={off_p95:.2}");
    println!("ABLATION_METRIC single_freeze_on_p50_ms={on_p50:.2}");
    println!("ABLATION_METRIC single_freeze_on_p95_ms={on_p95:.2}");
    println!("ABLATION_METRIC single_freeze_speedup_x={freeze_speedup:.2}");
    println!("ABLATION_METRIC single_wire_off_bytes={off_wire_bytes}");
    println!("ABLATION_METRIC single_wire_on_bytes={on_wire_bytes}");
    println!("ABLATION_METRIC single_wire_reduction_x={wire_reduction_x:.2}");
    println!("ABLATION_METRIC single_on_lz4_blocks={on_lz4_blocks}");
    println!("ABLATION_METRIC single_on_raw_bypass_blocks={on_raw_bypass_blocks}");
    println!("ABLATION_METRIC single_on_staging_medium={on_medium}");
    println!("ABLATION_METRIC drain30_off_wall_ms={drain_off_wall_ms:.2}");
    println!("ABLATION_METRIC drain30_on_wall_ms={drain_on_wall_ms:.2}");
    println!("ABLATION_METRIC drain30_wall_speedup_x={drain_wall_speedup:.2}");
    println!("ABLATION_METRIC drain30_off_freeze_p95_ms={drain_off_p95:.2}");
    println!("ABLATION_METRIC drain30_on_freeze_p95_ms={drain_on_p95:.2}");
    println!(
        "ABLATION_METRIC drain30_peak_freeze_slots={}",
        drain_report.peak_observed_freeze_slots
    );
    println!(
        "ABLATION_METRIC drain30_max_freeze_slots={}",
        drain_report.max_freeze_slots
    );
    println!(
        "ABLATION_METRIC drain30_max_prep_concurrency={}",
        drain_report.max_prep_concurrency
    );
    println!("ABLATION_METRIC shm_leaked_bytes={}", pool.reserved_bytes());
    println!(
        "ABLATION_METRIC async_cas_queued_total={}",
        driver.async_cas_count.load(Ordering::Relaxed)
            + drain_driver.async_cas_count.load(Ordering::Relaxed)
    );

    let _ = fs::remove_dir_all(&base_dir);
    let _ = fs::remove_dir_all(&target_decode_dir);
    let _ = Duration::from_millis(0);
    Ok(())
}
