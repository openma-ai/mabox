//! Controlled OFF vs ON real-hardware Linux KVM ablation for Issue #350 Step 1:
//! Bounded Asynchronous `evict_paused_sandbox` Reaping (`INV-S53`, `INV-L41`).
//!
//! Ignored in ordinary CI because it boots real Firecracker microVMs over
//! `/dev/kvm`. Run on a Linux KVM host via:
//!
//! ```text
//! MABOX_FIRECRACKER_BIN=... MABOX_KERNEL_IMAGE=... MABOX_ROOTFS=... \
//!   cargo test --release --locked -p mabox-node --test issue_350_async_reap_ablation -- --ignored --nocapture
//! ```

use std::env;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use mabox_core::{SandboxId, SandboxSpec};
use mabox_node::{
    CheckpointRef, ExecRequest, FirecrackerRuntime, FirecrackerRuntimeConfig, GuestExecResult,
    NodeAgent, NodeError, RuntimeControl,
};

fn required_path(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("{name} must point to a Linux Firecracker artifact"))
}

fn build_config(
    firecracker_bin: &str,
    kernel_image: &str,
    state_dir: &Path,
    async_evict_reap: bool,
    ublk_lazy_rootfs: bool,
) -> FirecrackerRuntimeConfig {
    let mut cfg = FirecrackerRuntimeConfig::new(firecracker_bin, kernel_image, state_dir);
    cfg.evict_on_pause = true;
    cfg.async_evict_reap = async_evict_reap;
    cfg.incremental_snapshots = true;
    cfg.uffd_lazy_memory = true;
    cfg.ublk_lazy_rootfs = ublk_lazy_rootfs;
    if let Ok(boot_args) = env::var("MABOX_BOOT_ARGS")
        && !boot_args.trim().is_empty()
    {
        cfg.boot_args = boot_args;
    }
    cfg
}

fn exec_shell<R>(
    agent: &mut NodeAgent<R>,
    id: &SandboxId,
    request_id: u64,
    command: &str,
) -> Result<GuestExecResult, NodeError<R::Error>>
where
    R: RuntimeControl,
    R::Error: std::fmt::Display,
{
    agent.exec(
        id,
        &ExecRequest {
            request_id,
            program: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), command.to_owned()],
            cwd: None,
            ..ExecRequest::default()
        },
    )
}

fn exec_shell_when_ready<R>(
    agent: &mut NodeAgent<R>,
    id: &SandboxId,
    request_id: u64,
    command: &str,
    timeout: Duration,
) -> Result<GuestExecResult, NodeError<R::Error>>
where
    R: RuntimeControl,
    R::Error: std::fmt::Display,
{
    let deadline = Instant::now() + timeout;
    loop {
        match exec_shell(agent, id, request_id, command) {
            Ok(res) => return Ok(res),
            Err(_) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(err) => return Err(err),
        }
    }
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn percentile_ms(samples: &[f64], pct: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let idx = ((pct / 100.0) * ((sorted.len() - 1) as f64)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

#[allow(clippy::cast_precision_loss)]
fn mean_ms(samples: &[f64]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    samples.iter().sum::<f64>() / (samples.len() as f64)
}

fn count_reaping_tombstones(state_dir: &Path) -> usize {
    let dir = state_dir
        .join("sandboxes")
        .join(mabox_core::fsm::node::REAPING_TOMBSTONE_SUBDIR);
    fs::read_dir(dir).map_or(0, |entries| entries.flatten().count())
}

fn count_reaping_pins(state_dir: &Path) -> usize {
    let dir = state_dir.join("storage").join("pins");
    fs::read_dir(dir).map_or(0, |entries| {
        entries
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("reaping-"))
            .count()
    })
}

struct ModeBenchResult {
    pause_ms: Vec<f64>,
    resume_ms: Vec<f64>,
    exec_ms: Vec<f64>,
    enqueued_total: u64,
    completed_total: u64,
    sync_fallbacks_total: u64,
    leftover_tombstones: usize,
    leftover_reaping_pins: usize,
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn run_cycles(
    label: &str,
    firecracker_bin: &str,
    kernel_image: &str,
    rootfs: &str,
    state_dir: &Path,
    async_evict_reap: bool,
    ublk_lazy_rootfs: bool,
    warmup: usize,
    measured: usize,
) -> ModeBenchResult {
    let _ = fs::remove_dir_all(state_dir);
    fs::create_dir_all(state_dir).expect("mkdir state_dir");

    let cfg = build_config(
        firecracker_bin,
        kernel_image,
        state_dir,
        async_evict_reap,
        ublk_lazy_rootfs,
    );
    let runtime = FirecrackerRuntime::new(cfg);
    let mut agent = NodeAgent::new(runtime);
    let id = SandboxId::new(format!("sb-350-{label}")).expect("sandbox id");
    let spec = SandboxSpec {
        image_ref: rootfs.to_owned(),
        vcpu_count: 2,
        memory_mib: 512,
        hard_ttl: None,
        lease_ttl: None,
        renewal_window: Duration::from_secs(30),
    };

    agent.create(&id, &spec).expect("create microVM");
    let ready = exec_shell_when_ready(
        &mut agent,
        &id,
        0,
        "dd if=/dev/urandom of=/dev/shm/work.bin bs=1M count=8 status=none && echo ready",
        Duration::from_secs(15),
    )
    .expect("guest boot ready");
    assert_eq!(ready.exit_code, 0);

    let mut pause_ms = Vec::with_capacity(measured);
    let mut resume_ms = Vec::with_capacity(measured);
    let mut exec_ms = Vec::with_capacity(measured);
    let mut req_id = 1_u64;

    for iter in 0..(warmup + measured) {
        let cp = CheckpointRef::new(format!("cp-{label}-{iter}"));
        let p0 = Instant::now();
        agent.pause(&id, cp).expect("pause + evict_on_pause");
        let p_ms = p0.elapsed().as_secs_f64() * 1000.0;

        let r0 = Instant::now();
        agent.resume(&id).expect("immediate resume");
        let r_ms = r0.elapsed().as_secs_f64() * 1000.0;

        let e0 = Instant::now();
        let out = exec_shell(
            &mut agent,
            &id,
            req_id,
            &format!("echo tick-{iter} >> /dev/shm/ticks.log && test -f /dev/shm/work.bin"),
        )
        .expect("post-resume exec");
        let e_ms = e0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(
            out.exit_code,
            0,
            "post-resume exec failed on iter={iter}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        req_id += 1;

        if iter >= warmup {
            pause_ms.push(p_ms);
            resume_ms.push(r_ms);
            exec_ms.push(e_ms);
        }
    }

    let lines = exec_shell(&mut agent, &id, req_id, "wc -l < /dev/shm/ticks.log")
        .expect("verify tick persistence across all pause/resume cycles");
    assert_eq!(lines.exit_code, 0);
    let expected_lines = (warmup + measured).to_string();
    assert_eq!(
        String::from_utf8_lossy(&lines.stdout).trim(),
        expected_lines,
        "guest RAM state must remain lossless across every pause/resume cycle"
    );

    agent.runtime_mut().wait_for_async_reaper_idle();
    let stats = agent.runtime_mut().async_reaper_stats();
    assert_eq!(stats.queued, 0, "all async reap jobs must drain to 0");
    assert_eq!(stats.accounted_reaping_bytes, 0);
    if async_evict_reap {
        assert_eq!(
            stats.enqueued_total,
            (warmup + measured) as u64,
            "every cycle should enqueue onto async reaper under low host RAM"
        );
        assert_eq!(stats.completed_total, stats.enqueued_total);
        assert_eq!(stats.sync_fallbacks_total, 0);
    } else {
        assert_eq!(stats.enqueued_total, 0);
        assert_eq!(stats.sync_fallbacks_total, (warmup + measured) as u64);
    }

    agent.destroy(&id).expect("destroy microVM");
    drop(agent);

    let leftover_tombstones = count_reaping_tombstones(state_dir);
    let leftover_reaping_pins = count_reaping_pins(state_dir);
    assert_eq!(leftover_tombstones, 0, "zero .reaping tombstones may leak");
    assert_eq!(leftover_reaping_pins, 0, "zero reaping-* pins may leak");
    let _ = fs::remove_dir_all(state_dir);

    ModeBenchResult {
        pause_ms,
        resume_ms,
        exec_ms,
        enqueued_total: stats.enqueued_total,
        completed_total: stats.completed_total,
        sync_fallbacks_total: stats.sync_fallbacks_total,
        leftover_tombstones,
        leftover_reaping_pins,
    }
}

#[test]
#[ignore = "requires Linux KVM, Firecracker, kernel, and guest rootfs"]
#[allow(clippy::too_many_lines)]
fn issue_350_step1_async_evict_reap_off_vs_on_and_100_rapid_cycles() {
    let firecracker_bin = required_path("MABOX_FIRECRACKER_BIN");
    let kernel_image = required_path("MABOX_KERNEL_IMAGE");
    let rootfs = required_path("MABOX_ROOTFS");
    let base_dir = env::var("MABOX_TEST_STATE_DIR")
        .unwrap_or_else(|_| format!("/tmp/mabox-350-s1-ablation-{}", std::process::id()));
    let base = Path::new(&base_dir);
    fs::create_dir_all(base).expect("mkdir base_dir");

    let measured_cycles: usize = env::var("MABOX_350_MEASURED_CYCLES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20);
    let stress_cycles: usize = env::var("MABOX_350_STRESS_CYCLES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100);

    let off = run_cycles(
        "off",
        &firecracker_bin,
        &kernel_image,
        &rootfs,
        &base.join("off"),
        false,
        false,
        2,
        measured_cycles,
    );
    let on = run_cycles(
        "on",
        &firecracker_bin,
        &kernel_image,
        &rootfs,
        &base.join("on"),
        true,
        false,
        2,
        measured_cycles,
    );
    let stress = run_cycles(
        "stress100",
        &firecracker_bin,
        &kernel_image,
        &rootfs,
        &base.join("stress"),
        true,
        false,
        0,
        stress_cycles,
    );
    let ublk_off = run_cycles(
        "ublk-off",
        &firecracker_bin,
        &kernel_image,
        &rootfs,
        &base.join("ublk-off"),
        false,
        true,
        1,
        5,
    );
    let ublk_on = run_cycles(
        "ublk-on",
        &firecracker_bin,
        &kernel_image,
        &rootfs,
        &base.join("ublk-on"),
        true,
        true,
        1,
        5,
    );

    let summary = serde_json::json!({
        "measured_cycles": measured_cycles,
        "off_sync_evict": {
            "pause_p50_ms": percentile_ms(&off.pause_ms, 50.0),
            "pause_p95_ms": percentile_ms(&off.pause_ms, 95.0),
            "pause_mean_ms": mean_ms(&off.pause_ms),
            "resume_p50_ms": percentile_ms(&off.resume_ms, 50.0),
            "resume_p95_ms": percentile_ms(&off.resume_ms, 95.0),
            "exec_p50_ms": percentile_ms(&off.exec_ms, 50.0),
            "enqueued_total": off.enqueued_total,
            "sync_fallbacks_total": off.sync_fallbacks_total,
            "leftover_tombstones": off.leftover_tombstones,
            "leftover_reaping_pins": off.leftover_reaping_pins
        },
        "on_async_reap": {
            "pause_p50_ms": percentile_ms(&on.pause_ms, 50.0),
            "pause_p95_ms": percentile_ms(&on.pause_ms, 95.0),
            "pause_mean_ms": mean_ms(&on.pause_ms),
            "resume_p50_ms": percentile_ms(&on.resume_ms, 50.0),
            "resume_p95_ms": percentile_ms(&on.resume_ms, 95.0),
            "exec_p50_ms": percentile_ms(&on.exec_ms, 50.0),
            "enqueued_total": on.enqueued_total,
            "completed_total": on.completed_total,
            "sync_fallbacks_total": on.sync_fallbacks_total,
            "leftover_tombstones": on.leftover_tombstones,
            "leftover_reaping_pins": on.leftover_reaping_pins
        },
        "rapid_pause_resume_stress": {
            "cycles": stress_cycles,
            "pause_p50_ms": percentile_ms(&stress.pause_ms, 50.0),
            "pause_p95_ms": percentile_ms(&stress.pause_ms, 95.0),
            "resume_p50_ms": percentile_ms(&stress.resume_ms, 50.0),
            "resume_p95_ms": percentile_ms(&stress.resume_ms, 95.0),
            "enqueued_total": stress.enqueued_total,
            "completed_total": stress.completed_total,
            "sync_fallbacks_total": stress.sync_fallbacks_total,
            "leftover_tombstones": stress.leftover_tombstones,
            "leftover_reaping_pins": stress.leftover_reaping_pins
        },
        "ublk_cow_off_sync_evict": {
            "cycles": 5,
            "pause_p50_ms": percentile_ms(&ublk_off.pause_ms, 50.0),
            "resume_p50_ms": percentile_ms(&ublk_off.resume_ms, 50.0),
            "sync_fallbacks_total": ublk_off.sync_fallbacks_total,
            "leftover_tombstones": ublk_off.leftover_tombstones
        },
        "ublk_cow_on_async_reap": {
            "cycles": 5,
            "pause_p50_ms": percentile_ms(&ublk_on.pause_ms, 50.0),
            "resume_p50_ms": percentile_ms(&ublk_on.resume_ms, 50.0),
            "enqueued_total": ublk_on.enqueued_total,
            "completed_total": ublk_on.completed_total,
            "leftover_tombstones": ublk_on.leftover_tombstones
        }
    });
    println!("ISSUE_350_S1_ABLATION_JSON={summary}");
    let _ = fs::remove_dir_all(base);
}
