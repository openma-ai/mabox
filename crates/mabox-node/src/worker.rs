//! Unified consistent-hash sharded node worker shared by both cloud
//! `mabox-node-agent` (`HttpControlTransport`) and embedded local `mabox dev`
//! (`DirectControlTransport`).
//!
//! Architectural parity guarantees:
//! - Both cloud and local workers execute the exact same 64-shard parallel
//!   lifecycle dispatcher, bounded concurrency semaphores, `in_flight`
//!   deduplication, lock-free concurrent guest `exec` (`ConcurrentExecHandle`
//!   for both `Firecracker` and `AppleVz`), host RAM pressure + `virtio-balloon`
//!   reclaim, optional local CAS GC, and parallel graceful shutdown drain.
//! - Only the [`ControlTransport`] implementation differs: HTTP/HTTPS keep-alive
//!   for remote cloud workers vs. zero-JSON typed in-process calls for
//!   embedded `mabox dev`.

use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mabox_control::{
    NodeApplyRequest, NodeCommand, NodeCommandKind, NodeDispatch, NodeEvent, NodeExecDispatch,
    NodeExecRequest, NodeExecResult, ProfileCatalog, SandboxStateWire, normalize_pool_id,
};
use mabox_core::{SandboxId, SandboxSpec, SandboxState};
use mabox_proxy::ingress_tunnel::{SandboxIngressTarget, WorkerIngressRegistry};
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore, oneshot, watch};

use super::{
    CheckpointRef, HostMemoryInfo, LoopbackNode, ManagedRuntime, OvercommitConfig,
    PreparedLoopbackExec, RuntimeControl, SandboxTelemetrySnapshot, detect_local_host_memory_info,
};

/// Default consistent-hash shard count for OS-backed runtimes (`Firecracker`,
/// `AppleVz`, `LinuxNamespace`, `Wsl`, `Container`).
pub const DEFAULT_WORKER_SHARDS: usize = 64;

const PRESSURE_CHECK_INTERVAL: Duration = Duration::from_secs(2);
const DRAIN_IN_FLIGHT_WAIT: Duration = Duration::from_secs(5);

/// One consistent-hash shard owning a disjoint subset of sandboxes.
pub type NodeShard = Arc<AsyncMutex<LoopbackNode<ManagedRuntime>>>;

/// Typed poll request emitted by [`run_sharded_worker`] to its [`ControlTransport`].
#[derive(Clone, Debug)]
pub struct WorkerPollRequest {
    pub node_id: String,
    pub pool: String,
    pub capacity_cpu: u32,
    pub capacity_memory_mib: u64,
    pub physical_cpu: u32,
    pub physical_memory_mib: u64,
    pub host_memory_used_pct: u8,
    pub host_cpu_used_pct: u8,
    pub preempting: bool,
    pub active_ingress_sandboxes: Vec<String>,
    pub recent_activity_sandboxes: Vec<String>,
    pub now_unix_ms: u64,
    pub restarted: bool,
    pub wait_ms: Option<u64>,
}

/// Typed poll response returned by a [`ControlTransport`].
#[derive(Clone, Debug, Default)]
pub struct WorkerPollResponse {
    pub commands: Vec<NodeDispatch>,
    pub execs: Vec<NodeExecDispatch>,
    pub edge_tunnel_addrs: Vec<String>,
}

/// Summary produced when [`run_sharded_worker`] drains active sandboxes on shutdown.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WorkerDrainReport {
    pub checkpointed: usize,
    pub destroyed: usize,
    pub failed: usize,
}

/// Dependency-inverted control-plane transport plugged into [`run_sharded_worker`].
///
/// - Remote cloud workers (`mabox-node-agent`) implement this over HTTP/HTTPS.
/// - Embedded local dev (`mabox dev`) implements this directly against
///   `ControlServer` with zero JSON serialization.
pub trait ControlTransport: Clone + Send + Sync + 'static {
    /// Polls for pending lifecycle commands and guest exec dispatches.
    fn poll(
        &self,
        request: WorkerPollRequest,
    ) -> impl Future<Output = Result<WorkerPollResponse, String>> + Send;

    /// Reports a lifecycle transition event and optional metering telemetry.
    fn post_event(
        &self,
        tenant: String,
        sandbox: String,
        event: NodeEvent,
        telemetry: SandboxTelemetrySnapshot,
    ) -> impl Future<Output = Result<(), String>> + Send;

    /// Reports a completed or failed guest `exec` result.
    fn post_exec_event(
        &self,
        tenant: String,
        sandbox: String,
        result: NodeExecResult,
    ) -> impl Future<Output = Result<(), String>> + Send;

    /// Optional lock-free in-process wakeup handle signaled whenever new work
    /// is queued for `node_id`.
    fn node_notifier(&self, _node_id: &str) -> Option<Arc<Notify>> {
        None
    }
}

/// Configuration for [`run_sharded_worker`].
#[derive(Clone)]
pub struct ShardedWorkerConfig {
    pub node_id: String,
    pub pool: String,
    pub physical_cpu: u32,
    pub overcommit: OvercommitConfig,
    pub explicit_cpu: Option<u32>,
    pub explicit_memory_mib: Option<u64>,
    pub fallback_memory_mib: Option<u64>,
    /// When true (cloud `mabox-node-agent` convention), explicit capacity limits
    /// are still scaled by `overcommit.{cpu,memory}_ratio` if ratio > 1.0.
    /// When false (`mabox dev` CLI flags), explicit flags override advertised
    /// capacity verbatim.
    pub scale_explicit_with_overcommit: bool,
    pub lifecycle_concurrency: usize,
    pub exec_concurrency: usize,
    pub long_poll_ms: Option<u64>,
    pub idle_poll_initial: Duration,
    pub idle_poll_max: Duration,
    pub local_gc_interval: Option<Duration>,
    pub cloud_only: bool,
    pub cloud_artifact_rootfs: String,
    pub profiles: ProfileCatalog,
    pub log_prefix: &'static str,
    pub on_sandbox_started: Option<Arc<dyn Fn(u8, u32) + Send + Sync>>,
    pub preemption_checker: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    pub ingress_registry: Option<Arc<WorkerIngressRegistry>>,
    pub on_edge_tunnel_addrs: Option<Arc<dyn Fn(Vec<String>) + Send + Sync>>,
}

impl fmt::Debug for ShardedWorkerConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ShardedWorkerConfig")
            .field("node_id", &self.node_id)
            .field("pool", &self.pool)
            .field("physical_cpu", &self.physical_cpu)
            .field("overcommit", &self.overcommit)
            .field("lifecycle_concurrency", &self.lifecycle_concurrency)
            .field("exec_concurrency", &self.exec_concurrency)
            .field("long_poll_ms", &self.long_poll_ms)
            .field("cloud_only", &self.cloud_only)
            .field("log_prefix", &self.log_prefix)
            .finish_non_exhaustive()
    }
}

struct WorkerShared<T> {
    transport: T,
    shards: Arc<Vec<NodeShard>>,
    lifecycle_sem: Arc<Semaphore>,
    exec_sem: Arc<Semaphore>,
    in_flight: Arc<StdMutex<HashSet<String>>>,
    op_done_notify: Arc<Notify>,
    profiles: ProfileCatalog,
    cloud_only: bool,
    cloud_artifact_rootfs: String,
    log_prefix: &'static str,
    on_sandbox_started: Option<Arc<dyn Fn(u8, u32) + Send + Sync>>,
    ingress_registry: Option<Arc<WorkerIngressRegistry>>,
    on_edge_tunnel_addrs: Option<Arc<dyn Fn(Vec<String>) + Send + Sync>>,
}

impl<T: Clone> Clone for WorkerShared<T> {
    fn clone(&self) -> Self {
        Self {
            transport: self.transport.clone(),
            shards: Arc::clone(&self.shards),
            lifecycle_sem: Arc::clone(&self.lifecycle_sem),
            exec_sem: Arc::clone(&self.exec_sem),
            in_flight: Arc::clone(&self.in_flight),
            op_done_notify: Arc::clone(&self.op_done_notify),
            profiles: self.profiles.clone(),
            cloud_only: self.cloud_only,
            cloud_artifact_rootfs: self.cloud_artifact_rootfs.clone(),
            log_prefix: self.log_prefix,
            on_sandbox_started: self.on_sandbox_started.clone(),
            ingress_registry: self.ingress_registry.clone(),
            on_edge_tunnel_addrs: self.on_edge_tunnel_addrs.clone(),
        }
    }
}

/// Computes advertised `(cpu, memory_mib)` capacity honoring overcommit ratios
/// and hard physical host RAM pressure watermarks.
#[must_use]
pub fn compute_worker_advertised_capacity(
    config: &ShardedWorkerConfig,
    host_mem: Option<HostMemoryInfo>,
) -> (u32, u64) {
    if let Some(mem) = host_mem
        && config.overcommit.is_under_hard_memory_pressure(mem)
    {
        return (0, 0);
    }

    if config.scale_explicit_with_overcommit {
        let explicit_or_fallback = config.explicit_memory_mib.or(config.fallback_memory_mib);
        let effective_mem = explicit_or_fallback.map_or(host_mem, |total| {
            // Real physical host memory pressure was already checked against `host_mem`
            // above; avoid synthesizing a falsely inflated used% when `explicit > host_total`.
            Some(HostMemoryInfo {
                total_mib: total,
                available_mib: total,
            })
        });
        let (computed_cpu, computed_mem) = config.overcommit.effective_advertised_capacity(
            config.explicit_cpu.unwrap_or(config.physical_cpu),
            effective_mem,
        );
        let cpu = config.explicit_cpu.map_or(computed_cpu, |v| {
            if (config.overcommit.cpu_ratio - 1.0).abs() < f64::EPSILON {
                v
            } else {
                computed_cpu
            }
        });
        let mem = explicit_or_fallback.map_or(computed_mem, |v| {
            if (config.overcommit.memory_ratio - 1.0).abs() < f64::EPSILON {
                v
            } else {
                computed_mem
            }
        });
        return (cpu, mem);
    }

    let (eff_cpu, eff_mem) = config
        .overcommit
        .effective_advertised_capacity(config.physical_cpu, host_mem);
    let cpu = config
        .explicit_cpu
        .unwrap_or_else(|| eff_cpu.max(config.physical_cpu));
    let mem = config.explicit_memory_mib.unwrap_or_else(|| {
        if eff_mem > 0 {
            eff_mem
        } else {
            config
                .fallback_memory_mib
                .or_else(|| host_mem.map(|info| info.total_mib))
                .unwrap_or(4096)
        }
    });
    (cpu, mem)
}

/// Computes un-overcommitted physical `(cpu, memory_mib)` capacity reported
/// alongside overcommit capacity for host-pressure rebalancing and autoscaling.
#[must_use]
pub fn compute_worker_physical_capacity(
    config: &ShardedWorkerConfig,
    host_mem: Option<HostMemoryInfo>,
) -> (u32, u64) {
    let base_cpu = config.explicit_cpu.unwrap_or(config.physical_cpu);
    let base_mem = if let Some(explicit) = config.explicit_memory_mib {
        explicit
    } else if let Some(mem) = host_mem {
        mem.total_mib
            .saturating_sub(config.overcommit.host_memory_reserve_mib)
    } else {
        config.fallback_memory_mib.unwrap_or(0)
    };
    (base_cpu, base_mem)
}

/// Deterministic FNV-1a consistent-hash shard index for a sandbox id.
#[must_use]
pub fn worker_shard_index(sandbox_id: &str, shard_count: usize) -> usize {
    if shard_count <= 1 {
        return 0;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in sandbox_id.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    usize::try_from(hash % u64::try_from(shard_count).unwrap_or(1)).unwrap_or(0)
}

/// Runs the unified sharded node worker loop until `shutdown_rx` becomes `true`,
/// then gracefully drains all active sandboxes across all shards in parallel.
#[allow(clippy::too_many_lines)]
pub async fn run_sharded_worker<T: ControlTransport>(
    transport: T,
    shards: Arc<Vec<NodeShard>>,
    config: ShardedWorkerConfig,
    mut shutdown_rx: watch::Receiver<bool>,
    mut ready_tx: Option<oneshot::Sender<()>>,
) -> WorkerDrainReport {
    let shared = WorkerShared {
        transport: transport.clone(),
        shards: Arc::clone(&shards),
        lifecycle_sem: Arc::new(Semaphore::new(config.lifecycle_concurrency.max(1))),
        exec_sem: Arc::new(Semaphore::new(config.exec_concurrency.max(1))),
        in_flight: Arc::new(StdMutex::new(HashSet::new())),
        op_done_notify: Arc::new(Notify::new()),
        profiles: config.profiles.clone(),
        cloud_only: config.cloud_only,
        cloud_artifact_rootfs: config.cloud_artifact_rootfs.clone(),
        log_prefix: config.log_prefix,
        on_sandbox_started: config.on_sandbox_started.clone(),
        ingress_registry: config.ingress_registry.clone(),
        on_edge_tunnel_addrs: config.on_edge_tunnel_addrs.clone(),
    };

    let node_pool = normalize_pool_id(&config.pool).to_owned();
    let node_notify = transport.node_notifier(&config.node_id);
    let mut restarted = true;
    let mut registered = false;
    // Start pressure window from `Instant::now()` so the first `/proc/stat` delta
    // spans a full `PRESSURE_CHECK_INTERVAL` instead of microseconds (preventing
    // spurious 100% CPU soft-cordon on worker startup).
    let mut last_pressure_check = Instant::now();
    let mut last_local_gc = Instant::now();
    let local_gc_running = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut current_idle = config.idle_poll_initial;

    // Background 2s Spot-preemption probe: wakes active long-polls immediately on
    // preemption transition without blocking the Tokio async thread on metadata HTTP.
    let preempting_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let preempt_notify = Arc::new(Notify::new());
    if let Some(checker) = config.preemption_checker.clone() {
        let flag = Arc::clone(&preempting_flag);
        let notify = Arc::clone(&preempt_notify);
        let mut monitor_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(PRESSURE_CHECK_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    changed = monitor_shutdown.changed() => {
                        if changed.is_err() || *monitor_shutdown.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let chk = Arc::clone(&checker);
                        let now_preempting = tokio::task::spawn_blocking(move || chk())
                            .await
                            .unwrap_or(false);
                        let was = flag.swap(now_preempting, std::sync::atomic::Ordering::AcqRel);
                        if now_preempting && !was {
                            notify.notify_waiters();
                        }
                    }
                }
            }
        });
    }

    let initial_mem = detect_local_host_memory_info();
    let mut host_memory_used_pct = initial_mem.as_ref().map_or(0, HostMemoryInfo::used_pct);
    let mut prev_cpu_sample = crate::detect_host_cpu_sample();
    let mut host_cpu_used_pct: u8 = 0;
    let (mut capacity_cpu, mut capacity_memory_mib) =
        compute_worker_advertised_capacity(&config, initial_mem);
    let (mut advertised_physical_cpu, mut advertised_physical_memory_mib) =
        compute_worker_physical_capacity(&config, initial_mem);

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        if last_pressure_check.elapsed() >= PRESSURE_CHECK_INTERVAL {
            last_pressure_check = Instant::now();
            let host_mem = detect_local_host_memory_info();
            host_memory_used_pct = host_mem.as_ref().map_or(0, HostMemoryInfo::used_pct);
            if let Some(current_cpu) = crate::detect_host_cpu_sample() {
                if let Some(prev_cpu) = prev_cpu_sample
                    && let Some(used_pct) = current_cpu.used_pct_since(prev_cpu)
                {
                    host_cpu_used_pct = used_pct;
                }
                prev_cpu_sample = Some(current_cpu);
            }
            if let Some(mem) = host_mem
                && config.overcommit.is_under_balloon_pressure(mem)
            {
                reclaim_across_shards(&shared.shards, config.log_prefix).await;
            }
            (capacity_cpu, capacity_memory_mib) =
                compute_worker_advertised_capacity(&config, host_mem);
            (advertised_physical_cpu, advertised_physical_memory_mib) =
                compute_worker_physical_capacity(&config, host_mem);
        }

        let preempting = preempting_flag.load(std::sync::atomic::Ordering::Acquire);
        let (poll_cpu, poll_mem) = if preempting
            || config
                .overcommit
                .is_under_hard_cpu_pressure(host_cpu_used_pct)
        {
            (0, 0)
        } else {
            (capacity_cpu, capacity_memory_mib)
        };

        if let Some(gc_interval) = config.local_gc_interval
            && last_local_gc.elapsed() >= gc_interval
            && let Some(first_shard) = shared.shards.first()
            && local_gc_running
                .compare_exchange(
                    false,
                    true,
                    std::sync::atomic::Ordering::AcqRel,
                    std::sync::atomic::Ordering::Acquire,
                )
                .is_ok()
        {
            last_local_gc = Instant::now();
            let shard_clone = Arc::clone(first_shard);
            let gc_flag = Arc::clone(&local_gc_running);
            let prefix = config.log_prefix;
            // Spawn local GC asynchronously so it never stalls the worker heartbeat loop.
            tokio::spawn(async move {
                if let Ok(guard) = shard_clone.try_lock_owned() {
                    let _ = tokio::task::spawn_blocking(move || {
                        match guard.agent().runtime().run_local_gc(SystemTime::now()) {
                            Ok(Some(report)) => {
                                eprintln!(
                                    "{prefix} local gc completed scanned={} deleted={} retained={}",
                                    report.scanned_blobs,
                                    report.deleted_blobs,
                                    report.retained_blobs
                                );
                            }
                            Ok(None) => {}
                            Err(error) => {
                                eprintln!("{prefix} local gc failed: {error}");
                            }
                        }
                    })
                    .await;
                }
                gc_flag.store(false, std::sync::atomic::Ordering::Release);
            });
        }

        // Arm wakeup notifiers BEFORE polling so no wakeup can be missed.
        let done_notified = shared.op_done_notify.notified();
        tokio::pin!(done_notified);
        done_notified.as_mut().enable();
        let preempt_woken = preempt_notify.notified();
        tokio::pin!(preempt_woken);
        preempt_woken.as_mut().enable();

        let has_in_flight = shared.in_flight.lock().is_ok_and(|guard| !guard.is_empty());
        let wait_ms = if restarted || has_in_flight || preempting {
            Some(0)
        } else {
            config.long_poll_ms
        };

        let (active_ingress_sandboxes, recent_activity_sandboxes) =
            shared.ingress_registry.as_ref().map_or_else(
                || (Vec::new(), Vec::new()),
                |reg| {
                    (
                        reg.active_sandbox_ids(),
                        reg.take_recent_activity_sandbox_ids(),
                    )
                },
            );
        let sent_recent_activity = recent_activity_sandboxes.clone();
        let poll_req = WorkerPollRequest {
            node_id: config.node_id.clone(),
            pool: node_pool.clone(),
            capacity_cpu: poll_cpu,
            capacity_memory_mib: poll_mem,
            physical_cpu: advertised_physical_cpu,
            physical_memory_mib: advertised_physical_memory_mib,
            host_memory_used_pct,
            host_cpu_used_pct,
            preempting,
            active_ingress_sandboxes,
            recent_activity_sandboxes,
            now_unix_ms: unix_now_ms(),
            restarted,
            wait_ms,
        };

        let poll_result = if let Some(notify) = &node_notify {
            let node_notified = notify.notified();
            tokio::pin!(node_notified);
            node_notified.as_mut().enable();
            let poll_started = Instant::now();
            let poll_out = tokio::select! {
                res = transport.poll(poll_req) => Some(res),
                () = &mut preempt_woken => {
                    if !sent_recent_activity.is_empty()
                        && let Some(reg) = &shared.ingress_registry
                    {
                        reg.restore_recent_activity_sandbox_ids(&sent_recent_activity);
                    }
                    None
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                    None
                }
            };
            let Some(poll_outcome) = poll_out else {
                continue;
            };
            match poll_outcome {
                Ok(resp) => {
                    if !registered {
                        registered = true;
                    }
                    restarted = false;
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(());
                    }
                    let dispatched = dispatch_batch(&shared, resp);
                    let still_in_flight =
                        shared.in_flight.lock().is_ok_and(|guard| !guard.is_empty());
                    if dispatched == 0
                        && (still_in_flight || poll_started.elapsed() < Duration::from_millis(5))
                    {
                        let pause_cap = if still_in_flight {
                            Duration::from_millis(250)
                        } else {
                            config.idle_poll_initial.max(Duration::from_millis(25))
                        };
                        tokio::select! {
                            () = &mut node_notified => {}
                            () = &mut done_notified => {}
                            () = tokio::time::sleep(pause_cap) => {}
                            changed = shutdown_rx.changed() => {
                                if changed.is_err() || *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                        }
                    }
                    Ok(dispatched)
                }
                Err(error) => Err(error),
            }
        } else {
            let poll_out = tokio::select! {
                res = transport.poll(poll_req) => Some(res),
                () = &mut preempt_woken => {
                    if !sent_recent_activity.is_empty()
                        && let Some(reg) = &shared.ingress_registry
                    {
                        reg.restore_recent_activity_sandbox_ids(&sent_recent_activity);
                    }
                    None
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                    None
                }
            };
            let Some(poll_outcome) = poll_out else {
                continue;
            };
            match poll_outcome {
                Ok(resp) => {
                    if !registered {
                        eprintln!(
                            "{} registered with control plane node_id={}",
                            config.log_prefix, config.node_id
                        );
                        registered = true;
                    }
                    restarted = false;
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(());
                    }
                    let dispatched = dispatch_batch(&shared, resp);
                    if dispatched > 0 {
                        current_idle = config.idle_poll_initial;
                    } else {
                        let still_in_flight =
                            shared.in_flight.lock().is_ok_and(|guard| !guard.is_empty());
                        let sleep_dur = if still_in_flight {
                            Duration::from_millis(250)
                        } else if config.long_poll_ms.is_some() {
                            Duration::ZERO
                        } else {
                            let next = current_idle;
                            current_idle = current_idle.saturating_mul(2).min(config.idle_poll_max);
                            next
                        };
                        if !sleep_dur.is_zero() {
                            tokio::select! {
                                () = &mut done_notified => {}
                                () = tokio::time::sleep(sleep_dur) => {}
                                changed = shutdown_rx.changed() => {
                                    if changed.is_err() || *shutdown_rx.borrow() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    Ok(dispatched)
                }
                Err(error) => Err(error),
            }
        };

        if let Err(error) = poll_result {
            // Re-mark drained data-plane activity IDs so a transient poll error or
            // timeout never silently drops Wave 9 activity and triggers premature autopause.
            if !sent_recent_activity.is_empty()
                && let Some(reg) = &shared.ingress_registry
            {
                reg.restore_recent_activity_sandbox_ids(&sent_recent_activity);
            }
            if registered {
                eprintln!(
                    "{} lost control registration node_id={}: {error}",
                    config.log_prefix, config.node_id
                );
                registered = false;
            } else {
                eprintln!("{} control poll unavailable: {error}", config.log_prefix);
            }
            tokio::select! {
                () = tokio::time::sleep(Duration::from_millis(250)) => {}
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    }

    // Wait briefly for in-flight operations to finish before draining shards.
    let drain_deadline = Instant::now() + DRAIN_IN_FLIGHT_WAIT;
    while Instant::now() < drain_deadline {
        let empty = shared.in_flight.lock().is_ok_and(|guard| guard.is_empty());
        if empty {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    drain_all_shards(&shared.shards, config.log_prefix).await
}

fn dispatch_batch<T: ControlTransport>(
    shared: &WorkerShared<T>,
    response: WorkerPollResponse,
) -> usize {
    if let Some(hook) = &shared.on_edge_tunnel_addrs {
        hook(response.edge_tunnel_addrs);
    }
    let mut dispatched_new = 0_usize;

    for dispatch in response.commands {
        let op_id = dispatch.request.command.operation_id.clone();
        let inserted = shared
            .in_flight
            .lock()
            .is_ok_and(|mut guard| guard.insert(op_id.clone()));
        if !inserted {
            continue;
        }
        dispatched_new += 1;
        let ctx = shared.clone();
        tokio::spawn(async move {
            execute_command_dispatch(ctx, dispatch, op_id).await;
        });
    }

    for dispatch in response.execs {
        let op_id = dispatch.request.operation_id.clone();
        let inserted = shared
            .in_flight
            .lock()
            .is_ok_and(|mut guard| guard.insert(op_id.clone()));
        if !inserted {
            continue;
        }
        dispatched_new += 1;
        let ctx = shared.clone();
        tokio::spawn(async move {
            execute_exec_dispatch(ctx, dispatch, op_id).await;
        });
    }

    dispatched_new
}

fn validate_apply_spec(
    request: &NodeApplyRequest,
    profiles: &ProfileCatalog,
    cloud_only: bool,
    cloud_artifact_rootfs: &str,
) -> Result<SandboxSpec, String> {
    let spec = request.spec.to_spec().map_err(|error| error.to_string())?;
    if !cloud_only {
        return Ok(spec);
    }
    let profile_rootfs = request
        .spec
        .policy
        .profile
        .as_deref()
        .and_then(|name| profiles.get(name))
        .and_then(|profile| profile.rootfs_ref.as_deref());
    if spec.image_ref == cloud_artifact_rootfs
        || profile_rootfs.is_some_and(|allowed| spec.image_ref == allowed)
    {
        return Ok(spec);
    }
    Err(format!(
        "cloud-only worker accepts only controlled artifact rootfs {cloud_artifact_rootfs} or an allowlisted profile rootfs"
    ))
}

async fn execute_command_dispatch<T: ControlTransport>(
    ctx: WorkerShared<T>,
    dispatch: NodeDispatch,
    op_id: String,
) {
    let command = dispatch.request.command.clone();
    let tenant = dispatch.tenant.clone();
    let sandbox_name = command.sandbox.clone();
    let is_start = matches!(command.kind, NodeCommandKind::Start);
    let shape = (
        dispatch.request.spec.vcpu_count,
        dispatch.request.spec.memory_mib,
    );

    let shard = Arc::clone(&ctx.shards[worker_shard_index(&sandbox_name, ctx.shards.len())]);
    let permit = ctx.lifecycle_sem.clone().acquire_owned().await.ok();
    let owned_guard = shard.lock_owned().await;
    let profiles = ctx.profiles.clone();
    let cloud_only = ctx.cloud_only;
    let cloud_rootfs = ctx.cloud_artifact_rootfs.clone();
    let ingress_registry = ctx.ingress_registry.clone();

    let (event, telemetry) = tokio::task::spawn_blocking(move || {
        let mut node = owned_guard;
        let event =
            match validate_apply_spec(&dispatch.request, &profiles, cloud_only, &cloud_rootfs) {
                Ok(spec) => match node.apply_with_policy(
                    &dispatch.request.command,
                    &spec,
                    &dispatch.request.spec.policy,
                ) {
                    Ok(event) => event,
                    Err(error) => {
                        // Preserve actual live runtime state when a transition fails
                        // recoverably (e.g., Pause snapshot failed & runtime resumed to
                        // Running, or Resume failed transiently while still Paused) so
                        // live VMs keep ingress registered and never leak as `Failed`.
                        let actual_observed =
                            SandboxId::new(dispatch.request.command.sandbox.clone())
                                .ok()
                                .and_then(|id| node.agent().sandbox_state(&id))
                                .map_or(SandboxStateWire::Failed, SandboxStateWire::from);
                        failed_event_with_state(
                            &dispatch.request.command,
                            actual_observed,
                            error.to_string(),
                        )
                    }
                },
                Err(error) => failed_event(&dispatch.request.command, error),
            };
        if let Some(registry) = &ingress_registry
            && let Ok(sandbox_id) = SandboxId::new(dispatch.request.command.sandbox.clone())
        {
            if event.observed == SandboxStateWire::Running {
                if let Some(vsock_path) = node.agent().runtime().sandbox_vsock_path(&sandbox_id) {
                    registry.register(
                        dispatch.request.command.sandbox.clone(),
                        SandboxIngressTarget::firecracker_vsock(vsock_path),
                    );
                }
            } else {
                registry.unregister(&dispatch.request.command.sandbox);
            }
        }
        let telemetry = SandboxId::new(dispatch.request.command.sandbox.clone())
            .ok()
            .and_then(|id| node.agent_mut().runtime_mut().take_last_telemetry(&id))
            .unwrap_or_default();
        (event, telemetry)
    })
    .await
    .unwrap_or_else(|err| {
        (
            failed_event(&command, format!("worker task failed: {err}")),
            SandboxTelemetrySnapshot::default(),
        )
    });
    drop(permit);

    if is_start
        && event.observed == SandboxStateWire::Running
        && let Some(hook) = &ctx.on_sandbox_started
    {
        hook(shape.0, shape.1);
    }

    if let Err(error) = ctx
        .transport
        .post_event(tenant, sandbox_name, event, telemetry)
        .await
    {
        eprintln!("{} worker event delivery failed: {error}", ctx.log_prefix);
    }

    if let Ok(mut guard) = ctx.in_flight.lock() {
        guard.remove(&op_id);
    }
    ctx.op_done_notify.notify_one();
}

async fn execute_exec_dispatch<T: ControlTransport>(
    ctx: WorkerShared<T>,
    dispatch: NodeExecDispatch,
    op_id: String,
) {
    let tenant = dispatch.tenant.clone();
    let sandbox_name = dispatch.request.sandbox.clone();
    let shard = Arc::clone(&ctx.shards[worker_shard_index(&sandbox_name, ctx.shards.len())]);
    let permit = ctx.exec_sem.clone().acquire_owned().await.ok();

    let result = {
        let mut owned_guard = shard.clone().lock_owned().await;
        match owned_guard.prepare_exec(&dispatch.request) {
            Ok(PreparedLoopbackExec::Replayed(cached)) => cached,
            Ok(PreparedLoopbackExec::Ready {
                sandbox_id,
                guest_request,
            }) => match owned_guard
                .agent()
                .runtime()
                .concurrent_exec_handle(&sandbox_id)
            {
                Ok(Some(handle)) => {
                    // Release shard mutex BEFORE guest VSOCK I/O so concurrent
                    // execs against the exact same sandbox run in parallel.
                    drop(owned_guard);
                    let req_meta = dispatch.request.clone();
                    let exec_res = tokio::task::spawn_blocking(move || handle.exec(&guest_request))
                        .await
                        .map_or_else(
                            |err| Err(format!("exec worker task failed: {err}")),
                            |inner| inner.map_err(|error| error.to_string()),
                        );
                    match exec_res {
                        Ok(output) => {
                            let res = NodeExecResult {
                                operation_id: req_meta.operation_id.clone(),
                                sandbox: req_meta.sandbox,
                                generation: req_meta.generation,
                                fence_token: req_meta.fence_token,
                                request_id: req_meta.request.request_id,
                                stdout: output.stdout,
                                stderr: output.stderr,
                                exit_code: output.exit_code,
                                error: None,
                            };
                            let mut rec_guard = shard.lock().await;
                            rec_guard.record_exec_result(req_meta.operation_id, res.clone());
                            res
                        }
                        Err(error) => failed_exec_result(&req_meta, error),
                    }
                }
                Ok(None) => {
                    let request = dispatch.request.clone();
                    tokio::task::spawn_blocking(move || match owned_guard.exec(&request) {
                        Ok(res) => res,
                        Err(error) => failed_exec_result(&request, error.to_string()),
                    })
                    .await
                    .unwrap_or_else(|err| {
                        failed_exec_result(&dispatch.request, format!("exec task failed: {err}"))
                    })
                }
                Err(error) => failed_exec_result(&dispatch.request, error.to_string()),
            },
            Err(error) => failed_exec_result(&dispatch.request, error.to_string()),
        }
    };
    drop(permit);

    if let Err(error) = ctx
        .transport
        .post_exec_event(tenant, sandbox_name, result)
        .await
    {
        eprintln!(
            "{} worker exec event delivery failed: {error}",
            ctx.log_prefix
        );
    }

    if let Ok(mut guard) = ctx.in_flight.lock() {
        guard.remove(&op_id);
    }
    ctx.op_done_notify.notify_one();
}

/// Inflates `virtio-balloon` progressively across non-busy shards under host
/// RAM pressure.
pub async fn reclaim_across_shards(shards: &Arc<Vec<NodeShard>>, log_prefix: &str) -> usize {
    let mut total_reclaimed = 0_usize;
    for shard in shards.iter() {
        if let Ok(mut guard) = shard.clone().try_lock_owned() {
            let reclaimed = tokio::task::spawn_blocking(move || {
                guard
                    .agent_mut()
                    .runtime_mut()
                    .reclaim_memory_under_pressure()
            })
            .await
            .unwrap_or(0);
            total_reclaimed += reclaimed;
        }
    }
    if total_reclaimed > 0 {
        eprintln!(
            "{log_prefix} virtio-balloon reclaimed memory from {total_reclaimed} active VM(s)"
        );
    }
    total_reclaimed
}

/// Checkpoints running sandboxes and destroys all active sandboxes across all
/// shards in parallel during graceful shutdown.
pub async fn drain_all_shards(
    shards: &Arc<Vec<NodeShard>>,
    log_prefix: &'static str,
) -> WorkerDrainReport {
    let mut handles = Vec::with_capacity(shards.len());
    for shard in shards.iter() {
        let owned = shard.clone().lock_owned().await;
        if owned.agent().active_sandbox_ids().is_empty() {
            continue;
        }
        handles.push(tokio::task::spawn_blocking(move || {
            let mut node = owned;
            drain_single_node(&mut node, log_prefix)
        }));
    }
    let mut total = WorkerDrainReport::default();
    for handle in handles {
        if let Ok(part) = handle.await {
            total.checkpointed += part.checkpointed;
            total.destroyed += part.destroyed;
            total.failed += part.failed;
        }
    }
    total
}

fn drain_single_node<R>(node: &mut LoopbackNode<R>, log_prefix: &str) -> WorkerDrainReport
where
    R: RuntimeControl,
    R::Error: fmt::Display,
{
    let mut report = WorkerDrainReport::default();
    let active_ids = node.agent().active_sandbox_ids();
    let timestamp = unix_now_ms();
    for (index, id) in active_ids.into_iter().enumerate() {
        let Some(status) = node.agent().status(&id) else {
            continue;
        };
        if status.state == SandboxState::Running {
            let checkpoint = CheckpointRef::new(format!("preempt-{timestamp}-{index}"));
            match node.agent_mut().pause(&id, checkpoint) {
                Ok(_) => report.checkpointed += 1,
                Err(error) => {
                    eprintln!(
                        "{log_prefix} shutdown checkpoint failed sandbox_id={} error={error}",
                        id.as_str()
                    );
                    report.failed += 1;
                }
            }
        }
        if node
            .agent()
            .status(&id)
            .is_some_and(|s| matches!(s.state, SandboxState::Running | SandboxState::Paused))
        {
            match node.agent_mut().destroy(&id) {
                Ok(_) => report.destroyed += 1,
                Err(error) => {
                    eprintln!(
                        "{log_prefix} shutdown destroy failed sandbox_id={} error={error}",
                        id.as_str()
                    );
                    report.failed += 1;
                }
            }
        }
    }
    report
}

fn failed_event(command: &NodeCommand, message: String) -> NodeEvent {
    failed_event_with_state(command, SandboxStateWire::Failed, message)
}

fn failed_event_with_state(
    command: &NodeCommand,
    observed: SandboxStateWire,
    message: String,
) -> NodeEvent {
    NodeEvent {
        operation_id: command.operation_id.clone(),
        sandbox: command.sandbox.clone(),
        observed,
        generation: command.generation,
        fence_token: command.fence_token,
        checkpoint: None,
        error: Some(message),
    }
}

fn failed_exec_result(request: &NodeExecRequest, message: String) -> NodeExecResult {
    NodeExecResult {
        operation_id: request.operation_id.clone(),
        sandbox: request.sandbox.clone(),
        generation: request.generation,
        fence_token: request.fence_token,
        request_id: request.request.request_id,
        stdout: Vec::new(),
        stderr: Vec::new(),
        exit_code: -1,
        error: Some(message),
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex as StdMutex};
    use std::time::Duration;

    use mabox_control::{
        DEFAULT_POOL_ID, ExecRequest as ControlExecRequest, NodeApplyRequest, NodeCommand,
        NodeCommandKind, NodeDispatch, NodeEvent, NodeExecDispatch, NodeExecRequest,
        NodeExecResult, NodeSpec, ProfileCatalog, SandboxPolicy, SandboxStateWire,
    };
    use tokio::sync::{Mutex as AsyncMutex, Notify, oneshot, watch};

    use super::{
        ControlTransport, NodeShard, ShardedWorkerConfig, WorkerPollRequest, WorkerPollResponse,
        run_sharded_worker, worker_shard_index,
    };
    use crate::{
        InMemoryRuntime, InMemoryRuntimeConfig, LoopbackNode, ManagedRuntime, NodeAgent,
        OvercommitConfig, SandboxTelemetrySnapshot,
    };

    #[derive(Clone, Default)]
    struct MockTransport {
        pending: Arc<StdMutex<WorkerPollResponse>>,
        events: Arc<StdMutex<Vec<NodeEvent>>>,
        exec_results: Arc<StdMutex<Vec<NodeExecResult>>>,
        notify: Arc<Notify>,
        done_notify: Arc<Notify>,
    }

    impl ControlTransport for MockTransport {
        fn poll(
            &self,
            _request: WorkerPollRequest,
        ) -> impl std::future::Future<Output = Result<WorkerPollResponse, String>> + Send {
            let mut guard = self.pending.lock().expect("lock pending");
            std::future::ready(Ok(std::mem::take(&mut *guard)))
        }

        fn post_event(
            &self,
            _tenant: String,
            _sandbox: String,
            event: NodeEvent,
            _telemetry: SandboxTelemetrySnapshot,
        ) -> impl std::future::Future<Output = Result<(), String>> + Send {
            self.events.lock().expect("lock events").push(event);
            self.done_notify.notify_waiters();
            std::future::ready(Ok(()))
        }

        fn post_exec_event(
            &self,
            _tenant: String,
            _sandbox: String,
            result: NodeExecResult,
        ) -> impl std::future::Future<Output = Result<(), String>> + Send {
            self.exec_results
                .lock()
                .expect("lock exec results")
                .push(result);
            self.done_notify.notify_waiters();
            std::future::ready(Ok(()))
        }

        fn node_notifier(&self, _node_id: &str) -> Option<Arc<Notify>> {
            Some(Arc::clone(&self.notify))
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn unified_sharded_worker_executes_lifecycle_exec_and_drains_cleanly() {
        let transport = MockTransport::default();
        let shards: Arc<Vec<NodeShard>> = Arc::new(
            (0..4)
                .map(|_| {
                    Arc::new(AsyncMutex::new(LoopbackNode::new(NodeAgent::new(
                        ManagedRuntime::InMemory(Box::new(InMemoryRuntime::new(
                            InMemoryRuntimeConfig {
                                capacity_vcpus: 16,
                                capacity_memory_mib: 8192,
                                fail_every: None,
                            },
                        ))),
                    ))))
                })
                .collect(),
        );

        let config = ShardedWorkerConfig {
            node_id: "test-node".to_owned(),
            pool: DEFAULT_POOL_ID.to_owned(),
            physical_cpu: 4,
            overcommit: OvercommitConfig::default(),
            explicit_cpu: Some(16),
            explicit_memory_mib: Some(8192),
            fallback_memory_mib: None,
            scale_explicit_with_overcommit: false,
            lifecycle_concurrency: 4,
            exec_concurrency: 8,
            long_poll_ms: Some(100),
            idle_poll_initial: Duration::from_millis(20),
            idle_poll_max: Duration::from_millis(100),
            local_gc_interval: None,
            cloud_only: false,
            cloud_artifact_rootfs: "/rootfs.ext4".to_owned(),
            profiles: ProfileCatalog::builtin(),
            log_prefix: "test-worker",
            on_sandbox_started: None,
            preemption_checker: None,
            ingress_registry: None,
            on_edge_tunnel_addrs: None,
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let worker_handle = tokio::spawn(run_sharded_worker(
            transport.clone(),
            Arc::clone(&shards),
            config,
            shutdown_rx,
            Some(ready_tx),
        ));
        ready_rx.await.expect("worker registered");

        // Enqueue a Start command and wake the worker.
        {
            let mut pending = transport.pending.lock().expect("pending");
            pending.commands.push(NodeDispatch {
                tenant: "tenant-a".to_owned(),
                request: NodeApplyRequest {
                    command: NodeCommand {
                        operation_id: "op-start-1".to_owned(),
                        sandbox: "sb-worker-1".to_owned(),
                        kind: NodeCommandKind::Start,
                        generation: 0,
                        fence_token: 1,
                    },
                    spec: NodeSpec {
                        image_ref: "alpine:latest".to_owned(),
                        vcpu_count: 1,
                        memory_mib: 256,
                        hard_ttl_ms: None,
                        lease_ttl_ms: None,
                        renewal_window_ms: 30_000,
                        policy: SandboxPolicy::default(),
                    },
                },
            });
        }
        transport.notify.notify_waiters();

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if transport.events.lock().expect("events").len() == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("start event delivered");
        assert_eq!(
            transport.events.lock().expect("events")[0].observed,
            SandboxStateWire::Running
        );

        // Enqueue an Exec dispatch on the running sandbox.
        {
            let mut pending = transport.pending.lock().expect("pending");
            pending.execs.push(NodeExecDispatch {
                tenant: "tenant-a".to_owned(),
                request: NodeExecRequest {
                    operation_id: "op-exec-1".to_owned(),
                    sandbox: "sb-worker-1".to_owned(),
                    generation: 1,
                    fence_token: 1,
                    request: ControlExecRequest {
                        request_id: 7,
                        program: "/bin/echo".to_owned(),
                        args: vec!["hi".to_owned()],
                        cwd: None,
                        env: BTreeMap::new(),
                        timeout_ms: None,
                    },
                },
            });
        }
        transport.notify.notify_waiters();

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if transport.exec_results.lock().expect("execs").len() == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("exec result delivered");
        assert_eq!(
            transport.exec_results.lock().expect("execs")[0].exit_code,
            0
        );

        let _ = shutdown_tx.send(true);
        let drain = worker_handle.await.expect("worker stopped cleanly");
        assert_eq!(drain.checkpointed, 1);
        assert_eq!(drain.destroyed, 1);
        assert_eq!(drain.failed, 0);
        assert!(worker_shard_index("sb-worker-1", 64) < 64);
    }
}
