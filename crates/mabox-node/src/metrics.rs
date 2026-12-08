//! Lock-free Prometheus `/metrics` & `/healthz` exposition for `mabox-node-agent`.

use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use mabox_control::observability::{LatencyHistogram, PROMETHEUS_CONTENT_TYPE, escape_prom_label};

use crate::{HostMemoryInfo, HostPreset};

/// Lock-free worker telemetry counters and latency histograms for `mabox-node-agent`.
pub struct NodeMetrics {
    started_at: Instant,
    polls_total: AtomicU64,
    poll_errors_total: AtomicU64,
    commands_total: AtomicU64,
    command_errors_total: AtomicU64,
    execs_total: AtomicU64,
    exec_errors_total: AtomicU64,
    exec_duration: LatencyHistogram,
    reattached_sandboxes_total: AtomicU64,
    reattach_failed_total: AtomicU64,
    active_sandboxes: AtomicU64,
    host_memory_used_pct: AtomicU64,
    host_preset_code: AtomicU8,
    zram_orig_data_bytes: AtomicU64,
    zram_compr_data_bytes: AtomicU64,
    zram_mem_used_total_bytes: AtomicU64,
    zram_disksize_bytes: AtomicU64,
    zram_compression_ratio_milli: AtomicU64,
    zram_swap_faults_total: AtomicU64,
    zram_effective_density_headroom_bytes: AtomicU64,
    zram_effective_density_headroom_milli: AtomicU64,
    zram_idle_reclaims_total: AtomicU64,
}

impl Default for NodeMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl NodeMetrics {
    /// Creates an empty lock-free node metrics registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            polls_total: AtomicU64::new(0),
            poll_errors_total: AtomicU64::new(0),
            commands_total: AtomicU64::new(0),
            command_errors_total: AtomicU64::new(0),
            execs_total: AtomicU64::new(0),
            exec_errors_total: AtomicU64::new(0),
            exec_duration: LatencyHistogram::new(),
            reattached_sandboxes_total: AtomicU64::new(0),
            reattach_failed_total: AtomicU64::new(0),
            active_sandboxes: AtomicU64::new(0),
            host_memory_used_pct: AtomicU64::new(0),
            host_preset_code: AtomicU8::new(0),
            zram_orig_data_bytes: AtomicU64::new(0),
            zram_compr_data_bytes: AtomicU64::new(0),
            zram_mem_used_total_bytes: AtomicU64::new(0),
            zram_disksize_bytes: AtomicU64::new(0),
            zram_compression_ratio_milli: AtomicU64::new(0),
            zram_swap_faults_total: AtomicU64::new(0),
            zram_effective_density_headroom_bytes: AtomicU64::new(0),
            zram_effective_density_headroom_milli: AtomicU64::new(1000),
            zram_idle_reclaims_total: AtomicU64::new(0),
        }
    }

    pub fn inc_poll(&self) {
        self.polls_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_poll_error(&self) {
        self.poll_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_command(&self, ok: bool) {
        self.commands_total.fetch_add(1, Ordering::Relaxed);
        if !ok {
            self.command_errors_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_exec(&self, ok: bool, elapsed: Duration) {
        self.execs_total.fetch_add(1, Ordering::Relaxed);
        if !ok {
            self.exec_errors_total.fetch_add(1, Ordering::Relaxed);
        }
        self.exec_duration.observe(elapsed);
    }

    pub fn record_reattach(&self, reattached: usize, failed: usize) {
        if reattached > 0 {
            self.reattached_sandboxes_total
                .fetch_add(u64::try_from(reattached).unwrap_or(0), Ordering::Relaxed);
        }
        if failed > 0 {
            self.reattach_failed_total
                .fetch_add(u64::try_from(failed).unwrap_or(0), Ordering::Relaxed);
        }
    }

    pub fn set_active_sandboxes(&self, count: u64) {
        self.active_sandboxes.store(count, Ordering::Relaxed);
    }

    pub fn set_host_memory_used_pct(&self, pct: u8) {
        self.host_memory_used_pct
            .store(u64::from(pct), Ordering::Relaxed);
    }

    /// Updates lock-free host `zram` compression, swap-fault, and per-preset
    /// effective density headroom gauges from the latest [`HostMemoryInfo`].
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    pub fn set_zram_telemetry(&self, host_mem: Option<&HostMemoryInfo>, preset: HostPreset) {
        let preset_code = match preset {
            HostPreset::Balanced => 0_u8,
            HostPreset::AgentDensity => 1_u8,
            HostPreset::CiDedicated => 2_u8,
        };
        self.host_preset_code.store(preset_code, Ordering::Relaxed);

        let Some(mem) = host_mem else {
            self.zram_orig_data_bytes.store(0, Ordering::Relaxed);
            self.zram_compr_data_bytes.store(0, Ordering::Relaxed);
            self.zram_mem_used_total_bytes.store(0, Ordering::Relaxed);
            self.zram_disksize_bytes.store(0, Ordering::Relaxed);
            self.zram_compression_ratio_milli
                .store(0, Ordering::Relaxed);
            self.zram_effective_density_headroom_bytes
                .store(0, Ordering::Relaxed);
            self.zram_effective_density_headroom_milli
                .store(1000, Ordering::Relaxed);
            return;
        };

        let eff_headroom_bytes = mem.effective_headroom_bytes();
        let eff_density_milli =
            (mem.effective_density_multiplier().max(1.0) * 1000.0).round() as u64;
        self.zram_effective_density_headroom_bytes
            .store(eff_headroom_bytes, Ordering::Relaxed);
        self.zram_effective_density_headroom_milli
            .store(eff_density_milli, Ordering::Relaxed);

        if let Some(zram) = &mem.zram {
            self.zram_orig_data_bytes
                .store(zram.orig_data_bytes, Ordering::Relaxed);
            self.zram_compr_data_bytes
                .store(zram.compr_data_bytes, Ordering::Relaxed);
            self.zram_mem_used_total_bytes
                .store(zram.mem_used_total_bytes, Ordering::Relaxed);
            self.zram_disksize_bytes
                .store(zram.total_disksize_bytes, Ordering::Relaxed);
            self.zram_compression_ratio_milli
                .store(u64::from(zram.compression_ratio_milli), Ordering::Relaxed);
            // Monotonic counter update so swap_faults_total never regresses.
            self.zram_swap_faults_total
                .fetch_max(zram.swap_faults_total, Ordering::Relaxed);
        } else {
            self.zram_orig_data_bytes.store(0, Ordering::Relaxed);
            self.zram_compr_data_bytes.store(0, Ordering::Relaxed);
            self.zram_mem_used_total_bytes.store(0, Ordering::Relaxed);
            self.zram_disksize_bytes.store(0, Ordering::Relaxed);
            self.zram_compression_ratio_milli
                .store(0, Ordering::Relaxed);
        }
    }

    /// Increments the counter of idle-aware proactive `zram` reclaim operations.
    pub fn inc_zram_idle_reclaims(&self, count: u64) {
        if count > 0 {
            self.zram_idle_reclaims_total
                .fetch_add(count, Ordering::Relaxed);
        }
    }

    fn host_preset_label(&self) -> &'static str {
        match self.host_preset_code.load(Ordering::Relaxed) {
            1 => "agent-density",
            2 => "ci-dedicated",
            _ => "balanced",
        }
    }

    /// Renders all worker metrics in Prometheus `0.0.4` text exposition format.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn render_prometheus(&self, node_id: &str, pool: &str) -> String {
        let labels = format!(
            "node=\"{}\",pool=\"{}\"",
            escape_prom_label(node_id),
            escape_prom_label(pool)
        );
        let mut out = String::with_capacity(2048);

        let _ = writeln!(
            out,
            "# HELP mabox_node_polls_total Total control-plane poll cycles completed by this worker."
        );
        let _ = writeln!(out, "# TYPE mabox_node_polls_total counter");
        let _ = writeln!(
            out,
            "mabox_node_polls_total{{{labels}}} {}",
            self.polls_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_poll_errors_total Total control-plane poll transport errors."
        );
        let _ = writeln!(out, "# TYPE mabox_node_poll_errors_total counter");
        let _ = writeln!(
            out,
            "mabox_node_poll_errors_total{{{labels}}} {}",
            self.poll_errors_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_commands_total Total lifecycle commands executed by this worker."
        );
        let _ = writeln!(out, "# TYPE mabox_node_commands_total counter");
        let _ = writeln!(
            out,
            "mabox_node_commands_total{{{labels}}} {}",
            self.commands_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_command_errors_total Total lifecycle commands that ended in error."
        );
        let _ = writeln!(out, "# TYPE mabox_node_command_errors_total counter");
        let _ = writeln!(
            out,
            "mabox_node_command_errors_total{{{labels}}} {}",
            self.command_errors_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_execs_total Total guest exec commands run by this worker."
        );
        let _ = writeln!(out, "# TYPE mabox_node_execs_total counter");
        let _ = writeln!(
            out,
            "mabox_node_execs_total{{{labels}}} {}",
            self.execs_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_exec_errors_total Total guest exec commands that failed."
        );
        let _ = writeln!(out, "# TYPE mabox_node_exec_errors_total counter");
        let _ = writeln!(
            out,
            "mabox_node_exec_errors_total{{{labels}}} {}",
            self.exec_errors_total.load(Ordering::Relaxed)
        );

        self.exec_duration.render_prometheus(
            &mut out,
            "mabox_node_exec_duration_seconds",
            "Guest exec execution latency in seconds.",
            &labels,
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_reattached_sandboxes_total Live microVMs reattached across worker startup."
        );
        let _ = writeln!(out, "# TYPE mabox_node_reattached_sandboxes_total counter");
        let _ = writeln!(
            out,
            "mabox_node_reattached_sandboxes_total{{{labels}}} {}",
            self.reattached_sandboxes_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_reattach_failed_total Sandboxes that failed reattach and were failed closed."
        );
        let _ = writeln!(out, "# TYPE mabox_node_reattach_failed_total counter");
        let _ = writeln!(
            out,
            "mabox_node_reattach_failed_total{{{labels}}} {}",
            self.reattach_failed_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_active_sandboxes Current active sandboxes hosted by this worker."
        );
        let _ = writeln!(out, "# TYPE mabox_node_active_sandboxes gauge");
        let _ = writeln!(
            out,
            "mabox_node_active_sandboxes{{{labels}}} {}",
            self.active_sandboxes.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_host_memory_used_percent Last reported host memory utilization percentage."
        );
        let _ = writeln!(out, "# TYPE mabox_node_host_memory_used_percent gauge");
        let _ = writeln!(
            out,
            "mabox_node_host_memory_used_percent{{{labels}}} {}",
            self.host_memory_used_pct.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_zram_orig_data_bytes Uncompressed bytes currently stored in host zram compressed swap."
        );
        let _ = writeln!(out, "# TYPE mabox_node_zram_orig_data_bytes gauge");
        let _ = writeln!(
            out,
            "mabox_node_zram_orig_data_bytes{{{labels}}} {}",
            self.zram_orig_data_bytes.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_zram_compr_data_bytes Compressed bytes currently stored in host zram compressed swap."
        );
        let _ = writeln!(out, "# TYPE mabox_node_zram_compr_data_bytes gauge");
        let _ = writeln!(
            out,
            "mabox_node_zram_compr_data_bytes{{{labels}}} {}",
            self.zram_compr_data_bytes.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_zram_mem_used_total_bytes Physical host RAM bytes consumed by zram allocator including metadata."
        );
        let _ = writeln!(out, "# TYPE mabox_node_zram_mem_used_total_bytes gauge");
        let _ = writeln!(
            out,
            "mabox_node_zram_mem_used_total_bytes{{{labels}}} {}",
            self.zram_mem_used_total_bytes.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_zram_disksize_bytes Total configured host zram swap capacity in bytes."
        );
        let _ = writeln!(out, "# TYPE mabox_node_zram_disksize_bytes gauge");
        let _ = writeln!(
            out,
            "mabox_node_zram_disksize_bytes{{{labels}}} {}",
            self.zram_disksize_bytes.load(Ordering::Relaxed)
        );

        #[allow(clippy::cast_precision_loss)]
        let compression_ratio =
            self.zram_compression_ratio_milli.load(Ordering::Relaxed) as f64 / 1000.0;
        let _ = writeln!(
            out,
            "# HELP mabox_node_zram_compression_ratio Observed host zram compression ratio (orig_data_bytes / compr_data_bytes)."
        );
        let _ = writeln!(out, "# TYPE mabox_node_zram_compression_ratio gauge");
        let _ = writeln!(
            out,
            "mabox_node_zram_compression_ratio{{{labels}}} {compression_ratio:.3}"
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_zram_swap_faults_total Cumulative zram swap-in decompression fault operations."
        );
        let _ = writeln!(out, "# TYPE mabox_node_zram_swap_faults_total counter");
        let _ = writeln!(
            out,
            "mabox_node_zram_swap_faults_total{{{labels}}} {}",
            self.zram_swap_faults_total.load(Ordering::Relaxed)
        );

        let preset_labels = format!("{labels},preset=\"{}\"", self.host_preset_label());
        let _ = writeln!(
            out,
            "# HELP mabox_node_zram_effective_density_headroom_bytes Effective uncompressed memory headroom combining available RAM and bounded zram capacity."
        );
        let _ = writeln!(
            out,
            "# TYPE mabox_node_zram_effective_density_headroom_bytes gauge"
        );
        let _ = writeln!(
            out,
            "mabox_node_zram_effective_density_headroom_bytes{{{preset_labels}}} {}",
            self.zram_effective_density_headroom_bytes
                .load(Ordering::Relaxed)
        );

        #[allow(clippy::cast_precision_loss)]
        let density_ratio = self
            .zram_effective_density_headroom_milli
            .load(Ordering::Relaxed) as f64
            / 1000.0;
        let _ = writeln!(
            out,
            "# HELP mabox_node_zram_effective_density_headroom_ratio Effective active memory density multiplier relative to physical RAM for the active host preset."
        );
        let _ = writeln!(
            out,
            "# TYPE mabox_node_zram_effective_density_headroom_ratio gauge"
        );
        let _ = writeln!(
            out,
            "mabox_node_zram_effective_density_headroom_ratio{{{preset_labels}}} {density_ratio:.3}"
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_zram_idle_reclaims_total Total idle-aware proactive cgroup v2 memory.reclaim operations triggered toward zram."
        );
        let _ = writeln!(out, "# TYPE mabox_node_zram_idle_reclaims_total counter");
        let _ = writeln!(
            out,
            "mabox_node_zram_idle_reclaims_total{{{labels}}} {}",
            self.zram_idle_reclaims_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_node_uptime_seconds Worker process uptime in seconds."
        );
        let _ = writeln!(out, "# TYPE mabox_node_uptime_seconds gauge");
        let _ = writeln!(
            out,
            "mabox_node_uptime_seconds{{{labels}}} {:.3}",
            self.started_at.elapsed().as_secs_f64()
        );

        out
    }
}

/// Handle to a running background worker `/metrics` & `/healthz` HTTP server.
pub struct NodeMetricsServerHandle {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl NodeMetricsServerHandle {
    /// Returns the bound listening address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stops accepting connections and joins the listener thread so the bound
    /// TCP socket is released immediately (critical for Track A `SIGUSR2` handover).
    pub fn shutdown(&mut self) {
        if !self.stop.swap(true, Ordering::SeqCst) {
            let wake_addr = if self.local_addr.ip().is_unspecified() {
                SocketAddr::from(([127, 0, 0, 1], self.local_addr.port()))
            } else {
                self.local_addr
            };
            let _ = TcpStream::connect_timeout(&wake_addr, Duration::from_millis(200));
        }
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for NodeMetricsServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Starts a lightweight background HTTP server exposing `GET /metrics` (Prometheus 0.0.4)
/// and `GET /healthz` for `mabox-node-agent` (`MABOX_NODE_METRICS_ADDR`).
///
/// # Errors
///
/// Returns an I/O error if binding `addr` fails.
pub fn start_node_metrics_server(
    addr: SocketAddr,
    node_id: String,
    pool: String,
    metrics: Arc<NodeMetrics>,
) -> io::Result<NodeMetricsServerHandle> {
    let listener = TcpListener::bind(addr)?;
    let local_addr = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);

    let join = thread::Builder::new()
        .name("mabox-node-metrics".to_owned())
        .spawn(move || {
            for incoming in listener.incoming() {
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                let Ok(mut stream) = incoming else {
                    continue;
                };
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                handle_metrics_connection(&mut stream, &node_id, &pool, &metrics);
            }
        })?;

    Ok(NodeMetricsServerHandle {
        local_addr,
        stop,
        join: Some(join),
    })
}

fn handle_metrics_connection(
    stream: &mut TcpStream,
    node_id: &str,
    pool: &str,
    metrics: &NodeMetrics,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let mut buf = [0_u8; 2048];
    let Ok(n) = stream.read(&mut buf) else {
        return;
    };
    if n == 0 {
        return;
    }
    let req_line = String::from_utf8_lossy(&buf[..n]);
    let first_line = req_line.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/").split('?').next().unwrap_or("/");

    let (status, content_type, body) = if method == "GET" && path == "/metrics" {
        (
            "200 OK",
            PROMETHEUS_CONTENT_TYPE,
            metrics.render_prometheus(node_id, pool),
        )
    } else if method == "GET" && matches!(path, "/healthz" | "/readyz") {
        let json = serde_json::json!({
            "status": "ok",
            "node_id": node_id,
            "pool": pool,
            "active_sandboxes": metrics.active_sandboxes.load(Ordering::Relaxed),
        });
        ("200 OK", "application/json", json.to_string())
    } else {
        (
            "404 Not Found",
            "text/plain; charset=utf-8",
            "not found\n".to_owned(),
        )
    };

    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::Arc;
    use std::time::Duration;

    use super::{NodeMetrics, start_node_metrics_server};

    #[test]
    fn node_metrics_server_serves_prometheus_and_healthz() {
        let metrics = Arc::new(NodeMetrics::new());
        metrics.inc_poll();
        metrics.record_command(true);
        metrics.record_exec(true, Duration::from_millis(12));
        metrics.record_reattach(2, 1);
        metrics.set_active_sandboxes(4);
        metrics.set_host_memory_used_pct(55);
        let gib = 1024_u64 * 1024 * 1024;
        metrics.set_zram_telemetry(
            Some(&crate::HostMemoryInfo {
                total_mib: 16_384,
                available_mib: 8_192,
                zram: Some(crate::HostZramStatus {
                    active_devices: 1,
                    comp_algorithm: Some("zstd".to_owned()),
                    total_disksize_bytes: 16 * gib,
                    orig_data_bytes: 3 * gib,
                    compr_data_bytes: gib,
                    mem_used_total_bytes: gib,
                    headroom_bytes: 13 * gib,
                    compression_ratio_milli: 3000,
                    swap_faults_total: 128,
                }),
            }),
            crate::HostPreset::AgentDensity,
        );
        metrics.inc_zram_idle_reclaims(3);

        let handle = start_node_metrics_server(
            "127.0.0.1:0".parse().expect("addr"),
            "kvm-1".to_owned(),
            "us-west".to_owned(),
            Arc::clone(&metrics),
        )
        .expect("start node metrics server");

        let mut sock = TcpStream::connect(handle.local_addr()).expect("connect metrics");
        sock.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .expect("write");
        let mut raw = String::new();
        sock.read_to_string(&mut raw).expect("read");
        assert!(raw.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(raw.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8"));
        assert!(raw.contains("mabox_node_polls_total{node=\"kvm-1\",pool=\"us-west\"} 1"));
        assert!(raw.contains("mabox_node_commands_total{node=\"kvm-1\",pool=\"us-west\"} 1"));
        assert!(raw.contains("mabox_node_execs_total{node=\"kvm-1\",pool=\"us-west\"} 1"));
        assert!(
            raw.contains(
                "mabox_node_reattached_sandboxes_total{node=\"kvm-1\",pool=\"us-west\"} 2"
            )
        );
        assert!(raw.contains("mabox_node_active_sandboxes{node=\"kvm-1\",pool=\"us-west\"} 4"));
        assert!(raw.contains(
            "mabox_node_zram_orig_data_bytes{node=\"kvm-1\",pool=\"us-west\"} 3221225472"
        ));
        assert!(raw.contains(
            "mabox_node_zram_compr_data_bytes{node=\"kvm-1\",pool=\"us-west\"} 1073741824"
        ));
        assert!(
            raw.contains(
                "mabox_node_zram_compression_ratio{node=\"kvm-1\",pool=\"us-west\"} 3.000"
            )
        );
        assert!(
            raw.contains("mabox_node_zram_swap_faults_total{node=\"kvm-1\",pool=\"us-west\"} 128")
        );
        assert!(raw.contains(
            "mabox_node_zram_effective_density_headroom_bytes{node=\"kvm-1\",pool=\"us-west\",preset=\"agent-density\"}"
        ));
        assert!(raw.contains(
            "mabox_node_zram_effective_density_headroom_ratio{node=\"kvm-1\",pool=\"us-west\",preset=\"agent-density\"}"
        ));
        assert!(
            raw.contains("mabox_node_zram_idle_reclaims_total{node=\"kvm-1\",pool=\"us-west\"} 3")
        );

        let mut health_sock = TcpStream::connect(handle.local_addr()).expect("connect healthz");
        health_sock
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .expect("write healthz");
        let mut health_raw = String::new();
        health_sock
            .read_to_string(&mut health_raw)
            .expect("read healthz");
        assert!(health_raw.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(health_raw.contains("\"active_sandboxes\":4"));
    }
}
