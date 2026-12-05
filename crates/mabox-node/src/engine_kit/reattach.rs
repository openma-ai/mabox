//! Engine-agnostic Track A zero-pause reattach ledger (ADR-012 generalized for
//! `crun`, `gVisor`, and every future detached sandbox engine).
//!
//! Because `crun run -d` and `runsc run --detach` naturally run outside the
//! `mabox-node-agent` process tree (and systemd `KillMode=process` spares child
//! sandboxes during `mabox-node-agent` hot reload), persisting one tiny JSON
//! descriptor per live sandbox enables **0 ms interruption** hot upgrades
//! without needing an external shim binary.

use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Persisted lightweight metadata describing one detached running sandbox.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DetachedSandboxRecord {
    pub sandbox_id: String,
    /// Engine identifier (`"crun"`, `"gvisor"`, `"kata"`, etc.).
    pub engine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    pub bundle_dir: PathBuf,
    pub rootfs_dir: PathBuf,
    #[serde(default)]
    pub overlay_mounted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_slot: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ip: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_ip: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netns_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_veth: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_veth: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nft_table: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_port: Option<u16>,
    #[serde(default)]
    pub share_host_network: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_cpus: Vec<usize>,
    #[serde(default)]
    pub cpu_millicores: u32,
    #[serde(default)]
    pub memory_mib: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allocated_gpus: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub writable_volumes: Vec<(String, PathBuf)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_port: Option<u16>,
    #[serde(default)]
    pub nvproxy_enabled: bool,
    #[serde(default)]
    pub started_unix_ms: u64,
}

/// Partitioned scan outcome returned by [`DetachedSandboxLedger::scan`].
#[derive(Clone, Debug, Default)]
pub struct ReattachScanResult {
    /// Records whose container/sandbox was verified live by the engine probe.
    pub live: Vec<DetachedSandboxRecord>,
    /// Records whose container/sandbox is no longer running (safe to garbage-collect).
    pub stale: Vec<DetachedSandboxRecord>,
}

/// Atomic on-disk ledger of live detached sandboxes rooted under
/// `<work_dir>/reattach/`.
#[derive(Clone, Debug)]
pub struct DetachedSandboxLedger {
    dir: PathBuf,
}

impl DetachedSandboxLedger {
    /// Creates a ledger rooted at `work_dir.join("reattach")`.
    #[must_use]
    pub fn new(work_dir: impl AsRef<Path>) -> Self {
        Self {
            dir: work_dir.as_ref().join("reattach"),
        }
    }

    /// Returns the ledger directory path.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn record_path(&self, sandbox_id: &str) -> PathBuf {
        let safe: String = sandbox_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.dir.join(format!("{safe}.json"))
    }

    /// Atomically persists `record` via temp-file write + rename.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if directory creation or atomic file write fails.
    pub fn record(&self, record: &DetachedSandboxRecord) -> io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        let dst = self.record_path(&record.sandbox_id);
        let tmp = self
            .dir
            .join(format!(".{}.{}.tmp", record.sandbox_id, std::process::id()));
        let encoded = serde_json::to_vec_pretty(record)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        fs::write(&tmp, encoded)?;
        fs::rename(&tmp, &dst)?;
        Ok(())
    }

    /// Removes the ledger record for `sandbox_id` (best-effort idempotent).
    pub fn remove(&self, sandbox_id: &str) {
        let _ = fs::remove_file(self.record_path(sandbox_id));
    }

    /// Scans all persisted records matching `predicate`, invoking `is_alive`
    /// (typically `crun state` / `runsc state` == `"running"`) to partition
    /// them into live reattachable vs stale dead sandboxes.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if the ledger directory cannot be read.
    pub fn scan<P, L>(&self, mut predicate: P, mut is_alive: L) -> io::Result<ReattachScanResult>
    where
        P: FnMut(&str) -> bool,
        L: FnMut(&DetachedSandboxRecord) -> bool,
    {
        let mut out = ReattachScanResult::default();
        if !self.dir.is_dir() {
            return Ok(out);
        }
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let path = entry.path();
            if path
                .extension()
                .and_then(std::ffi::OsStr::to_str)
                .is_none_or(|ext| !ext.eq_ignore_ascii_case("json"))
            {
                continue;
            }
            let Ok(raw) = fs::read(&path) else {
                continue;
            };
            let Ok(record) = serde_json::from_slice::<DetachedSandboxRecord>(&raw) else {
                let _ = fs::remove_file(&path);
                continue;
            };
            if !predicate(&record.sandbox_id) {
                continue;
            }
            if is_alive(&record) {
                out.live.push(record);
            } else {
                out.stale.push(record);
            }
        }
        out.live.sort_by(|a, b| a.sandbox_id.cmp(&b.sandbox_id));
        out.stale.sort_by(|a, b| a.sandbox_id.cmp(&b.sandbox_id));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detached_ledger_round_trips_and_partitions_live_vs_stale_for_reattach() {
        let dir =
            std::env::temp_dir().join(format!("mabox-reattach-ledger-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let ledger = DetachedSandboxLedger::new(&dir);

        let rec_live = DetachedSandboxRecord {
            sandbox_id: "sb-live".to_owned(),
            engine: "crun".to_owned(),
            tenant: Some("acme".to_owned()),
            bundle_dir: dir.join("bundles/sb-live"),
            rootfs_dir: dir.join("bundles/sb-live/rootfs"),
            overlay_mounted: true,
            net_slot: Some(4),
            host_ip: Some(Ipv4Addr::new(10, 200, 0, 17)),
            container_ip: Some(Ipv4Addr::new(10, 200, 0, 18)),
            netns_name: Some("mbx_crun_4".to_owned()),
            host_veth: Some("mbxc4h".to_owned()),
            container_veth: Some("mbxc4c".to_owned()),
            nft_table: Some("mbx_crun_fw".to_owned()),
            proxy_port: Some(19000),
            share_host_network: false,
            pinned_cpus: vec![0, 2],
            cpu_millicores: 2000,
            memory_mib: 1024,
            allocated_gpus: Vec::new(),
            writable_volumes: Vec::new(),
            service_port: Some(8080),
            nvproxy_enabled: false,
            started_unix_ms: 1_700_000_000_000,
        };
        let mut rec_dead = rec_live.clone();
        rec_dead.sandbox_id = "sb-dead".to_owned();
        rec_dead.net_slot = Some(5);

        ledger.record(&rec_live).expect("record live");
        ledger.record(&rec_dead).expect("record dead");

        let scan = ledger
            .scan(|_| true, |r| r.sandbox_id == "sb-live")
            .expect("scan");
        assert_eq!(scan.live.len(), 1);
        assert_eq!(scan.live[0].sandbox_id, "sb-live");
        assert_eq!(scan.live[0].net_slot, Some(4));
        assert_eq!(scan.live[0].pinned_cpus, vec![0, 2]);
        assert_eq!(scan.stale.len(), 1);
        assert_eq!(scan.stale[0].sandbox_id, "sb-dead");

        ledger.remove("sb-dead");
        let scan2 = ledger.scan(|_| true, |_| true).expect("scan2");
        assert_eq!(scan2.live.len(), 1);
        assert_eq!(scan2.stale.len(), 0);

        let _ = fs::remove_dir_all(&dir);
    }
}
