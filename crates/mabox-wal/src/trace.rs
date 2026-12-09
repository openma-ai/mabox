//! Optional runtime ILVM trace recorder for `formal/ilvm/quorum_wal.ilvm`.
//!
//! Emits structured JSONL trace events at every verified checkpoint
//! (`@raft_append`, `@raft_fence`, `@reconcile_read`, `@oss_put_segment`,
//! `@oss_put_manifest`, `@raft_purge`) so real 3-node `openraft` runs can be
//! cross-checked directly with `ilvm trace check formal/ilvm/quorum_wal.ilvm <trace.jsonl>`.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::Serialize;

/// Outcome recorded at an ILVM checkpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum TraceOutcome {
    Ok,
    Rejected,
    Ambiguous,
}

/// One JSONL runtime trace record compatible with `ilvm trace check`.
#[derive(Clone, Debug, Serialize)]
pub struct WalTraceEvent {
    pub flow: &'static str,
    pub checkpoint: &'static str,
    pub effect: &'static str,
    pub outcome: TraceOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shard_id: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vol_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vol_lsn: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raft_index: Option<u64>,
}

/// Thread-safe JSONL trace sink for runtime trace validation.
#[derive(Clone)]
pub struct WalTraceRecorder {
    events: Arc<Mutex<Vec<WalTraceEvent>>>,
    file_path: Option<PathBuf>,
}

impl WalTraceRecorder {
    /// Creates an in-memory trace recorder.
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            events: Arc::new(Mutex::new(Vec::new())),
            file_path: None,
        }
    }

    /// Creates a trace recorder that also appends each JSONL line to `path`.
    #[must_use]
    pub fn to_file(path: impl AsRef<Path>) -> Self {
        Self {
            events: Arc::new(Mutex::new(Vec::new())),
            file_path: Some(path.as_ref().to_path_buf()),
        }
    }

    /// Appends one checkpoint event.
    pub fn record(&self, event: WalTraceEvent) {
        if let Some(path) = &self.file_path
            && let Ok(line) = serde_json::to_string(&event)
            && let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path)
        {
            let _ = writeln!(file, "{line}");
        }
        let mut guard = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.push(event);
    }

    /// Returns a snapshot of all recorded events.
    #[must_use]
    pub fn snapshot(&self) -> Vec<WalTraceEvent> {
        let guard = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clone()
    }

    /// Writes all recorded events to `path` as `ilvm trace check`-compatible JSONL
    /// (`{"kind":"start","flow":...}` followed by `{"kind":"effect_ok"|"effect_rejected"|"effect_ambiguous"}`).
    ///
    /// # Errors
    ///
    /// Returns an I/O error if writing fails.
    pub fn write_jsonl(&self, path: impl AsRef<Path>) -> io::Result<()> {
        let events = self.snapshot();
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(path)?;
        for ev in events {
            let start_line = serde_json::json!({
                "kind": "start",
                "flow": ev.flow,
                "args": {}
            });
            writeln!(file, "{start_line}")?;
            let effect_kind = match ev.outcome {
                TraceOutcome::Ok => "effect_ok",
                TraceOutcome::Rejected => "effect_rejected",
                TraceOutcome::Ambiguous => "effect_ambiguous",
            };
            let effect_line = serde_json::json!({
                "kind": effect_kind,
                "checkpoint": ev.checkpoint,
                "effect": ev.effect
            });
            writeln!(file, "{effect_line}")?;
        }
        file.sync_data()?;
        Ok(())
    }
}

/// Jepsen / `ilvm trace consistency` JSONL operation history recorder for
/// linearizable CAS (`FenceVolume`) and linearizable `ReadIndex` (`GetVolumeState`)
/// auditing (`ilvm trace consistency <history.jsonl> --model linearizable`).
#[derive(Clone, Default)]
pub struct JepsenHistoryRecorder {
    events: Arc<Mutex<Vec<serde_json::Value>>>,
}

impl JepsenHistoryRecorder {
    /// Creates an empty Jepsen history recorder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a `write(val)` invoke + completion pair (e.g. initial epoch = 1).
    pub fn record_write_init(&self, process: u64, value: u64) {
        let mut guard = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx0 = guard.len();
        guard.push(serde_json::json!({
            "index": idx0,
            "time": idx0,
            "process": process,
            "type": "invoke",
            "f": "write",
            "value": value
        }));
        let idx1 = guard.len();
        guard.push(serde_json::json!({
            "index": idx1,
            "time": idx1,
            "process": process,
            "type": "ok",
            "f": "write",
            "value": value
        }));
    }

    /// Records a `cas([from, to])` invocation before sending `FenceVolume`.
    pub fn invoke_cas(&self, process: u64, from: u64, to: u64) {
        let mut guard = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = guard.len();
        guard.push(serde_json::json!({
            "index": idx,
            "time": idx,
            "process": process,
            "type": "invoke",
            "f": "cas",
            "value": [from, to]
        }));
    }

    /// Records a `cas([from, to])` completion (`"ok"`, `"fail"`, or `"info"`).
    pub fn complete_cas(&self, process: u64, outcome: &'static str, from: u64, to: u64) {
        let mut guard = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = guard.len();
        guard.push(serde_json::json!({
            "index": idx,
            "time": idx,
            "process": process,
            "type": outcome,
            "f": "cas",
            "value": [from, to]
        }));
    }

    /// Records a linearizable `read` invocation before calling `get_volume_state`.
    pub fn invoke_read(&self, process: u64) {
        let mut guard = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = guard.len();
        guard.push(serde_json::json!({
            "index": idx,
            "time": idx,
            "process": process,
            "type": "invoke",
            "f": "read",
            "value": serde_json::Value::Null
        }));
    }

    /// Records a linearizable `read` completion (`"ok"` with value or `"fail"`/`"info"`).
    pub fn complete_read(&self, process: u64, outcome: &'static str, value: Option<u64>) {
        let mut guard = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = guard.len();
        let val = value.map_or(serde_json::Value::Null, serde_json::Value::from);
        guard.push(serde_json::json!({
            "index": idx,
            "time": idx,
            "process": process,
            "type": outcome,
            "f": "read",
            "value": val
        }));
    }

    /// Writes the recorded Jepsen history as JSONL to `path`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if writing fails.
    pub fn write_jsonl(&self, path: impl AsRef<Path>) -> io::Result<()> {
        let events = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(path)?;
        for ev in events {
            writeln!(file, "{ev}")?;
        }
        file.sync_data()?;
        Ok(())
    }
}
