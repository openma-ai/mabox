//! Lightweight local runtime and deterministic chaos harness.
//!
//! `InMemoryRuntime` deliberately models lifecycle behavior without starting a
//! process or allocating a VM. It is intended for high-volume integration and
//! state-machine tests. It must never be used as a production isolation
//! boundary.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mabox_control::SandboxPolicy;
use mabox_core::{SandboxId, SandboxSpec, SandboxState};
use mabox_storage::{LayerStore, manifest_digests};
use serde::{Deserialize, Serialize};

use super::{
    ActiveExecProcess, CheckpointRef, ExecRequest, ExecSignal, GuestArchiveStats, GuestDirEntry,
    GuestExecResult, GuestExecSignalResult, GuestFileData, GuestOutputStream, GuestPathStat,
    NodeAgent, RuntimeControl,
};

static NEXT_IN_MEMORY_PID: AtomicU32 = AtomicU32::new(1000);
const IN_MEMORY_DEFAULT_MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;
const IN_MEMORY_ARCHIVE_CHUNK_BYTES: usize = 64 * 1024;

/// Configuration for the in-memory local test runtime.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct InMemoryRuntimeConfig {
    /// Aggregate virtual CPU budget. Zero means unlimited.
    pub capacity_vcpus: u32,
    /// Aggregate memory budget in MiB. Zero means unlimited.
    pub capacity_memory_mib: u64,
    /// Inject a runtime error on every Nth operation when set.
    pub fail_every: Option<usize>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InMemoryState {
    Running,
    Paused,
}

#[derive(Debug)]
struct InMemoryActiveExec {
    request_id: u64,
    exec_id: Option<String>,
    pid: u32,
    program: String,
    started_unix_ms: u64,
    signal: Mutex<Option<ExecSignal>>,
    notify: Condvar,
}

#[derive(Debug)]
struct InMemorySandboxData {
    files: BTreeMap<String, (Vec<u8>, u32)>,
    dirs: BTreeSet<String>,
    active_execs: HashMap<String, Arc<InMemoryActiveExec>>,
}

impl Default for InMemorySandboxData {
    fn default() -> Self {
        let mut dirs = BTreeSet::new();
        dirs.insert("/".to_owned());
        dirs.insert("/tmp".to_owned());
        dirs.insert("/workspace".to_owned());
        Self {
            files: BTreeMap::new(),
            dirs,
            active_execs: HashMap::new(),
        }
    }
}

/// Lock-free handle bound to an [`InMemoryRuntime`] sandbox supporting live
/// streaming exec, process signaling, native virtual FS, and streaming tar archives.
#[derive(Clone, Debug)]
pub struct InMemoryExecHandle {
    data: Arc<Mutex<InMemorySandboxData>>,
}

struct InMemoryExecGuard {
    data: Arc<Mutex<InMemorySandboxData>>,
    key: String,
}

impl Drop for InMemoryExecGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.data.lock() {
            guard.active_execs.remove(&self.key);
        }
    }
}

fn normalize_virtual_path(raw: &str) -> Result<String, InMemoryRuntimeError> {
    if raw.is_empty() || !raw.starts_with('/') || raw.as_bytes().contains(&0) {
        return Err(InMemoryRuntimeError::Fs(format!(
            "sandbox path must be a clean absolute path: {raw:?}"
        )));
    }
    let mut parts: Vec<&str> = Vec::new();
    for segment in raw.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        Ok("/".to_owned())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

fn ensure_virtual_parent_dirs(dirs: &mut BTreeSet<String>, path: &str) {
    let mut current = String::new();
    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if segments.len() <= 1 {
        return;
    }
    for seg in &segments[..segments.len() - 1] {
        if seg.is_empty() {
            continue;
        }
        current.push('/');
        current.push_str(seg);
        dirs.insert(current.clone());
    }
}

fn wait_interruptible(active: &InMemoryActiveExec, duration: Duration) -> Option<ExecSignal> {
    let deadline = Instant::now() + duration;
    let mut guard = active.signal.lock().unwrap_or_else(PoisonError::into_inner);
    loop {
        if let Some(sig) = *guard {
            return Some(sig);
        }
        let remaining = deadline.checked_duration_since(Instant::now())?;
        if remaining.is_zero() {
            return None;
        }
        let (next, _) = active
            .notify
            .wait_timeout(guard, remaining)
            .unwrap_or_else(PoisonError::into_inner);
        guard = next;
    }
}

impl InMemoryExecHandle {
    /// Executes one command inside the in-memory sandbox.
    ///
    /// # Errors
    ///
    /// Returns [`InMemoryRuntimeError`] on failure.
    pub fn exec(&self, request: &ExecRequest) -> Result<GuestExecResult, InMemoryRuntimeError> {
        let mut noop = |_: GuestOutputStream, _: &[u8]| {};
        self.exec_streaming(request, None, &mut noop)
    }

    /// Executes one command with live chunk callbacks and interruptible signal tracking.
    ///
    /// # Errors
    ///
    /// Returns [`InMemoryRuntimeError`] on failure.
    pub fn exec_streaming(
        &self,
        request: &ExecRequest,
        exec_id: Option<&str>,
        on_chunk: &mut dyn FnMut(GuestOutputStream, &[u8]),
    ) -> Result<GuestExecResult, InMemoryRuntimeError> {
        let key = exec_id.map_or_else(|| format!("req:{}", request.request_id), ToOwned::to_owned);
        let pid = NEXT_IN_MEMORY_PID.fetch_add(1, Ordering::Relaxed);
        let started_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let active = Arc::new(InMemoryActiveExec {
            request_id: request.request_id,
            exec_id: exec_id.map(ToOwned::to_owned),
            pid,
            program: request.program.clone(),
            started_unix_ms,
            signal: Mutex::new(None),
            notify: Condvar::new(),
        });
        {
            let mut guard = self.data.lock().unwrap_or_else(PoisonError::into_inner);
            guard.active_execs.insert(key.clone(), Arc::clone(&active));
        }
        let _active_guard = InMemoryExecGuard {
            data: Arc::clone(&self.data),
            key,
        };

        let mut stdout = Vec::new();
        let exit_code = if request.program == "/bin/false" || request.program == "false" {
            1
        } else if request.program == "/bin/echo" || request.program == "echo" {
            let mut line = request.args.join(" ").into_bytes();
            line.push(b'\n');
            on_chunk(GuestOutputStream::Stdout, &line);
            stdout.extend_from_slice(&line);
            0
        } else if request.program == "/bin/sleep" || request.program == "sleep" {
            let secs: f64 = request
                .args
                .first()
                .and_then(|s| s.parse::<f64>().ok())
                .unwrap_or(1.0)
                .clamp(0.0, 300.0);
            let dur = Duration::from_secs_f64(secs);
            if let Some(sig) = wait_interruptible(&active, dur) {
                128 + sig.signal_number()
            } else {
                0
            }
        } else if request.program == "stream-chunks" {
            let delay_ms = request
                .args
                .first()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(30)
                .min(5_000);
            let mut code = 0;
            for (idx, part) in request.args.iter().skip(1).enumerate() {
                if idx > 0
                    && delay_ms > 0
                    && let Some(sig) = wait_interruptible(&active, Duration::from_millis(delay_ms))
                {
                    code = 128 + sig.signal_number();
                    break;
                }
                let mut chunk = part.as_bytes().to_vec();
                chunk.push(b'\n');
                on_chunk(GuestOutputStream::Stdout, &chunk);
                stdout.extend_from_slice(&chunk);
            }
            code
        } else {
            let line = b"in-memory-runtime\n";
            on_chunk(GuestOutputStream::Stdout, line);
            stdout.extend_from_slice(line);
            0
        };
        Ok(GuestExecResult {
            stdout,
            stderr: Vec::new(),
            exit_code,
        })
    }

    /// Delivers a signal to an active in-memory exec.
    ///
    /// # Errors
    ///
    /// Never fails in-memory; returns `delivered = false` if not running.
    pub fn signal_exec(
        &self,
        target_request_id: Option<u64>,
        exec_id: Option<&str>,
        signal: ExecSignal,
    ) -> Result<GuestExecSignalResult, InMemoryRuntimeError> {
        let target = {
            let guard = self.data.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(eid) = exec_id {
                guard.active_execs.get(eid).cloned()
            } else {
                target_request_id.and_then(|rid| {
                    guard
                        .active_execs
                        .values()
                        .find(|entry| entry.request_id == rid)
                        .cloned()
                })
            }
        };
        let Some(active) = target else {
            return Ok(GuestExecSignalResult {
                delivered: false,
                pid: None,
            });
        };
        {
            let mut sig_guard = active.signal.lock().unwrap_or_else(PoisonError::into_inner);
            *sig_guard = Some(signal);
        }
        active.notify.notify_all();
        Ok(GuestExecSignalResult {
            delivered: true,
            pid: Some(active.pid),
        })
    }

    /// Lists active running exec processes in this in-memory sandbox.
    ///
    /// # Errors
    ///
    /// Returns [`InMemoryRuntimeError`] on failure.
    pub fn list_processes(&self) -> Result<Vec<ActiveExecProcess>, InMemoryRuntimeError> {
        let guard = self.data.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out: Vec<ActiveExecProcess> = guard
            .active_execs
            .values()
            .map(|entry| ActiveExecProcess {
                request_id: entry.request_id,
                exec_id: entry.exec_id.clone(),
                pid: entry.pid,
                program: entry.program.clone(),
                started_unix_ms: entry.started_unix_ms,
            })
            .collect();
        out.sort_by_key(|p| p.started_unix_ms);
        Ok(out)
    }

    /// Reads a file from the virtual in-memory filesystem.
    ///
    /// # Errors
    ///
    /// Returns [`InMemoryRuntimeError::Fs`] if the path is invalid or missing.
    pub fn read_file(
        &self,
        raw_path: &str,
        max_bytes: Option<u64>,
    ) -> Result<GuestFileData, InMemoryRuntimeError> {
        let path = normalize_virtual_path(raw_path)?;
        let guard = self.data.lock().unwrap_or_else(PoisonError::into_inner);
        let Some((bytes, _)) = guard.files.get(&path) else {
            return Err(InMemoryRuntimeError::Fs(format!(
                "No such file or directory: {path}"
            )));
        };
        let limit = usize::try_from(max_bytes.unwrap_or(u64::MAX)).unwrap_or(usize::MAX);
        let truncated = bytes.len() > limit;
        let data = if truncated {
            bytes[..limit].to_vec()
        } else {
            bytes.clone()
        };
        Ok(GuestFileData { data, truncated })
    }

    /// Writes a file to the virtual in-memory filesystem.
    ///
    /// # Errors
    ///
    /// Returns [`InMemoryRuntimeError::Fs`] if the path is invalid or parent dir is missing.
    pub fn write_file(
        &self,
        raw_path: &str,
        data: Vec<u8>,
        mode: Option<u32>,
        create_parents: bool,
    ) -> Result<u64, InMemoryRuntimeError> {
        let path = normalize_virtual_path(raw_path)?;
        if path == "/" {
            return Err(InMemoryRuntimeError::Fs("cannot write to /".to_owned()));
        }
        let mut guard = self.data.lock().unwrap_or_else(PoisonError::into_inner);
        let parent = Path::new(&path)
            .parent()
            .map_or_else(|| "/".to_owned(), |p| p.display().to_string());
        if !guard.dirs.contains(&parent) {
            if create_parents {
                ensure_virtual_parent_dirs(&mut guard.dirs, &path);
            } else {
                return Err(InMemoryRuntimeError::Fs(format!(
                    "parent directory does not exist: {parent}"
                )));
            }
        }
        let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        guard.files.insert(path, (data, mode.unwrap_or(0o644)));
        Ok(len)
    }

    /// Returns metadata for a virtual path.
    ///
    /// # Errors
    ///
    /// Returns [`InMemoryRuntimeError::Fs`] if the path is invalid.
    pub fn stat_path(&self, raw_path: &str) -> Result<GuestPathStat, InMemoryRuntimeError> {
        let path = normalize_virtual_path(raw_path)?;
        let guard = self.data.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((bytes, mode)) = guard.files.get(&path) {
            return Ok(GuestPathStat {
                exists: true,
                is_dir: false,
                is_file: true,
                size_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                mode: *mode,
            });
        }
        if guard.dirs.contains(&path) {
            return Ok(GuestPathStat {
                exists: true,
                is_dir: true,
                is_file: false,
                size_bytes: 0,
                mode: 0o040_755,
            });
        }
        Ok(GuestPathStat {
            exists: false,
            is_dir: false,
            is_file: false,
            size_bytes: 0,
            mode: 0,
        })
    }

    /// Lists direct entries inside a virtual directory.
    ///
    /// # Errors
    ///
    /// Returns [`InMemoryRuntimeError::Fs`] if the directory does not exist.
    pub fn list_dir(&self, raw_path: &str) -> Result<Vec<GuestDirEntry>, InMemoryRuntimeError> {
        let dir = normalize_virtual_path(raw_path)?;
        let guard = self.data.lock().unwrap_or_else(PoisonError::into_inner);
        if !guard.dirs.contains(&dir) {
            return Err(InMemoryRuntimeError::Fs(format!(
                "No such directory: {dir}"
            )));
        }
        let prefix = if dir == "/" {
            "/".to_owned()
        } else {
            format!("{dir}/")
        };
        let mut entries_map: BTreeMap<String, GuestDirEntry> = BTreeMap::new();
        for d in &guard.dirs {
            if let Some(rest) = d.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                entries_map.insert(
                    rest.to_owned(),
                    GuestDirEntry {
                        name: rest.to_owned(),
                        is_dir: true,
                        is_file: false,
                        size_bytes: 0,
                        mode: 0o040_755,
                    },
                );
            }
        }
        for (f, (bytes, mode)) in &guard.files {
            if let Some(rest) = f.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                entries_map.insert(
                    rest.to_owned(),
                    GuestDirEntry {
                        name: rest.to_owned(),
                        is_dir: false,
                        is_file: true,
                        size_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                        mode: *mode,
                    },
                );
            }
        }
        Ok(entries_map.into_values().collect())
    }

    /// Streams a tar archive of a virtual file or directory to `on_chunk`.
    ///
    /// # Errors
    ///
    /// Returns [`InMemoryRuntimeError::Fs`] if the path is missing or tar generation fails.
    pub fn archive_download(
        &self,
        raw_path: &str,
        max_bytes: Option<u64>,
        on_chunk: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> Result<GuestArchiveStats, InMemoryRuntimeError> {
        let path = normalize_virtual_path(raw_path)?;
        let limit = max_bytes
            .unwrap_or(IN_MEMORY_DEFAULT_MAX_ARCHIVE_BYTES)
            .min(IN_MEMORY_DEFAULT_MAX_ARCHIVE_BYTES);

        let snapshot_items: Vec<(String, Vec<u8>, u32)> = {
            let guard = self.data.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((bytes, mode)) = guard.files.get(&path) {
                let name = Path::new(&path)
                    .file_name()
                    .map_or_else(|| "file".to_owned(), |n| n.to_string_lossy().into_owned());
                vec![(name, bytes.clone(), *mode)]
            } else if guard.dirs.contains(&path) {
                let prefix = if path == "/" {
                    "/".to_owned()
                } else {
                    format!("{path}/")
                };
                guard
                    .files
                    .iter()
                    .filter_map(|(k, (bytes, mode))| {
                        k.strip_prefix(&prefix)
                            .map(|rel| (rel.to_owned(), bytes.clone(), *mode))
                    })
                    .collect()
            } else {
                return Err(InMemoryRuntimeError::Fs(format!(
                    "No such file or directory: {path}"
                )));
            }
        };

        let mut tar_buf = Vec::new();
        let mut entries_count = 0_u64;
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            for (rel, bytes, mode) in &snapshot_items {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
                hdr.set_mode(*mode);
                hdr.set_cksum();
                builder
                    .append_data(&mut hdr, rel, bytes.as_slice())
                    .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
                entries_count = entries_count.saturating_add(1);
            }
            builder
                .finish()
                .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
        }
        let total_bytes = u64::try_from(tar_buf.len()).unwrap_or(u64::MAX);
        if total_bytes > limit {
            return Err(InMemoryRuntimeError::Fs(format!(
                "archive size {total_bytes} exceeds limit {limit}"
            )));
        }
        for chunk in tar_buf.chunks(IN_MEMORY_ARCHIVE_CHUNK_BYTES) {
            on_chunk(chunk).map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
        }
        Ok(GuestArchiveStats {
            total_bytes,
            entries: entries_count,
        })
    }

    /// Extracts a tar archive safely into `raw_dest_dir` in the virtual filesystem.
    ///
    /// # Errors
    ///
    /// Returns [`InMemoryRuntimeError::Fs`] on invalid paths, Zip-Slip attempts, or tar errors.
    pub fn archive_upload(
        &self,
        raw_dest_dir: &str,
        create_parents: bool,
        max_bytes: Option<u64>,
        reader: &mut dyn Read,
    ) -> Result<GuestArchiveStats, InMemoryRuntimeError> {
        let dest_dir = normalize_virtual_path(raw_dest_dir)?;
        let limit = max_bytes
            .unwrap_or(IN_MEMORY_DEFAULT_MAX_ARCHIVE_BYTES)
            .min(IN_MEMORY_DEFAULT_MAX_ARCHIVE_BYTES);
        let mut raw_tar = Vec::new();
        reader
            .take(limit.saturating_add(1))
            .read_to_end(&mut raw_tar)
            .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
        let total_bytes = u64::try_from(raw_tar.len()).unwrap_or(u64::MAX);
        if total_bytes > limit {
            return Err(InMemoryRuntimeError::Fs(format!(
                "uploaded archive exceeds limit {limit}"
            )));
        }

        let mut extracted_files: Vec<(String, Vec<u8>, u32)> = Vec::new();
        let mut extracted_dirs: Vec<String> = Vec::new();
        let mut archive = tar::Archive::new(io::Cursor::new(&raw_tar));
        let entries_iter = archive
            .entries()
            .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
        for entry_res in entries_iter {
            let mut entry = entry_res.map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
            let entry_path = entry
                .path()
                .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?
                .into_owned();
            let mut clean = PathBuf::new();
            for comp in entry_path.components() {
                match comp {
                    Component::Normal(p) => clean.push(p),
                    Component::CurDir => {}
                    Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                        return Err(InMemoryRuntimeError::Fs(format!(
                            "unsafe archive entry path {:?} rejected",
                            entry_path.display()
                        )));
                    }
                }
            }
            if clean.as_os_str().is_empty() {
                continue;
            }
            let full = if dest_dir == "/" {
                format!("/{}", clean.display())
            } else {
                format!("{dest_dir}/{}", clean.display())
            };
            let full = normalize_virtual_path(&full)?;
            if entry.header().entry_type().is_dir() {
                extracted_dirs.push(full);
            } else if entry.header().entry_type().is_file() {
                let mode = entry.header().mode().unwrap_or(0o644);
                let mut content = Vec::new();
                entry
                    .read_to_end(&mut content)
                    .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
                extracted_files.push((full, content, mode));
            }
        }

        let mut guard = self.data.lock().unwrap_or_else(PoisonError::into_inner);
        if !guard.dirs.contains(&dest_dir) {
            if create_parents {
                ensure_virtual_parent_dirs(&mut guard.dirs, &dest_dir);
                guard.dirs.insert(dest_dir.clone());
            } else {
                return Err(InMemoryRuntimeError::Fs(format!(
                    "destination directory {dest_dir} does not exist"
                )));
            }
        }
        let entries_count =
            u64::try_from(extracted_dirs.len() + extracted_files.len()).unwrap_or(u64::MAX);
        for d in extracted_dirs {
            ensure_virtual_parent_dirs(&mut guard.dirs, &d);
            guard.dirs.insert(d);
        }
        for (f, bytes, mode) in extracted_files {
            ensure_virtual_parent_dirs(&mut guard.dirs, &f);
            guard.files.insert(f, (bytes, mode));
        }
        Ok(GuestArchiveStats {
            total_bytes,
            entries: entries_count,
        })
    }

    /// Applies a `dormant_upper/` OCI-whiteout `tar` delta (files, directories,
    /// `.wh.<name>`, and `.wh..wh..opq`) into the virtual filesystem.
    ///
    /// # Errors
    ///
    /// Returns [`InMemoryRuntimeError::Fs`] on malformed tar entries or unsafe paths.
    pub fn apply_dormant_upper_tar(&self, tar_bytes: &[u8]) -> Result<u64, InMemoryRuntimeError> {
        let mut archive = tar::Archive::new(io::Cursor::new(tar_bytes));
        let entries_iter = archive
            .entries()
            .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
        let mut applied = 0_u64;
        let mut guard = self.data.lock().unwrap_or_else(PoisonError::into_inner);
        for entry_res in entries_iter {
            let mut entry = entry_res.map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
            let entry_path = entry
                .path()
                .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?
                .into_owned();
            let mut clean = PathBuf::new();
            for comp in entry_path.components() {
                match comp {
                    Component::Normal(p) => clean.push(p),
                    Component::CurDir => {}
                    Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                        return Err(InMemoryRuntimeError::Fs(format!(
                            "unsafe dormant_upper tar entry {:?} rejected",
                            entry_path.display()
                        )));
                    }
                }
            }
            if clean.as_os_str().is_empty() {
                continue;
            }
            let file_name = clean
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            let parent = clean.parent().map_or_else(
                || "/".to_owned(),
                |p| {
                    if p.as_os_str().is_empty() {
                        "/".to_owned()
                    } else {
                        format!("/{}", p.display())
                    }
                },
            );
            if file_name == ".wh..wh..opq" {
                let prefix = if parent == "/" {
                    "/".to_owned()
                } else {
                    format!("{parent}/")
                };
                guard.files.retain(|k, _| !k.starts_with(&prefix));
                guard.dirs.retain(|d| d == "/" || !d.starts_with(&prefix));
                applied = applied.saturating_add(1);
                continue;
            }
            if let Some(target_name) = file_name.strip_prefix(".wh.") {
                let target = if parent == "/" {
                    format!("/{target_name}")
                } else {
                    format!("{parent}/{target_name}")
                };
                let target = normalize_virtual_path(&target)?;
                let target_prefix = format!("{target}/");
                guard.files.remove(&target);
                guard.files.retain(|k, _| !k.starts_with(&target_prefix));
                guard.dirs.remove(&target);
                guard.dirs.retain(|d| !d.starts_with(&target_prefix));
                applied = applied.saturating_add(1);
                continue;
            }
            let full = normalize_virtual_path(&format!("/{}", clean.display()))?;
            if entry.header().entry_type().is_dir() {
                ensure_virtual_parent_dirs(&mut guard.dirs, &full);
                guard.dirs.insert(full);
                applied = applied.saturating_add(1);
            } else if entry.header().entry_type().is_file() {
                let mode = entry.header().mode().unwrap_or(0o644);
                let mut content = Vec::new();
                entry
                    .read_to_end(&mut content)
                    .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
                ensure_virtual_parent_dirs(&mut guard.dirs, &full);
                guard.files.insert(full, (content, mode));
                applied = applied.saturating_add(1);
            }
        }
        Ok(applied)
    }
}

#[derive(Clone, Debug)]
struct InMemoryRecord {
    state: InMemoryState,
    vcpus: u32,
    memory_mib: u64,
    data: Arc<Mutex<InMemorySandboxData>>,
    last_checkpoint_id: Option<String>,
    policy: SandboxPolicy,
    observed_egress_hosts: Arc<Mutex<BTreeSet<String>>>,
}

/// Errors returned by the in-memory runtime.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InMemoryRuntimeError {
    Capacity {
        requested_vcpus: u32,
        requested_memory_mib: u64,
        available_vcpus: Option<u32>,
        available_memory_mib: Option<u64>,
    },
    NotFound(SandboxId),
    AlreadyExists(SandboxId),
    InvalidTransition {
        id: SandboxId,
        operation: &'static str,
    },
    InjectedFailure {
        operation: &'static str,
    },
    Fs(String),
}

impl fmt::Display for InMemoryRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Capacity {
                requested_vcpus,
                requested_memory_mib,
                available_vcpus,
                available_memory_mib,
            } => write!(
                formatter,
                "local runtime capacity exceeded requested_vcpus={requested_vcpus} requested_memory_mib={requested_memory_mib} available_vcpus={available_vcpus:?} available_memory_mib={available_memory_mib:?}"
            ),
            Self::NotFound(id) => write!(formatter, "local runtime sandbox {id} was not found"),
            Self::AlreadyExists(id) => {
                write!(formatter, "local runtime sandbox {id} already exists")
            }
            Self::InvalidTransition { id, operation } => {
                write!(formatter, "local runtime cannot {operation} sandbox {id}")
            }
            Self::InjectedFailure { operation } => {
                write!(
                    formatter,
                    "local runtime injected failure during {operation}"
                )
            }
            Self::Fs(message) => write!(formatter, "local runtime fs error: {message}"),
        }
    }
}

impl std::error::Error for InMemoryRuntimeError {}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct InMemoryCheckpoint {
    vcpus: u32,
    memory_mib: u64,
    files: BTreeMap<String, (Vec<u8>, u32)>,
    dirs: BTreeSet<String>,
}

/// Runtime implementation for large local state-machine tests.
#[derive(Debug)]
pub struct InMemoryRuntime {
    config: InMemoryRuntimeConfig,
    sandboxes: HashMap<SandboxId, InMemoryRecord>,
    checkpoints: HashMap<String, InMemoryCheckpoint>,
    layer_store: Option<LayerStore>,
    fail_restores: bool,
    fail_dormant_flush: bool,
    used_vcpus: u32,
    used_memory_mib: u64,
    operation_count: usize,
    fenced_egress: HashSet<SandboxId>,
}

impl InMemoryRuntime {
    /// Creates an empty runtime with the provided aggregate resource budget.
    #[must_use]
    pub fn new(config: InMemoryRuntimeConfig) -> Self {
        Self {
            config,
            sandboxes: HashMap::new(),
            checkpoints: HashMap::new(),
            layer_store: None,
            fail_restores: false,
            fail_dormant_flush: false,
            used_vcpus: 0,
            used_memory_mib: 0,
            operation_count: 0,
            fenced_egress: HashSet::new(),
        }
    }

    /// Attaches a real [`LayerStore`] so snapshots and restores flow through
    /// real CAS objects, manifests, migration pins, and peer/remote backends.
    #[must_use]
    pub fn with_layer_store(mut self, storage: LayerStore) -> Self {
        self.layer_store = Some(storage);
        self
    }

    /// Configures whether restore operations inject a failure (for chaos testing).
    pub fn set_fail_restores(&mut self, fail: bool) {
        self.fail_restores = fail;
    }

    /// Configures whether `apply_dormant_upper_tar` injects a failure (for testing wake rollback).
    pub fn set_fail_dormant_flush(&mut self, fail: bool) {
        self.fail_dormant_flush = fail;
    }

    /// Returns the stored [`SandboxPolicy`] for `id`, if tracked.
    #[must_use]
    pub fn sandbox_policy(&self, id: &SandboxId) -> Option<&SandboxPolicy> {
        self.sandboxes.get(id).map(|rec| &rec.policy)
    }

    /// Updates persisted `mabox.generation` / `mabox.fence_token` labels on `id`.
    pub fn update_sandbox_fence_metadata(
        &mut self,
        id: &SandboxId,
        generation: u64,
        fence_token: u64,
    ) {
        if let Some(rec) = self.sandboxes.get_mut(id) {
            rec.policy
                .labels
                .insert("mabox.generation".to_owned(), generation.to_string());
            rec.policy
                .labels
                .insert("mabox.fence_token".to_owned(), fence_token.to_string());
        }
    }

    /// Records a host-observed egress hostname for an in-memory sandbox (for tests).
    pub fn record_observed_egress_host(&mut self, id: &SandboxId, host: &str) {
        if let (Some(rec), Some(normalized)) = (
            self.sandboxes.get(id),
            mabox_control::sanitize_egress_hostname(host),
        ) {
            rec.observed_egress_hosts
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(normalized);
        }
    }

    /// Returns deduplicated, sorted lowercase egress hostnames observed for `id`.
    #[must_use]
    pub fn observed_egress_hosts(&self, id: &SandboxId) -> Vec<String> {
        self.sandboxes.get(id).map_or_else(Vec::new, |rec| {
            rec.observed_egress_hosts
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .cloned()
                .collect()
        })
    }

    /// Returns a cloneable handle for lock-free reads of observed egress hostnames.
    #[must_use]
    pub fn observed_egress_hosts_shared(
        &self,
        id: &SandboxId,
    ) -> Option<Arc<Mutex<BTreeSet<String>>>> {
        self.sandboxes
            .get(id)
            .map(|rec| Arc::clone(&rec.observed_egress_hosts))
    }

    /// Hot-reloads the in-memory sandbox's stored [`mabox_control::NetworkPolicy`],
    /// validating the policy and returning anonymized upstream proxy route metadata.
    ///
    /// # Errors
    ///
    /// Returns [`InMemoryRuntimeError`] when `id` is absent or the policy is invalid.
    pub fn update_egress_proxy_policy(
        &mut self,
        id: &SandboxId,
        network: &mabox_control::NetworkPolicy,
        _drain_active: bool,
    ) -> Result<(Option<String>, Option<String>), InMemoryRuntimeError> {
        mabox_control::validate_network_policy(network)
            .map_err(|err| InMemoryRuntimeError::Fs(err.to_string()))?;
        let Some(rec) = self.sandboxes.get_mut(id) else {
            return Err(InMemoryRuntimeError::NotFound(id.clone()));
        };
        rec.policy.network = network.clone();
        let route_id = network
            .upstream_proxy
            .as_ref()
            .and_then(|u| u.route_id.clone());
        let proxy_host = network
            .upstream_proxy
            .as_ref()
            .and_then(mabox_control::UpstreamProxyPolicy::anonymized_endpoint);
        Ok((route_id, proxy_host))
    }

    /// Applies a `dormant_upper/` OCI-whiteout `tar` delta to a running in-memory sandbox.
    ///
    /// # Errors
    ///
    /// Returns [`InMemoryRuntimeError`] when `id` is absent, not running, failure is injected,
    /// or the tar archive is invalid.
    pub fn apply_dormant_upper_tar(
        &self,
        id: &SandboxId,
        tar_bytes: &[u8],
    ) -> Result<(), InMemoryRuntimeError> {
        if self.fail_dormant_flush {
            return Err(InMemoryRuntimeError::InjectedFailure {
                operation: "apply_dormant_upper_tar",
            });
        }
        let handle = self.exec_handle(id)?;
        let _ = handle.apply_dormant_upper_tar(tar_bytes)?;
        Ok(())
    }

    /// Returns a cloned handle to the attached [`LayerStore`], if any.
    #[must_use]
    pub fn layer_store(&self) -> Option<LayerStore> {
        self.layer_store.clone()
    }

    /// Returns a lock-free [`InMemoryExecHandle`] for a running sandbox.
    ///
    /// # Errors
    ///
    /// Returns [`InMemoryRuntimeError::NotFound`] or [`InMemoryRuntimeError::InvalidTransition`].
    pub fn exec_handle(&self, id: &SandboxId) -> Result<InMemoryExecHandle, InMemoryRuntimeError> {
        let record = self
            .sandboxes
            .get(id)
            .ok_or_else(|| InMemoryRuntimeError::NotFound(id.clone()))?;
        if record.state != InMemoryState::Running {
            return Err(InMemoryRuntimeError::InvalidTransition {
                id: id.clone(),
                operation: "exec",
            });
        }
        Ok(InMemoryExecHandle {
            data: Arc::clone(&record.data),
        })
    }

    /// Returns the number of runtime operations observed so far.
    #[must_use]
    pub const fn operation_count(&self) -> usize {
        self.operation_count
    }

    /// Removes one stored checkpoint entry from the in-memory runtime.
    pub fn remove_checkpoint(&mut self, source_sandbox: &str, checkpoint_id: &str) -> bool {
        let scoped = self
            .checkpoints
            .remove(&format!("{source_sandbox}:{checkpoint_id}"))
            .is_some();
        let bare = self.checkpoints.remove(checkpoint_id).is_some();
        if let Some(store) = &self.layer_store {
            let _ = store.remove_checkpoint(source_sandbox, checkpoint_id);
        }
        scoped || bare
    }

    /// Removes only the local checkpoint entry and local migration pin without
    /// modifying any remote store.
    pub fn remove_checkpoint_local_only(
        &mut self,
        source_sandbox: &str,
        checkpoint_id: &str,
    ) -> bool {
        let scoped = self
            .checkpoints
            .remove(&format!("{source_sandbox}:{checkpoint_id}"))
            .is_some();
        let bare = self.checkpoints.remove(checkpoint_id).is_some();
        if let Some(store) = &self.layer_store {
            let _ = store.remove_checkpoint_local_only(source_sandbox, checkpoint_id);
        }
        if let Ok(sb_id) = SandboxId::new(source_sandbox.to_owned())
            && self.sandboxes.get(&sb_id).is_some_and(|rec| {
                rec.state == InMemoryState::Paused
                    && rec.last_checkpoint_id.as_deref() == Some(checkpoint_id)
            })
            && let Some(removed) = self.sandboxes.remove(&sb_id)
        {
            self.release(&removed);
        }
        scoped || bare
    }

    /// Returns whether a checkpoint is currently present in the in-memory runtime.
    #[must_use]
    pub fn has_checkpoint(&self, source_sandbox: &str, checkpoint_id: &str) -> bool {
        self.checkpoints
            .contains_key(&format!("{source_sandbox}:{checkpoint_id}"))
            || self.checkpoints.contains_key(checkpoint_id)
    }

    fn begin(&mut self, operation: &'static str) -> Result<(), InMemoryRuntimeError> {
        self.operation_count = self.operation_count.saturating_add(1);
        if self
            .config
            .fail_every
            .is_some_and(|period| period != 0 && self.operation_count.is_multiple_of(period))
        {
            return Err(InMemoryRuntimeError::InjectedFailure { operation });
        }
        Ok(())
    }

    fn reserve(&mut self, spec: &SandboxSpec) -> Result<(u32, u64), InMemoryRuntimeError> {
        let vcpus = u32::from(spec.vcpu_count);
        let memory_mib = u64::from(spec.memory_mib);
        let available_vcpus = if self.config.capacity_vcpus == 0 {
            None
        } else {
            Some(self.config.capacity_vcpus.saturating_sub(self.used_vcpus))
        };
        let available_memory_mib = if self.config.capacity_memory_mib == 0 {
            None
        } else {
            Some(
                self.config
                    .capacity_memory_mib
                    .saturating_sub(self.used_memory_mib),
            )
        };
        if available_vcpus.is_some_and(|available| vcpus > available)
            || available_memory_mib.is_some_and(|available| memory_mib > available)
        {
            return Err(InMemoryRuntimeError::Capacity {
                requested_vcpus: vcpus,
                requested_memory_mib: memory_mib,
                available_vcpus,
                available_memory_mib,
            });
        }
        self.used_vcpus = self.used_vcpus.saturating_add(vcpus);
        self.used_memory_mib = self.used_memory_mib.saturating_add(memory_mib);
        Ok((vcpus, memory_mib))
    }

    fn release(&mut self, record: &InMemoryRecord) {
        self.used_vcpus = self.used_vcpus.saturating_sub(record.vcpus);
        self.used_memory_mib = self.used_memory_mib.saturating_sub(record.memory_mib);
    }

    fn reserve_checkpoint(
        &mut self,
        id: &SandboxId,
        checkpoint: &CheckpointRef,
    ) -> Result<(), InMemoryRuntimeError> {
        let record = self
            .sandboxes
            .get(id)
            .ok_or_else(|| InMemoryRuntimeError::NotFound(id.clone()))?;
        if record.state != InMemoryState::Paused {
            return Err(InMemoryRuntimeError::InvalidTransition {
                id: id.clone(),
                operation: "snapshot",
            });
        }
        let (files, dirs) = {
            let guard = record.data.lock().unwrap_or_else(PoisonError::into_inner);
            (guard.files.clone(), guard.dirs.clone())
        };
        let cp_data = InMemoryCheckpoint {
            vcpus: record.vcpus,
            memory_mib: record.memory_mib,
            files,
            dirs,
        };
        if let Some(store) = &self.layer_store {
            let staging = store.root().join("inmem-staging").join(format!(
                "{}-{}",
                id.as_str(),
                checkpoint.id
            ));
            std::fs::create_dir_all(&staging)
                .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
            let encoded = serde_json::to_vec(&cp_data)
                .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
            let base_file = staging.join("base.ext4");
            let rw_file = staging.join("rw.ext4");
            let vm_file = staging.join("vmstate.bin");
            let mem_file = staging.join("mem.bin");
            std::fs::write(&base_file, b"inmem-base")
                .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
            std::fs::write(&rw_file, &encoded)
                .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
            std::fs::write(&vm_file, b"inmem-vmstate")
                .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
            std::fs::write(&mem_file, vec![0x11_u8; 64 * 1024])
                .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
            let base_ref = store
                .put_file_local_only(&base_file)
                .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
            let manifest = if checkpoint.local_only {
                let commit = store
                    .commit_checkpoint_local_only_with_compat(
                        id.as_str(),
                        &checkpoint.id,
                        &base_ref.digest,
                        &rw_file,
                        &vm_file,
                        &mem_file,
                        None,
                    )
                    .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
                let digests: Vec<_> = manifest_digests(&commit.manifest).into_iter().collect();
                let _ = store.pin_migration_checkpoint(
                    id.as_str(),
                    &checkpoint.id,
                    &digests,
                    Duration::from_secs(600),
                );
                commit.manifest
            } else {
                store
                    .commit_checkpoint_with_compat(
                        id.as_str(),
                        &checkpoint.id,
                        &base_ref.digest,
                        &rw_file,
                        &vm_file,
                        &mem_file,
                        None,
                    )
                    .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?
            };
            let _ = manifest;
            let _ = std::fs::remove_dir_all(&staging);
        }
        if let Some(rec) = self.sandboxes.get_mut(id) {
            rec.last_checkpoint_id = Some(checkpoint.id.clone());
        }
        self.checkpoints.insert(checkpoint_key(checkpoint), cp_data);
        Ok(())
    }

    fn reserve_live_disk_snapshot(
        &mut self,
        id: &SandboxId,
        checkpoint: &CheckpointRef,
        metadata: &BTreeMap<String, String>,
    ) -> Result<(), InMemoryRuntimeError> {
        let record = self
            .sandboxes
            .get(id)
            .ok_or_else(|| InMemoryRuntimeError::NotFound(id.clone()))?;
        if record.state != InMemoryState::Running {
            return Err(InMemoryRuntimeError::InvalidTransition {
                id: id.clone(),
                operation: "live_disk_snapshot",
            });
        }
        // Zero-intrusion invariant: NEVER pause and NEVER touch `self.fenced_egress`.
        let (files, dirs) = {
            let guard = record.data.lock().unwrap_or_else(PoisonError::into_inner);
            (guard.files.clone(), guard.dirs.clone())
        };
        let cp_data = InMemoryCheckpoint {
            vcpus: record.vcpus,
            memory_mib: record.memory_mib,
            files,
            dirs,
        };
        if let Some(store) = &self.layer_store {
            let staging = store.root().join("inmem-live-staging").join(format!(
                "{}-{}",
                id.as_str(),
                checkpoint.id
            ));
            std::fs::create_dir_all(&staging)
                .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
            let encoded = serde_json::to_vec(&cp_data)
                .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
            let base_file = staging.join("base.ext4");
            let rw_file = staging.join("rw.ext4");
            std::fs::write(&base_file, b"inmem-base")
                .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
            std::fs::write(&rw_file, &encoded)
                .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
            let base_ref = store
                .put_file_local_only(&base_file)
                .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
            let commit = store
                .commit_disk_only_checkpoint_from_writable_file(
                    id.as_str(),
                    &checkpoint.id,
                    &base_ref.digest,
                    &rw_file,
                    None,
                    metadata.clone(),
                    checkpoint.local_only,
                )
                .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
            if checkpoint.local_only {
                let digests: Vec<_> = manifest_digests(&commit.manifest).into_iter().collect();
                let _ = store.pin_migration_checkpoint(
                    id.as_str(),
                    &checkpoint.id,
                    &digests,
                    Duration::from_secs(600),
                );
            } else if store.has_remote() {
                let _ = store
                    .publish_checkpoint_remote(id.as_str(), &checkpoint.id)
                    .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
            }
            let _ = std::fs::remove_dir_all(&staging);
        }
        let mut scoped_ref = checkpoint.clone();
        if scoped_ref.source_sandbox.is_none() {
            scoped_ref.source_sandbox = Some(id.as_str().to_owned());
        }
        self.checkpoints
            .insert(checkpoint_key(&scoped_ref), cp_data.clone());
        self.checkpoints.insert(checkpoint_key(checkpoint), cp_data);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn restore_inner(
        &mut self,
        id: &SandboxId,
        spec_override: Option<&SandboxSpec>,
        source_sandbox_override: Option<&str>,
        checkpoint: &CheckpointRef,
        policy_override: Option<&SandboxPolicy>,
    ) -> Result<(), InMemoryRuntimeError> {
        self.begin("restore")?;
        if self.fail_restores {
            return Err(InMemoryRuntimeError::InjectedFailure {
                operation: "restore",
            });
        }
        if self.sandboxes.contains_key(id) {
            return Err(InMemoryRuntimeError::AlreadyExists(id.clone()));
        }
        let source_sandbox = source_sandbox_override
            .or(checkpoint.source_sandbox.as_deref())
            .unwrap_or_else(|| id.as_str());
        let mut scoped_ref = checkpoint.clone();
        scoped_ref.source_sandbox = Some(source_sandbox.to_owned());
        let mut checkpoint_data = self
            .checkpoints
            .get(&checkpoint_key(&scoped_ref))
            .or_else(|| self.checkpoints.get(&checkpoint_key(checkpoint)))
            .cloned();
        if checkpoint_data.is_none()
            && let Some(store) = &self.layer_store
        {
            let manifest = store
                .load_checkpoint(source_sandbox, &checkpoint.id)
                .map_err(|e| InMemoryRuntimeError::Fs(format!("checkpoint load failed: {e}")))?;
            let writable_rootfs = if manifest.is_disk_only() {
                store
                    .prepare_checkpoint_disk_only(
                        id.as_str(),
                        source_sandbox,
                        &checkpoint.id,
                        false,
                    )
                    .map_err(|e| {
                        InMemoryRuntimeError::Fs(format!(
                            "peer/storage disk-only prepare failed: {e}"
                        ))
                    })?
                    .writable_rootfs
            } else {
                let prepared = store
                    .prepare_checkpoint_as(id.as_str(), source_sandbox, &checkpoint.id)
                    .map_err(|e| {
                        InMemoryRuntimeError::Fs(format!("peer/storage prepare failed: {e}"))
                    })?;
                store
                    .finish_prepared_checkpoint(prepared)
                    .map_err(|e| {
                        InMemoryRuntimeError::Fs(format!("peer/storage materialize failed: {e}"))
                    })?
                    .writable_rootfs
            };
            let raw = std::fs::read(&writable_rootfs)
                .map_err(|e| InMemoryRuntimeError::Fs(e.to_string()))?;
            let decoded: InMemoryCheckpoint = serde_json::from_slice(&raw).map_err(|e| {
                InMemoryRuntimeError::Fs(format!("invalid checkpoint payload: {e}"))
            })?;
            checkpoint_data = Some(decoded);
        }
        let (vcpus, memory_mib) = if let Some(spec) = spec_override {
            (u32::from(spec.vcpu_count), u64::from(spec.memory_mib))
        } else {
            checkpoint_data
                .as_ref()
                .map_or((1, 1), |cp| (cp.vcpus, cp.memory_mib))
        };
        let available_vcpus = if self.config.capacity_vcpus == 0 {
            None
        } else {
            Some(self.config.capacity_vcpus.saturating_sub(self.used_vcpus))
        };
        let available_memory_mib = if self.config.capacity_memory_mib == 0 {
            None
        } else {
            Some(
                self.config
                    .capacity_memory_mib
                    .saturating_sub(self.used_memory_mib),
            )
        };
        if available_vcpus.is_some_and(|available| vcpus > available)
            || available_memory_mib.is_some_and(|available| memory_mib > available)
        {
            return Err(InMemoryRuntimeError::Capacity {
                requested_vcpus: vcpus,
                requested_memory_mib: memory_mib,
                available_vcpus,
                available_memory_mib,
            });
        }
        self.used_vcpus = self.used_vcpus.saturating_add(vcpus);
        self.used_memory_mib = self.used_memory_mib.saturating_add(memory_mib);
        let restored_data =
            checkpoint_data.map_or_else(InMemorySandboxData::default, |cp| InMemorySandboxData {
                files: cp.files,
                dirs: cp.dirs,
                active_execs: HashMap::new(),
            });
        self.sandboxes.insert(
            id.clone(),
            InMemoryRecord {
                state: InMemoryState::Running,
                vcpus,
                memory_mib,
                data: Arc::new(Mutex::new(restored_data)),
                last_checkpoint_id: None,
                policy: policy_override.cloned().unwrap_or_default(),
                observed_egress_hosts: Arc::new(Mutex::new(BTreeSet::new())),
            },
        );
        if let Some(store) = &self.layer_store {
            let _ = store.release_migration_pin(source_sandbox, &checkpoint.id);
        }
        Ok(())
    }
}

impl Default for InMemoryRuntime {
    fn default() -> Self {
        Self::new(InMemoryRuntimeConfig::default())
    }
}

impl RuntimeControl for InMemoryRuntime {
    type Error = InMemoryRuntimeError;

    fn launch(&mut self, id: &SandboxId, spec: &SandboxSpec) -> Result<(), Self::Error> {
        self.begin("launch")?;
        if self.sandboxes.contains_key(id) {
            return Err(InMemoryRuntimeError::AlreadyExists(id.clone()));
        }
        let (vcpus, memory_mib) = self.reserve(spec)?;
        self.sandboxes.insert(
            id.clone(),
            InMemoryRecord {
                state: InMemoryState::Running,
                vcpus,
                memory_mib,
                data: Arc::new(Mutex::new(InMemorySandboxData::default())),
                last_checkpoint_id: None,
                policy: SandboxPolicy::default(),
                observed_egress_hosts: Arc::new(Mutex::new(BTreeSet::new())),
            },
        );
        Ok(())
    }

    fn launch_with_policy(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        self.launch(id, spec)?;
        if let Some(rec) = self.sandboxes.get_mut(id) {
            rec.policy = policy.clone();
        }
        Ok(())
    }

    fn exec(
        &mut self,
        id: &SandboxId,
        request: &ExecRequest,
    ) -> Result<GuestExecResult, Self::Error> {
        self.begin("exec")?;
        let handle = self.exec_handle(id)?;
        handle.exec(request)
    }

    fn pause(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        self.begin("pause")?;
        let record = self
            .sandboxes
            .get_mut(id)
            .ok_or_else(|| InMemoryRuntimeError::NotFound(id.clone()))?;
        if record.state != InMemoryState::Running {
            return Err(InMemoryRuntimeError::InvalidTransition {
                id: id.clone(),
                operation: "pause",
            });
        }
        record.state = InMemoryState::Paused;
        self.fenced_egress.insert(id.clone());
        Ok(())
    }

    fn snapshot(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        self.begin("snapshot")?;
        self.reserve_checkpoint(id, checkpoint)
    }

    fn live_disk_snapshot(
        &mut self,
        id: &SandboxId,
        checkpoint: &CheckpointRef,
        metadata: &BTreeMap<String, String>,
    ) -> Result<(), Self::Error> {
        self.begin("live_disk_snapshot")?;
        self.reserve_live_disk_snapshot(id, checkpoint, metadata)
    }

    fn restore(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        self.restore_inner(id, None, None, checkpoint, None)
    }

    fn restore_with_policy(
        &mut self,
        id: &SandboxId,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        self.restore_inner(id, None, None, checkpoint, Some(policy))
    }

    fn restore_from(
        &mut self,
        id: &SandboxId,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
    ) -> Result<(), Self::Error> {
        self.restore_inner(id, None, Some(source_sandbox), checkpoint, None)
    }

    fn restore_from_with_policy(
        &mut self,
        id: &SandboxId,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        self.restore_inner(id, None, Some(source_sandbox), checkpoint, Some(policy))
    }

    fn restore_from_with_spec_and_policy(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        self.restore_inner(
            id,
            Some(spec),
            Some(source_sandbox),
            checkpoint,
            Some(policy),
        )
    }

    fn resume(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        self.begin("resume")?;
        let record = self
            .sandboxes
            .get_mut(id)
            .ok_or_else(|| InMemoryRuntimeError::NotFound(id.clone()))?;
        if record.state != InMemoryState::Paused {
            return Err(InMemoryRuntimeError::InvalidTransition {
                id: id.clone(),
                operation: "resume",
            });
        }
        record.state = InMemoryState::Running;
        record.last_checkpoint_id = None;
        self.fenced_egress.remove(id);
        Ok(())
    }

    fn destroy(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        self.begin("destroy")?;
        let record = self
            .sandboxes
            .remove(id)
            .ok_or_else(|| InMemoryRuntimeError::NotFound(id.clone()))?;
        self.fenced_egress.remove(id);
        self.release(&record);
        Ok(())
    }

    fn fence_egress(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        if self.sandboxes.contains_key(id) {
            self.fenced_egress.insert(id.clone());
        }
        Ok(())
    }

    fn is_egress_fenced(&self, id: &SandboxId) -> bool {
        self.fenced_egress.contains(id)
    }
}

fn checkpoint_key(checkpoint: &CheckpointRef) -> String {
    match &checkpoint.source_sandbox {
        Some(source) => format!("{source}:{}", checkpoint.id),
        None => checkpoint.id.clone(),
    }
}

/// One deterministic action in the local chaos run.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum ChaosAction {
    Exec,
    Pause,
    Resume,
    Snapshot,
    Destroy,
    DuplicateCreate,
}

/// Summary of one deterministic local chaos run.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ChaosReport {
    pub requested_steps: usize,
    pub executed_steps: usize,
    pub accepted_steps: usize,
    pub rejected_steps: usize,
    pub cleanup_failures: usize,
    pub invariant_failures: usize,
}

/// Result of creating and exercising a large local sandbox population.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LocalScaleReport {
    pub requested_sandboxes: usize,
    pub created_sandboxes: usize,
    pub create_rejections: usize,
    pub chaos: ChaosReport,
    pub remaining_sandboxes: usize,
}

/// Deterministic high-volume lifecycle harness over [`InMemoryRuntime`].
#[derive(Debug)]
pub struct LocalScaleHarness {
    agent: NodeAgent<InMemoryRuntime>,
    ids: Vec<SandboxId>,
    checkpoint_sequence: u64,
}

impl LocalScaleHarness {
    /// Creates a harness with an in-memory runtime.
    #[must_use]
    pub fn new(runtime_config: InMemoryRuntimeConfig) -> Self {
        Self {
            agent: NodeAgent::new(InMemoryRuntime::new(runtime_config)),
            ids: Vec::new(),
            checkpoint_sequence: 0,
        }
    }

    /// Returns the underlying node agent for custom assertions.
    #[must_use]
    pub const fn agent(&self) -> &NodeAgent<InMemoryRuntime> {
        &self.agent
    }

    /// Creates a population and runs deterministic lifecycle chaos.
    ///
    /// # Panics
    ///
    /// Panics if a generated sandbox identifier is empty, which cannot happen
    /// for the `local-scale-{index}` names used here.
    pub fn run(
        &mut self,
        sandbox_count: usize,
        chaos_steps: usize,
        seed: u64,
        spec: &SandboxSpec,
    ) -> LocalScaleReport {
        let mut create_rejections = 0;
        for index in 0..sandbox_count {
            let id = SandboxId::new(format!("local-scale-{index}"))
                .expect("local scale identifiers are non-empty");
            match self.agent.create_at(&id, spec, 0) {
                Ok(_) => self.ids.push(id),
                Err(_) => create_rejections += 1,
            }
        }

        let chaos = self.run_chaos(chaos_steps, seed);
        let mut cleanup_failures = chaos.cleanup_failures;
        for id in &self.ids {
            if self.agent.status(id).is_some_and(|status| {
                matches!(status.state, SandboxState::Running | SandboxState::Paused)
            }) && self.agent.destroy(id).is_err()
            {
                cleanup_failures += 1;
            }
        }
        let remaining_sandboxes = self
            .ids
            .iter()
            .filter(|id| {
                self.agent.status(id).is_some_and(|status| {
                    matches!(status.state, SandboxState::Running | SandboxState::Paused)
                })
            })
            .count();
        LocalScaleReport {
            requested_sandboxes: sandbox_count,
            created_sandboxes: self.ids.len(),
            create_rejections,
            chaos: ChaosReport {
                cleanup_failures,
                ..chaos
            },
            remaining_sandboxes,
        }
    }

    fn run_chaos(&mut self, steps: usize, seed: u64) -> ChaosReport {
        let mut random = seed;
        let mut accepted_steps = 0;
        let mut rejected_steps = 0;
        let mut invariant_failures = 0;
        let mut executed_steps = 0;
        for step in 0..steps {
            if self.ids.is_empty() {
                break;
            }
            executed_steps += 1;
            random = next_random(random);
            let target = usize::try_from(random % self.ids.len() as u64).unwrap_or(0);
            let action = match random % 6 {
                0 => ChaosAction::Exec,
                1 => ChaosAction::Pause,
                2 => ChaosAction::Resume,
                3 => ChaosAction::Snapshot,
                4 => ChaosAction::Destroy,
                _ => ChaosAction::DuplicateCreate,
            };
            let id = self.ids[target].clone();
            let result = match action {
                ChaosAction::Exec => self
                    .agent
                    .exec(
                        &id,
                        &ExecRequest {
                            request_id: step as u64,
                            program: "/bin/true".to_owned(),
                            args: Vec::new(),
                            cwd: None,
                            ..ExecRequest::default()
                        },
                    )
                    .map(|_| ()),
                ChaosAction::Pause => self
                    .agent
                    .pause(&id, CheckpointRef::new(format!("local-scale-pause-{step}")))
                    .map(|_| ()),
                ChaosAction::Resume => self.agent.resume(&id).map(|_| ()),
                ChaosAction::Snapshot => {
                    self.checkpoint_sequence = self.checkpoint_sequence.saturating_add(1);
                    self.agent
                        .pause(
                            &id,
                            CheckpointRef::new(format!(
                                "local-scale-checkpoint-{}",
                                self.checkpoint_sequence
                            )),
                        )
                        .map(|_| ())
                }
                ChaosAction::Destroy => self.agent.destroy(&id).map(|_| ()),
                ChaosAction::DuplicateCreate => {
                    self.agent.create_at(&id, &spec_for_chaos(), 0).map(|_| ())
                }
            };
            if result.is_ok() {
                accepted_steps += 1;
            } else {
                rejected_steps += 1;
            }
            if let Some(status) = self.agent.status(&id)
                && matches!(status.state, SandboxState::Running | SandboxState::Paused)
                && status.generation > 1_000_000
            {
                invariant_failures += 1;
            }
        }
        ChaosReport {
            requested_steps: steps,
            executed_steps,
            accepted_steps,
            rejected_steps,
            cleanup_failures: 0,
            invariant_failures,
        }
    }
}

fn next_random(value: u64) -> u64 {
    value
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1)
}

fn spec_for_chaos() -> SandboxSpec {
    SandboxSpec {
        image_ref: "memory://local".to_owned(),
        vcpu_count: 1,
        memory_mib: 1,
        hard_ttl: None,
        lease_ttl: None,
        renewal_window: Duration::from_secs(1),
    }
}

#[cfg(test)]
mod tests {
    use super::{InMemoryRuntime, InMemoryRuntimeConfig, LocalScaleHarness};
    use mabox_core::SandboxSpec;
    use std::time::Duration;

    fn spec() -> SandboxSpec {
        SandboxSpec {
            image_ref: "memory://local".to_owned(),
            vcpu_count: 1,
            memory_mib: 1,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(1),
        }
    }

    #[test]
    fn local_scale_runs_without_host_processes() {
        let mut harness = LocalScaleHarness::new(InMemoryRuntimeConfig::default());
        let report = harness.run(256, 512, 7, &spec());
        assert_eq!(report.requested_sandboxes, 256);
        assert_eq!(report.created_sandboxes, 256);
        assert_eq!(report.remaining_sandboxes, 0);
        assert_eq!(report.chaos.invariant_failures, 0);
    }

    #[test]
    fn local_runtime_enforces_aggregate_capacity() {
        let runtime = InMemoryRuntime::new(InMemoryRuntimeConfig {
            capacity_vcpus: 2,
            capacity_memory_mib: 2,
            fail_every: None,
        });
        let mut harness = LocalScaleHarness::new(InMemoryRuntimeConfig {
            capacity_vcpus: 2,
            capacity_memory_mib: 2,
            fail_every: None,
        });
        let report = harness.run(3, 0, 1, &spec());
        assert_eq!(report.created_sandboxes, 2);
        assert_eq!(report.create_rejections, 1);
        assert_eq!(runtime.operation_count(), 0);
    }

    #[test]
    fn failed_pause_and_destroy_do_not_poison_fenced_egress() {
        use crate::RuntimeControl;
        use mabox_core::SandboxId;

        let mut runtime = InMemoryRuntime::new(InMemoryRuntimeConfig::default());
        let missing = SandboxId::new("sb-missing").expect("valid id");
        assert!(runtime.pause(&missing).is_err());
        assert!(
            !runtime.is_egress_fenced(&missing),
            "failed pause on missing sandbox must not poison fenced_egress"
        );
        assert!(runtime.destroy(&missing).is_err());
        assert!(
            !runtime.is_egress_fenced(&missing),
            "failed destroy on missing sandbox must not poison fenced_egress"
        );
    }
}
