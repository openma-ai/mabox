//! Auto-create & auto-exit local `mabox dev` daemon lifecycle helper.
//!
//! When targeting a local loopback endpoint (`http://127.0.0.1:...` or
//! `http://localhost:...`) and `/healthz` is unreachable, [`ensure_local_dev`]
//! atomically acquires `~/.mabox/state/dev.spawn.lock`, spawns a detached
//! `mabox dev --quiet --auto-exit-idle-secs <N>` background process, and waits
//! until it becomes ready.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::WorkspaceError;
use crate::client::WorkspaceControlClient;
use crate::config::default_mabox_home;

/// Default idle exit window (seconds) for auto-spawned background `mabox dev`.
pub const DEFAULT_AUTO_DEV_IDLE_EXIT_SECS: u64 = 300;

const STALE_LOCK_AGE_SECS: u64 = 30;
const READY_WAIT_TIMEOUT: Duration = Duration::from_secs(12);

/// Returns true if `endpoint` points to a local loopback address (`127.0.0.1`
/// or `localhost`), meaning `mabox-workspace` operates in local Shadow mode and
/// may auto-spawn `mabox dev`.
#[must_use]
pub fn is_local_endpoint(endpoint: &str) -> bool {
    let trimmed = endpoint.trim();
    let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
    else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host = authority
        .strip_prefix('[')
        .and_then(|s| s.split(']').next())
        .unwrap_or_else(|| authority.split(':').next().unwrap_or(""));
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

/// Extracts `host:port` bind address from a local `http://host:port` endpoint.
#[must_use]
pub fn local_bind_addr(endpoint: &str) -> Option<String> {
    if !is_local_endpoint(endpoint) {
        return None;
    }
    let rest = endpoint
        .trim()
        .strip_prefix("http://")
        .or_else(|| endpoint.trim().strip_prefix("https://"))?;
    let authority = rest.split('/').next()?.trim();
    if authority.is_empty() {
        return None;
    }
    if authority.contains(':') {
        Some(authority.to_owned())
    } else {
        Some(format!("{authority}:80"))
    }
}

/// Ensures the local `mabox dev` server is running if `endpoint` is local and
/// `MABOX_NO_AUTO_DEV` is not set.
///
/// Returns `Ok(true)` if a new background daemon was spawned, `Ok(false)` if
/// the endpoint was already reachable (or is a remote cloud endpoint).
///
/// # Errors
///
/// Returns [`WorkspaceError::Daemon`] if spawning fails or the local server
/// does not become healthy within the startup timeout.
pub async fn ensure_local_dev<C: WorkspaceControlClient + ?Sized>(
    client: &C,
    endpoint: &str,
    mabox_bin: Option<&Path>,
) -> Result<bool, WorkspaceError> {
    if !is_local_endpoint(endpoint) {
        return Ok(false);
    }
    if env::var("MABOX_NO_AUTO_DEV")
        .is_ok_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
    {
        return Ok(false);
    }

    if client.healthz().await.unwrap_or(false) {
        return Ok(false);
    }

    let state_dir = env::var_os("MABOX_STATE_DIR")
        .filter(|v| !v.is_empty())
        .map_or_else(|| default_mabox_home().join("state"), PathBuf::from);
    fs::create_dir_all(&state_dir)?;
    let lock_path = state_dir.join("dev.spawn.lock");
    let _lock = acquire_spawn_lock(&lock_path)?;

    // Re-check after acquiring lock in case another process just spawned it.
    if client.healthz().await.unwrap_or(false) {
        return Ok(false);
    }

    let bin_path = match mabox_bin {
        Some(p) => p.to_path_buf(),
        None => env::current_exe().map_err(|e| {
            WorkspaceError::Daemon(format!("cannot locate current mabox executable: {e}"))
        })?,
    };
    let bind_addr = local_bind_addr(endpoint).unwrap_or_else(|| "127.0.0.1:8080".to_owned());
    let idle_secs = env::var("MABOX_DEV_IDLE_EXIT_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_AUTO_DEV_IDLE_EXIT_SECS);

    let log_path = state_dir.join("dev.log");
    let log_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)?;
    let log_err = log_file.try_clone()?;

    let mut cmd = Command::new(&bin_path);
    cmd.args([
        "dev",
        "--addr",
        &bind_addr,
        "--quiet",
        "--auto-exit-idle-secs",
        &idle_secs.to_string(),
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::from(log_file))
    .stderr(Stdio::from(log_err));

    let _child = cmd.spawn().map_err(|e| {
        WorkspaceError::Daemon(format!(
            "failed to auto-start `{}` dev: {e}",
            bin_path.display()
        ))
    })?;

    let deadline = tokio::time::Instant::now() + READY_WAIT_TIMEOUT;
    loop {
        if client.healthz().await.unwrap_or(false) {
            return Ok(true);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(WorkspaceError::Daemon(format!(
                "auto-started `mabox dev` on {endpoint} did not become healthy within {}s (check {})",
                READY_WAIT_TIMEOUT.as_secs(),
                log_path.display()
            )));
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}

struct SpawnLockGuard(PathBuf);

impl Drop for SpawnLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn acquire_spawn_lock(lock_path: &Path) -> Result<SpawnLockGuard, WorkspaceError> {
    for _ in 0..40 {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(lock_path)
        {
            Ok(mut file) => {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let _ = writeln!(file, "pid={} ts={now}", std::process::id());
                return Ok(SpawnLockGuard(lock_path.to_path_buf()));
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                if let Ok(meta) = fs::metadata(lock_path)
                    && let Ok(modified) = meta.modified()
                    && modified
                        .elapsed()
                        .is_ok_and(|age| age.as_secs() > STALE_LOCK_AGE_SECS)
                {
                    let _ = fs::remove_file(lock_path);
                    continue;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(err) => return Err(WorkspaceError::Io(err)),
        }
    }
    Err(WorkspaceError::Daemon(format!(
        "timed out waiting for spawn lock {}",
        lock_path.display()
    )))
}
