//! Unix-domain socket JSONL v1 server (`MABOX_LAZY_MEMORY_SOCKET`) and optional
//! Prometheus `/metrics` & `/healthz` HTTP server for `mabox-ublk-daemon`.

use std::fs;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use mabox_control::observability::PROMETHEUS_CONTENT_TYPE;

use crate::lease::LeaseManager;
use crate::protocol::{ErrorResponse, LAZY_MEMORY_PROTOCOL_VERSION, ProviderRequest};
#[cfg(unix)]
use crate::protocol::{MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES};

#[cfg(unix)]
const CONNECTION_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Running Unix-socket ADR-008 lazy-memory provider server.
pub struct UblkProviderServer {
    socket_path: PathBuf,
    manager: Arc<LeaseManager>,
    stop: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl UblkProviderServer {
    /// Binds `socket_path` and spawns the background Unix-socket accept loop.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if creating parent directories or binding the Unix socket fails.
    #[cfg(unix)]
    pub fn bind(socket_path: impl Into<PathBuf>, manager: Arc<LeaseManager>) -> io::Result<Self> {
        let socket_path = socket_path.into();
        if let Some(parent) = socket_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        if socket_path.exists() {
            let _ = fs::remove_file(&socket_path);
        }
        let listener = UnixListener::bind(&socket_path)?;
        let _ = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o660));

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let mgr = Arc::clone(&manager);
        let accept_thread = thread::Builder::new()
            .name("mabox-ublk-uds".to_owned())
            .spawn(move || {
                for incoming in listener.incoming() {
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(stream) = incoming else {
                        continue;
                    };
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let mgr_conn = Arc::clone(&mgr);
                    let _ = thread::Builder::new()
                        .name("mabox-ublk-conn".to_owned())
                        .spawn(move || handle_uds_connection(stream, &mgr_conn));
                }
            })?;

        Ok(Self {
            socket_path,
            manager,
            stop,
            accept_thread: Some(accept_thread),
        })
    }

    /// Returns the bound Unix socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Returns a reference to the underlying [`LeaseManager`].
    #[must_use]
    pub fn manager(&self) -> &Arc<LeaseManager> {
        &self.manager
    }

    /// Stops accepting new connections, unlinks the Unix socket, and tears down
    /// all active graph leases.
    pub fn shutdown(&mut self) {
        if self.stop.swap(true, Ordering::AcqRel) {
            return;
        }
        #[cfg(unix)]
        {
            let _ = UnixStream::connect(&self.socket_path);
        }
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.socket_path);
        self.manager.shutdown_all();
    }
}

impl Drop for UblkProviderServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(unix)]
fn handle_uds_connection(mut stream: UnixStream, manager: &LeaseManager) {
    let _ = stream.set_read_timeout(Some(CONNECTION_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CONNECTION_IO_TIMEOUT));

    let max_with_nl = u64::try_from(MAX_REQUEST_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    let read_result = {
        let mut reader = BufReader::new((&mut stream).take(max_with_nl));
        reader.read_until(b'\n', &mut bytes)
    };
    let response_json = match read_result {
        Ok(0) => return,
        Ok(_) if bytes.len() > MAX_REQUEST_BYTES => {
            serde_json::to_vec(&ErrorResponse::new("request exceeds 16 MiB")).unwrap_or_default()
        }
        Ok(_) => {
            if bytes.last() == Some(&b'\n') {
                bytes.pop();
            }
            dispatch_request_bytes(&bytes, manager)
        }
        Err(err) => serde_json::to_vec(&ErrorResponse::new(format!("read error: {err}")))
            .unwrap_or_default(),
    };

    let mut framed = if response_json.len() > MAX_RESPONSE_BYTES {
        serde_json::to_vec(&ErrorResponse::new("response exceeds 64 KiB")).unwrap_or_default()
    } else {
        response_json
    };
    framed.push(b'\n');
    let _ = stream.write_all(&framed);
    let _ = stream.flush();
}

/// Dispatches one JSON request line against `manager` and returns the JSON response bytes.
#[must_use]
pub fn dispatch_request_bytes(payload: &[u8], manager: &LeaseManager) -> Vec<u8> {
    let req: ProviderRequest = match serde_json::from_slice(payload) {
        Ok(r) => r,
        Err(err) => {
            return serde_json::to_vec(&ErrorResponse::new(format!("invalid request: {err}")))
                .unwrap_or_default();
        }
    };
    if req.version() != LAZY_MEMORY_PROTOCOL_VERSION {
        return serde_json::to_vec(&ErrorResponse::new(format!(
            "unsupported protocol version {}; expected {}",
            req.version(),
            LAZY_MEMORY_PROTOCOL_VERSION
        )))
        .unwrap_or_default();
    }

    match req {
        ProviderRequest::Acquire {
            sandbox_id,
            checkpoint_id,
            manifest,
            ..
        } => match manager.acquire(&sandbox_id, &checkpoint_id, &manifest) {
            Ok(resp) => serde_json::to_vec(&resp).unwrap_or_default(),
            Err(err) => {
                serde_json::to_vec(&ErrorResponse::new(err.to_string())).unwrap_or_default()
            }
        },
        ProviderRequest::Release { lease_id, .. } => match manager.release(&lease_id) {
            Ok(resp) => serde_json::to_vec(&resp).unwrap_or_default(),
            Err(err) => {
                serde_json::to_vec(&ErrorResponse::new(err.to_string())).unwrap_or_default()
            }
        },
        ProviderRequest::Status { .. } => {
            let status = manager.status();
            serde_json::to_vec(&serde_json::json!({
                "version": LAZY_MEMORY_PROTOCOL_VERSION,
                "ok": true,
                "status": status,
            }))
            .unwrap_or_default()
        }
        ProviderRequest::ListLeases { .. } => {
            let leases = manager.list_leases();
            serde_json::to_vec(&serde_json::json!({
                "version": LAZY_MEMORY_PROTOCOL_VERSION,
                "ok": true,
                "leases": leases,
            }))
            .unwrap_or_default()
        }
    }
}

/// Handle to the optional background Prometheus `/metrics` & `/healthz` HTTP server.
pub struct UblkMetricsServerHandle {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
}

impl UblkMetricsServerHandle {
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

impl Drop for UblkMetricsServerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect_timeout(&self.local_addr, Duration::from_millis(50));
    }
}

/// Starts a lightweight background HTTP server exposing `GET /metrics` and `GET /healthz`.
///
/// # Errors
///
/// Returns an I/O error if binding `addr` fails.
pub fn start_metrics_server(
    addr: SocketAddr,
    manager: Arc<LeaseManager>,
) -> io::Result<UblkMetricsServerHandle> {
    let listener = TcpListener::bind(addr)?;
    let local_addr = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);

    thread::Builder::new()
        .name("mabox-ublk-metrics".to_owned())
        .spawn(move || {
            for incoming in listener.incoming() {
                if stop_flag.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut stream) = incoming else {
                    continue;
                };
                if stop_flag.load(Ordering::Relaxed) {
                    break;
                }
                handle_http_metrics(&mut stream, &manager);
            }
        })?;

    Ok(UblkMetricsServerHandle { local_addr, stop })
}

fn handle_http_metrics(stream: &mut TcpStream, manager: &LeaseManager) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let mut buf = [0_u8; 2048];
    let Ok(n) = stream.read(&mut buf) else {
        return;
    };
    if n == 0 {
        return;
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let first = req.lines().next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/").split('?').next().unwrap_or("/");

    let (status, content_type, body) = if method == "GET" && path == "/metrics" {
        (
            "200 OK",
            PROMETHEUS_CONTENT_TYPE,
            manager.render_prometheus(),
        )
    } else if method == "GET" && matches!(path, "/healthz" | "/readyz") {
        let report = manager.status();
        let json = serde_json::json!({
            "status": "ok",
            "backend_mode": report.backend_mode,
            "ublk_supported": report.ublk_supported,
            "active_graphs": report.active_graphs,
            "active_leases": report.active_leases,
        });
        ("200 OK", "application/json", json.to_string())
    } else {
        (
            "404 Not Found",
            "text/plain; charset=utf-8",
            "not found\n".to_owned(),
        )
    };

    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}
