//! Zero-Docker artifact downloader, interactive VSOCK PTY (`mabox shell`), and
//! air-gapped VSOCK TCP ingress tunneling (`mabox port-forward`).

#[cfg(unix)]
use std::collections::BTreeMap;
#[cfg(any(unix, test))]
use std::env;
use std::fmt::Write as _;
use std::fs;
#[cfg(unix)]
use std::io::{self, Read, Write};
use std::net::IpAddr;
#[cfg(unix)]
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
#[cfg(unix)]
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use crossterm::terminal::{self, disable_raw_mode, enable_raw_mode};
use flate2::read::GzDecoder;
use mabox_node::RuntimeBackendKind;
#[cfg(unix)]
use mabox_protocol::{
    GUEST_INGRESS_VSOCK_PORT, GUEST_PIPE_VSOCK_PORT, GUEST_PTY_VSOCK_PORT, PipeFrame,
    PipeOpenRequest, PtyFrame, PtyOpenRequest, read_pipe_frame_opt, read_pty_frame_opt,
    write_pipe_frame, write_pty_frame,
};
use sha2::{Digest, Sha256};
use tar::Archive;
#[cfg(unix)]
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::sync::watch;

/// One local-to-guest TCP port mapping (`local_port:guest_port`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PortMapping {
    pub local_port: u16,
    pub guest_port: u16,
}

/// Parses `"8080:3000"` or `"3000"` into a [`PortMapping`].
///
/// # Errors
///
/// Returns an error if either port is missing, non-numeric, or `0`.
pub fn parse_port_mapping(raw: &str) -> Result<PortMapping, String> {
    let trimmed = raw.trim();
    if let Some((local_raw, guest_raw)) = trimmed.split_once(':') {
        let local_port: u16 = local_raw
            .parse()
            .map_err(|_| format!("invalid local port in {raw:?}"))?;
        let guest_port: u16 = guest_raw
            .parse()
            .map_err(|_| format!("invalid guest port in {raw:?}"))?;
        if local_port == 0 || guest_port == 0 {
            return Err(format!("ports must be non-zero in {raw:?}"));
        }
        Ok(PortMapping {
            local_port,
            guest_port,
        })
    } else {
        let port: u16 = trimmed
            .parse()
            .map_err(|_| format!("invalid port mapping {raw:?}; expected [LOCAL:]GUEST"))?;
        if port == 0 {
            return Err(format!("port must be non-zero in {raw:?}"));
        }
        Ok(PortMapping {
            local_port: port,
            guest_port: port,
        })
    }
}

/// Resolves the host-side Virtio-VSOCK Unix domain socket path for a running
/// local `apple-vz` or `firecracker` sandbox.
#[must_use]
pub fn resolve_local_vsock_socket(
    state_dir: &Path,
    runtime: RuntimeBackendKind,
    sandbox_id: &str,
) -> Option<PathBuf> {
    match runtime {
        RuntimeBackendKind::AppleVz => {
            let cfg_path = state_dir
                .join("vz")
                .join("sandboxes")
                .join(sandbox_id)
                .join("vm-config.json");
            let raw = fs::read_to_string(cfg_path).ok()?;
            let value: serde_json::Value = serde_json::from_str(&raw).ok()?;
            let path = PathBuf::from(value.get("vsock_socket_path")?.as_str()?);
            path.exists().then_some(path)
        }
        RuntimeBackendKind::Firecracker => {
            let candidate = state_dir
                .join("sandboxes")
                .join(sandbox_id)
                .join("vsock.sock");
            candidate.exists().then_some(candidate)
        }
        RuntimeBackendKind::CloudHypervisor => {
            let candidate = state_dir
                .join("cloud-hypervisor")
                .join("sandboxes")
                .join(sandbox_id)
                .join("guest.vsock");
            candidate.exists().then_some(candidate)
        }
        _ => None,
    }
}

/// Downloads a prebuilt guest artifacts `.tar.gz` bundle over HTTPS, verifies
/// its SHA-256 digest (via explicit `expected_sha256` or optional sibling
/// `<url>.sha256` sidecar), and atomically installs `vmlinux`, `initramfs.img`,
/// `rootfs.ext4`, and optional `manifest.json` into `dest_dir`.
///
/// # Errors
///
/// Returns an error on HTTP failure, checksum mismatch, path traversal in the
/// archive, or missing required files.
pub async fn download_prebuilt_artifacts(
    url: &str,
    expected_sha256: Option<&str>,
    dest_dir: &Path,
) -> Result<(), String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(300))
        .user_agent("mabox-cli")
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))?;

    eprintln!("==> Downloading prebuilt guest artifacts from {url}");
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("failed to download {url}: {e}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "artifact download failed with HTTP {} from {url}",
            response.status()
        ));
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|e| format!("failed reading artifact archive body: {e}"))?;

    let expected = if let Some(explicit) = expected_sha256 {
        Some(explicit.trim().to_ascii_lowercase())
    } else {
        let sidecar_url = format!("{url}.sha256");
        if let Ok(resp) = client.get(&sidecar_url).send().await
            && resp.status().is_success()
            && let Ok(text) = resp.text().await
        {
            parse_sha256_sidecar(&text)
        } else {
            None
        }
    };

    let actual = sha256_hex(&bytes);
    if let Some(expected_hex) = expected {
        if actual != expected_hex {
            return Err(format!(
                "artifact SHA-256 mismatch: expected {expected_hex}, got {actual}"
            ));
        }
        eprintln!("    verified SHA-256: {actual}");
    }

    extract_artifacts_tar_gz(&bytes, dest_dir)
}

/// Verifies a standalone executable binary payload against `expected_sha256`
/// (fail-closed) and installs it atomically with `0755` permissions at
/// `dest_path`.
///
/// # Errors
///
/// Returns an error if the payload is empty, fails SHA-256 verification, or
/// cannot be staged and atomically renamed into place.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn install_verified_binary_bytes(
    bytes: &[u8],
    expected_sha256: Option<&str>,
    dest_path: &Path,
) -> Result<String, String> {
    if bytes.is_empty() {
        return Err("downloaded binary payload is empty".to_owned());
    }
    let actual = sha256_hex(bytes);
    if let Some(expected) = expected_sha256 {
        let expected_norm = expected.trim().to_ascii_lowercase();
        if actual != expected_norm {
            return Err(format!(
                "binary SHA-256 mismatch: expected {expected_norm}, got {actual}"
            ));
        }
    }
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let file_name = dest_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("bin");
    let tmp_path =
        dest_path.with_file_name(format!(".{file_name}.tmp.{}-{nanos}", std::process::id()));
    if let Err(err) = fs::write(&tmp_path, bytes) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed writing {}: {err}", tmp_path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Err(err) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "failed setting executable permissions on {}: {err}",
                tmp_path.display()
            ));
        }
    }
    #[cfg(windows)]
    if dest_path.exists() {
        let _ = fs::remove_file(dest_path);
    }
    if let Err(err) = fs::rename(&tmp_path, dest_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed installing {}: {err}", dest_path.display()));
    }
    Ok(actual)
}

/// Downloads a standalone binary from `url`, verifies its SHA-256 digest
/// fail-closed, and atomically installs it at `dest_path` with `0755` mode.
///
/// # Errors
///
/// Returns an error on HTTP failure, checksum mismatch, or installation I/O error.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub async fn download_and_install_verified_binary(
    url: &str,
    expected_sha256: Option<&str>,
    dest_path: &Path,
) -> Result<String, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(300))
        .user_agent("mabox-cli")
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))?;

    eprintln!("==> Downloading static runtime binary from {url}");
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("failed to download {url}: {e}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "binary download failed with HTTP {} from {url}",
            response.status()
        ));
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|e| format!("failed reading binary body: {e}"))?;

    let actual = install_verified_binary_bytes(&bytes, expected_sha256, dest_path)?;
    if expected_sha256.is_some() {
        eprintln!("    verified SHA-256: {actual}");
    }
    Ok(actual)
}

/// Extracts and atomically installs `vmlinux`, `initramfs.img`, `rootfs.ext4`,
/// and optional `manifest.json` from a `.tar.gz` byte slice.
///
/// # Errors
///
/// Returns an error if the archive contains unsafe paths or misses `vmlinux`
/// or `rootfs.ext4`.
pub fn extract_artifacts_tar_gz(archive_bytes: &[u8], dest_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dest_dir)
        .map_err(|e| format!("failed to create {}: {e}", dest_dir.display()))?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let stage_dir = dest_dir.join(format!(".stage-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&stage_dir)
        .map_err(|e| format!("failed to create staging dir {}: {e}", stage_dir.display()))?;

    let extract_res = (|| -> Result<Vec<String>, String> {
        let decoder = GzDecoder::new(archive_bytes);
        let mut archive = Archive::new(decoder);
        let mut installed = Vec::new();
        for entry in archive
            .entries()
            .map_err(|e| format!("invalid tar.gz archive: {e}"))?
        {
            let mut entry = entry.map_err(|e| format!("corrupt tar entry: {e}"))?;
            let path = entry
                .path()
                .map_err(|e| format!("invalid tar entry path: {e}"))?
                .into_owned();
            if path.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            }) {
                return Err(format!(
                    "refusing archive entry with unsafe path: {}",
                    path.display()
                ));
            }
            let entry_type = entry.header().entry_type();
            if !entry_type.is_file() && !entry_type.is_dir() {
                return Err(format!(
                    "refusing non-regular archive entry: {} ({entry_type:?})",
                    path.display()
                ));
            }
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !matches!(
                file_name,
                "vmlinux" | "initramfs.img" | "rootfs.ext4" | "manifest.json"
            ) {
                continue;
            }
            if !entry_type.is_file() {
                return Err(format!(
                    "refusing non-regular archive entry for {file_name}: {entry_type:?}"
                ));
            }
            let out_path = stage_dir.join(file_name);
            entry
                .unpack(&out_path)
                .map_err(|e| format!("failed extracting {file_name}: {e}"))?;
            installed.push(file_name.to_owned());
        }
        if !stage_dir.join("vmlinux").is_file() || !stage_dir.join("rootfs.ext4").is_file() {
            return Err(
                "artifact archive must contain at least vmlinux and rootfs.ext4".to_owned(),
            );
        }
        Ok(installed)
    })();

    let installed = match extract_res {
        Ok(list) => list,
        Err(err) => {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(err);
        }
    };

    for file_name in installed {
        let src = stage_dir.join(&file_name);
        let dst = dest_dir.join(&file_name);
        if src.is_file() {
            if cfg!(windows) && dst.exists() {
                let _ = fs::remove_file(&dst);
            }
            fs::rename(&src, &dst)
                .map_err(|e| format!("failed installing {}: {e}", dst.display()))?;
        }
    }
    let _ = fs::remove_dir_all(&stage_dir);
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn parse_sha256_sidecar(text: &str) -> Option<String> {
    let token = text.split_whitespace().next()?.trim();
    if token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(token.to_ascii_lowercase())
    } else {
        None
    }
}

#[cfg(unix)]
struct RawModeGuard {
    active: bool,
}

#[cfg(unix)]
impl RawModeGuard {
    fn enter() -> Self {
        let active = enable_raw_mode().is_ok();
        Self { active }
    }
}

#[cfg(unix)]
impl Drop for RawModeGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = disable_raw_mode();
        }
    }
}

#[cfg(unix)]
const MAX_VSOCK_HANDSHAKE_LINE_BYTES: usize = 256;

#[cfg(unix)]
fn read_handshake_line_sync<R: Read>(reader: &mut R) -> Result<String, String> {
    let mut buf = Vec::with_capacity(64);
    let mut byte = [0_u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                buf.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
                if buf.len() >= MAX_VSOCK_HANDSHAKE_LINE_BYTES {
                    return Err(
                        "vsock CONNECT handshake reply exceeded maximum line length".to_owned()
                    );
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(format!("vsock CONNECT handshake reply failed: {err}")),
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

#[cfg(unix)]
fn connect_vsock_sync(
    vsock_socket: &Path,
    port: u32,
) -> Result<std::os::unix::net::UnixStream, String> {
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(vsock_socket).map_err(|e| {
        format!(
            "failed to connect to sandbox vsock socket {}: {e}",
            vsock_socket.display()
        )
    })?;
    let handshake = format!("CONNECT {port}\n");
    stream
        .write_all(handshake.as_bytes())
        .map_err(|e| format!("vsock CONNECT handshake write failed: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("vsock CONNECT handshake flush failed: {e}"))?;

    let line = read_handshake_line_sync(&mut stream)?;
    let trimmed = line.trim();
    if !trimmed.starts_with("OK ") {
        return Err(format!("vsock CONNECT {port} rejected: {trimmed:?}"));
    }
    Ok(stream)
}

/// Attaches an interactive terminal (`crossterm` raw mode + `SIGWINCH` resize)
/// directly to a running guest microVM over Virtio-VSOCK port [`GUEST_PTY_VSOCK_PORT`].
///
/// # Errors
///
/// Returns an error if the VSOCK connection fails or the guest reports a PTY error.
#[cfg(unix)]
#[allow(clippy::too_many_lines)]
pub async fn attach_vsock_pty(
    vsock_socket: &Path,
    program: &str,
    args: &[String],
    cwd: Option<String>,
) -> Result<ExitCode, String> {
    let mut stream = connect_vsock_sync(vsock_socket, GUEST_PTY_VSOCK_PORT)?;
    let (cols, rows) = terminal::size().unwrap_or((80, 24));
    let mut env_map = BTreeMap::new();
    if let Ok(term) = env::var("TERM")
        && !term.trim().is_empty()
    {
        env_map.insert("TERM".to_owned(), term);
    } else {
        env_map.insert("TERM".to_owned(), "xterm-256color".to_owned());
    }
    let open = PtyOpenRequest {
        program: program.to_owned(),
        args: args.to_vec(),
        cwd,
        env: env_map,
        cols,
        rows,
    };
    let open_json = serde_json::to_string(&open).map_err(|e| format!("encode PTY open: {e}"))?;
    stream
        .write_all(open_json.as_bytes())
        .and_then(|()| stream.write_all(b"\n"))
        .and_then(|()| stream.flush())
        .map_err(|e| format!("send PTY open failed: {e}"))?;

    let writer_stream = stream
        .try_clone()
        .map_err(|e| format!("clone vsock stream failed: {e}"))?;
    let vsock_writer = Arc::new(Mutex::new(writer_stream));
    let raw_guard = RawModeGuard::enter();

    let (done_tx, mut done_rx) = watch::channel(false);

    // Forward host terminal resize events (SIGWINCH) to guest PTY.
    let resize_writer = Arc::clone(&vsock_writer);
    let resize_task = tokio::spawn(async move {
        let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())
        else {
            return;
        };
        loop {
            tokio::select! {
                _ = done_rx.changed() => break,
                res = sig.recv() => {
                    if res.is_none() {
                        break;
                    }
                    if let Ok((c, r)) = terminal::size()
                        && let Ok(mut w) = resize_writer.lock()
                    {
                        let _ = write_pty_frame(&mut *w, &PtyFrame::Resize { cols: c, rows: r });
                    }
                }
            }
        }
    });

    // Forward host stdin bytes to guest PTY in a detached blocking reader thread.
    let stdin_writer = Arc::clone(&vsock_writer);
    let _stdin_thread = std::thread::spawn(move || {
        let mut stdin = io::stdin();
        let mut buf = [0_u8; 4096];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) => {
                    if let Ok(mut w) = stdin_writer.lock() {
                        let _ = write_pty_frame(&mut *w, &PtyFrame::Eof);
                    }
                    break;
                }
                Ok(n) => {
                    let Ok(mut w) = stdin_writer.lock() else {
                        break;
                    };
                    if write_pty_frame(&mut *w, &PtyFrame::Data(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    // Read guest PTY frames and write directly to host stdout until Exit/EOF.
    let exit_result = tokio::task::spawn_blocking(move || -> Result<i32, String> {
        let mut reader = io::BufReader::new(stream);
        let mut stdout = io::stdout();
        let mut final_code = 0_i32;
        while let Some(frame) =
            read_pty_frame_opt(&mut reader).map_err(|e| format!("PTY stream read error: {e}"))?
        {
            match frame {
                PtyFrame::Data(bytes) => {
                    stdout
                        .write_all(&bytes)
                        .and_then(|()| stdout.flush())
                        .map_err(|e| format!("stdout write error: {e}"))?;
                }
                PtyFrame::Exit(code) => {
                    final_code = code;
                    break;
                }
                PtyFrame::Error(msg) => {
                    return Err(format!("guest PTY error: {msg}"));
                }
                PtyFrame::Resize { .. } | PtyFrame::Eof => {}
            }
        }
        Ok(final_code)
    })
    .await
    .map_err(|e| format!("PTY reader task failed: {e}"))?;

    let _ = done_tx.send(true);
    let _ = resize_task.await;
    drop(raw_guard);

    let code = exit_result?;
    let clamped = u8::try_from(code.clamp(0, 255)).unwrap_or(1);
    Ok(ExitCode::from(clamped))
}

#[cfg(not(unix))]
pub async fn attach_vsock_pty(
    _vsock_socket: &Path,
    _program: &str,
    _args: &[String],
    _cwd: Option<String>,
) -> Result<ExitCode, String> {
    Err("VSOCK PTY attach requires a Unix host (macOS or Linux)".to_owned())
}

/// Bridges clean 3-pipe `stdin`/`stdout`/`stderr` + signals directly to a
/// guest process inside a running microVM over Virtio-VSOCK port [`GUEST_PIPE_VSOCK_PORT`].
///
/// Unlike [`attach_vsock_pty`], this allocates no PTY, keeps `stdout` and `stderr`
/// strictly separated, preserves exact binary/UTF-8 bytes (no `\n` -> `\r\n`), and
/// closes guest stdin on host EOF without killing the child — ideal for JSON-RPC / ACP agents.
///
/// # Errors
///
/// Returns an error if the VSOCK connection fails or the guest reports a spawn error.
#[cfg(unix)]
#[allow(clippy::too_many_lines)]
pub async fn attach_vsock_pipe(
    vsock_socket: &Path,
    program: &str,
    args: &[String],
    cwd: Option<String>,
    env_map: BTreeMap<String, String>,
) -> Result<ExitCode, String> {
    // Prefer `GUEST_PIPE_VSOCK_PORT` (1029); fall back to legacy port 1028 only
    // when connecting to an older cached guest rootfs built before 1028 was
    // assigned to `GUEST_VFS_VSOCK_PORT`.
    const LEGACY_GUEST_PIPE_VSOCK_PORT: u32 = 1028;
    let mut stream = match connect_vsock_sync(vsock_socket, GUEST_PIPE_VSOCK_PORT) {
        Ok(stream) => stream,
        Err(primary_err) => connect_vsock_sync(vsock_socket, LEGACY_GUEST_PIPE_VSOCK_PORT)
            .map_err(|_| primary_err)?,
    };
    let open = PipeOpenRequest {
        program: program.to_owned(),
        args: args.to_vec(),
        cwd,
        env: env_map,
    };
    let open_json = serde_json::to_string(&open).map_err(|e| format!("encode pipe open: {e}"))?;
    stream
        .write_all(open_json.as_bytes())
        .and_then(|()| stream.write_all(b"\n"))
        .and_then(|()| stream.flush())
        .map_err(|e| format!("send pipe open failed: {e}"))?;

    let writer_stream = stream
        .try_clone()
        .map_err(|e| format!("clone vsock pipe stream failed: {e}"))?;
    let vsock_writer = Arc::new(Mutex::new(writer_stream));
    let (done_tx, mut done_rx) = watch::channel(false);

    // Forward SIGTERM / SIGINT to the guest process group cleanly.
    let sig_writer = Arc::clone(&vsock_writer);
    let signal_task = tokio::spawn(async move {
        let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        else {
            return;
        };
        let Ok(mut sigint) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        else {
            return;
        };
        loop {
            tokio::select! {
                _ = done_rx.changed() => break,
                res = sigterm.recv() => {
                    if res.is_none() {
                        break;
                    }
                    if let Ok(mut w) = sig_writer.lock() {
                        let _ = write_pipe_frame(&mut *w, &PipeFrame::Signal(15));
                    }
                }
                res = sigint.recv() => {
                    if res.is_none() {
                        break;
                    }
                    if let Ok(mut w) = sig_writer.lock() {
                        let _ = write_pipe_frame(&mut *w, &PipeFrame::Signal(2));
                    }
                }
            }
        }
    });

    // Forward host stdin bytes to guest process stdin.
    let stdin_writer = Arc::clone(&vsock_writer);
    let _stdin_thread = std::thread::spawn(move || {
        let mut stdin = io::stdin();
        let mut buf = [0_u8; 16_384];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) => {
                    if let Ok(mut w) = stdin_writer.lock() {
                        let _ = write_pipe_frame(&mut *w, &PipeFrame::Eof);
                    }
                    break;
                }
                Ok(n) => {
                    let Ok(mut w) = stdin_writer.lock() else {
                        break;
                    };
                    if write_pipe_frame(&mut *w, &PipeFrame::Stdin(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    // Read guest stdout/stderr frames and write them to host stdout/stderr until Exit/EOF.
    let exit_result = tokio::task::spawn_blocking(move || -> Result<i32, String> {
        let mut reader = io::BufReader::new(stream);
        let mut stdout = io::stdout();
        let mut stderr = io::stderr();
        let mut final_code = 0_i32;
        while let Some(frame) =
            read_pipe_frame_opt(&mut reader).map_err(|e| format!("pipe stream read error: {e}"))?
        {
            match frame {
                PipeFrame::Stdout(bytes) => {
                    stdout
                        .write_all(&bytes)
                        .and_then(|()| stdout.flush())
                        .map_err(|e| format!("stdout write error: {e}"))?;
                }
                PipeFrame::Stderr(bytes) => {
                    stderr
                        .write_all(&bytes)
                        .and_then(|()| stderr.flush())
                        .map_err(|e| format!("stderr write error: {e}"))?;
                }
                PipeFrame::Exit(code) => {
                    final_code = code;
                    break;
                }
                PipeFrame::Error(msg) => {
                    return Err(format!("guest pipe error: {msg}"));
                }
                PipeFrame::Stdin(_) | PipeFrame::Eof | PipeFrame::Signal(_) => {}
            }
        }
        Ok(final_code)
    })
    .await
    .map_err(|e| format!("pipe reader task failed: {e}"))?;

    let _ = done_tx.send(true);
    let _ = signal_task.await;

    let code = exit_result?;
    let clamped = u8::try_from(code.clamp(0, 255)).unwrap_or(1);
    Ok(ExitCode::from(clamped))
}

#[cfg(not(unix))]
pub async fn attach_vsock_pipe(
    _vsock_socket: &Path,
    _program: &str,
    _args: &[String],
    _cwd: Option<String>,
    _env_map: std::collections::BTreeMap<String, String>,
) -> Result<ExitCode, String> {
    Err("VSOCK pipe attach requires a Unix host (macOS or Linux)".to_owned())
}

#[cfg(unix)]
async fn read_handshake_line_async<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<String, String> {
    use tokio::io::AsyncReadExt;

    let mut buf = Vec::with_capacity(64);
    let mut byte = [0_u8; 1];
    loop {
        match reader.read(&mut byte).await {
            Ok(0) => break,
            Ok(_) => {
                buf.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
                if buf.len() >= MAX_VSOCK_HANDSHAKE_LINE_BYTES {
                    return Err(
                        "vsock ingress handshake reply exceeded maximum line length".to_owned()
                    );
                }
            }
            Err(err) => return Err(format!("vsock ingress handshake read failed: {err}")),
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

#[cfg(unix)]
pub(crate) async fn connect_vsock_ingress_async(
    vsock_socket: &Path,
    guest_port: u16,
) -> Result<tokio::net::UnixStream, String> {
    use tokio::io::AsyncWriteExt;
    use tokio::net::UnixStream;

    let mut stream = UnixStream::connect(vsock_socket)
        .await
        .map_err(|e| format!("vsock connect failed ({}): {e}", vsock_socket.display()))?;
    let handshake = format!("CONNECT {GUEST_INGRESS_VSOCK_PORT}\n");
    stream
        .write_all(handshake.as_bytes())
        .await
        .map_err(|e| format!("vsock ingress handshake write failed: {e}"))?;

    let line = read_handshake_line_async(&mut stream).await?;
    if !line.trim().starts_with("OK ") {
        return Err(format!("vsock ingress rejected: {:?}", line.trim()));
    }
    stream
        .write_all(&guest_port.to_be_bytes())
        .await
        .map_err(|e| format!("failed sending guest ingress port {guest_port}: {e}"))?;
    Ok(stream)
}

/// Runs one or more local TCP -> guest VSOCK (`1026`) port-forward listeners
/// until `Ctrl-C` / `SIGTERM`.
///
/// # Errors
///
/// Returns an error if binding any local TCP listener fails.
#[cfg(unix)]
pub async fn run_vsock_port_forward(
    vsock_socket: PathBuf,
    bind_ip: IpAddr,
    mappings: &[PortMapping],
) -> Result<(), String> {
    if mappings.is_empty() {
        return Err("at least one [LOCAL:]GUEST port mapping is required".to_owned());
    }
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks = Vec::with_capacity(mappings.len());

    for mapping in mappings {
        let addr = SocketAddr::new(bind_ip, mapping.local_port);
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| format!("failed to bind {addr}: {e}"))?;
        let bound_addr = listener.local_addr().unwrap_or(addr);
        eprintln!(
            "Forwarding {bound_addr} -> guest:127.0.0.1:{} (via Virtio-VSOCK port {GUEST_INGRESS_VSOCK_PORT})",
            mapping.guest_port
        );
        let sock_path = vsock_socket.clone();
        let guest_port = mapping.guest_port;
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = rx.changed() => break,
                    accepted = listener.accept() => {
                        let Ok((mut tcp, _peer)) = accepted else {
                            continue;
                        };
                        let _ = tcp.set_nodelay(true);
                        let sock = sock_path.clone();
                        tokio::spawn(async move {
                            match connect_vsock_ingress_async(&sock, guest_port).await {
                                Ok(mut vsock) => {
                                    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut vsock).await;
                                }
                                Err(err) => {
                                    eprintln!("mabox port-forward guest:{guest_port} error: {err}");
                                }
                            }
                        });
                    }
                }
            }
        }));
    }

    wait_shutdown().await;
    let _ = shutdown_tx.send(true);
    for task in tasks {
        let _ = task.await;
    }
    Ok(())
}

#[cfg(not(unix))]
pub async fn run_vsock_port_forward(
    _vsock_socket: PathBuf,
    _bind_ip: IpAddr,
    _mappings: &[PortMapping],
) -> Result<(), String> {
    Err("VSOCK port-forward requires a Unix host (macOS or Linux); on Windows WSL2 localhost ports are forwarded natively by WSL2".to_owned())
}

#[cfg(unix)]
async fn wait_shutdown() {
    #[cfg(unix)]
    {
        let ctrl_c = tokio::signal::ctrl_c();
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = ctrl_c => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _ = ctrl_c.await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    #[test]
    fn parses_port_mappings_and_rejects_invalid() {
        assert_eq!(
            parse_port_mapping("8080:3000").expect("pair"),
            PortMapping {
                local_port: 8080,
                guest_port: 3000
            }
        );
        assert_eq!(
            parse_port_mapping("5432").expect("single"),
            PortMapping {
                local_port: 5432,
                guest_port: 5432
            }
        );
        assert!(parse_port_mapping("0:3000").is_err());
        assert!(parse_port_mapping("8080:0").is_err());
        assert!(parse_port_mapping("abc:3000").is_err());
    }

    #[test]
    fn extracts_artifacts_tar_gz_and_verifies_sha256() {
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        {
            let mut builder = tar::Builder::new(&mut gz);
            for (name, data) in [
                ("vmlinux", b"fake-kernel".as_slice()),
                ("initramfs.img", b"fake-initrd".as_slice()),
                ("rootfs.ext4", b"fake-rootfs".as_slice()),
            ] {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(data.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                builder.append_data(&mut hdr, name, data).expect("append");
            }
            builder.finish().expect("finish tar");
        }
        let archive_bytes = gz.finish().expect("finish gz");
        let digest = sha256_hex(&archive_bytes);
        assert_eq!(
            parse_sha256_sidecar(&format!("{digest}  mabox-guest-artifacts.tar.gz\n")),
            Some(digest)
        );

        let dir = env::temp_dir().join(format!("mabox-extract-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        extract_artifacts_tar_gz(&archive_bytes, &dir).expect("extract");
        assert_eq!(
            fs::read(dir.join("vmlinux")).expect("vmlinux"),
            b"fake-kernel"
        );
        assert_eq!(
            fs::read(dir.join("initramfs.img")).expect("initramfs"),
            b"fake-initrd"
        );
        assert_eq!(
            fs::read(dir.join("rootfs.ext4")).expect("rootfs"),
            b"fake-rootfs"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_artifacts_tar_gz_rejects_symlinks_and_hardlinks() {
        for (entry_type, link_target) in [
            (tar::EntryType::Symlink, "/etc/passwd"),
            (tar::EntryType::Link, "vmlinux"),
        ] {
            let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
            {
                let mut builder = tar::Builder::new(&mut gz);
                let mut hdr = tar::Header::new_gnu();
                hdr.set_entry_type(entry_type);
                hdr.set_size(0);
                hdr.set_mode(0o644);
                builder
                    .append_link(&mut hdr, "vmlinux", link_target)
                    .expect("append link");
                builder.finish().expect("finish tar");
            }
            let archive_bytes = gz.finish().expect("finish gz");
            let dir = env::temp_dir().join(format!(
                "mabox-extract-link-test-{}-{entry_type:?}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            let res = extract_artifacts_tar_gz(&archive_bytes, &dir);
            assert!(res.is_err(), "non-regular entry {entry_type:?} must fail");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[cfg(unix)]
    #[test]
    fn connect_vsock_sync_preserves_pipelined_guest_bytes_after_ok() {
        use std::os::unix::net::UnixListener;

        let sock_path =
            env::temp_dir().join(format!("mabox-vsock-sync-{}.sock", std::process::id()));
        let _ = fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).expect("bind vsock test listener");

        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            let line = read_handshake_line_sync(&mut conn).expect("read CONNECT");
            assert_eq!(line, "CONNECT 1025\n");
            // Coalesce handshake reply and initial guest payload in one write.
            conn.write_all(b"OK 1025\nPAYLOAD-BYTES")
                .expect("write coalesced");
        });

        let mut client = connect_vsock_sync(&sock_path, 1025).expect("connect vsock");
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).expect("read guest payload");
        assert_eq!(rest, b"PAYLOAD-BYTES");

        server.join().expect("server join");
        let _ = fs::remove_file(&sock_path);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn connect_vsock_ingress_async_preserves_pipelined_guest_bytes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let sock_path =
            env::temp_dir().join(format!("mabox-vsock-async-{}.sock", std::process::id()));
        let _ = fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).expect("bind async vsock listener");

        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.expect("accept");
            let line = read_handshake_line_async(&mut conn)
                .await
                .expect("read CONNECT");
            assert_eq!(line, format!("CONNECT {GUEST_INGRESS_VSOCK_PORT}\n"));
            conn.write_all(b"OK 1026\nEARLY-GREETING")
                .await
                .expect("write coalesced");
            let mut port_buf = [0_u8; 2];
            conn.read_exact(&mut port_buf).await.expect("read port");
            assert_eq!(u16::from_be_bytes(port_buf), 8080);
        });

        let mut client = connect_vsock_ingress_async(&sock_path, 8080)
            .await
            .expect("connect ingress");
        let mut rest = Vec::new();
        client
            .read_to_end(&mut rest)
            .await
            .expect("read early greeting");
        assert_eq!(rest, b"EARLY-GREETING");

        server.await.expect("server join");
        let _ = fs::remove_file(&sock_path);
    }

    #[test]
    fn install_verified_binary_bytes_enforces_sha256_and_atomic_install() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            env::temp_dir().join(format!("mabox-verified-bin-{}-{nanos}", std::process::id()));
        let dest = dir.join("crun");
        let payload = b"#!/bin/sh\necho crun 1.32\n";
        let good_sha = sha256_hex(payload);

        let bad = install_verified_binary_bytes(payload, Some(&"0".repeat(64)), &dest);
        assert!(bad.is_err(), "SHA-256 mismatch must fail closed");
        assert!(!dest.exists(), "failed install must not leave destination");

        let actual = install_verified_binary_bytes(payload, Some(&good_sha), &dest)
            .expect("verified install succeeds");
        assert_eq!(actual, good_sha);
        assert_eq!(fs::read(&dest).expect("read installed"), payload);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&dest).expect("stat").permissions().mode();
            assert_ne!(mode & 0o111, 0, "installed binary must be executable");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn download_and_install_verified_binary_fetches_http_verifies_sha256_and_installs() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let payload = b"#!/bin/sh\necho downloaded-crun\n".to_vec();
        let good_sha = sha256_hex(&payload);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test HTTP listener");
        let addr = listener.local_addr().expect("local addr");
        let server_payload = payload.clone();
        let server = tokio::spawn(async move {
            for idx in 0..2 {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut req_buf = [0_u8; 512];
                let _ = stream.read(&mut req_buf).await;
                if idx == 0 {
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        server_payload.len()
                    );
                    stream
                        .write_all(header.as_bytes())
                        .await
                        .expect("write hdr");
                    stream.write_all(&server_payload).await.expect("write body");
                } else {
                    stream
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await
                        .expect("write 404");
                }
            }
        });

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            env::temp_dir().join(format!("mabox-download-bin-{}-{nanos}", std::process::id()));
        let dest = dir.join("crun");

        let actual = download_and_install_verified_binary(
            &format!("http://{addr}/crun"),
            Some(&good_sha),
            &dest,
        )
        .await
        .expect("verified HTTP download must succeed");
        assert_eq!(actual, good_sha);
        assert_eq!(fs::read(&dest).expect("read downloaded binary"), payload);

        let missing = download_and_install_verified_binary(
            &format!("http://{addr}/missing"),
            None,
            &dir.join("missing"),
        )
        .await;
        assert!(missing.is_err(), "HTTP 404 must fail closed");

        server.await.expect("server join");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_local_vsock_socket_locates_cloud_hypervisor_guest_vsock() {
        let dir = env::temp_dir().join(format!("mabox-ch-vsock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sock = dir.join("cloud-hypervisor/sandboxes/sb-1/guest.vsock");
        fs::create_dir_all(sock.parent().unwrap()).unwrap();
        assert_eq!(
            resolve_local_vsock_socket(&dir, RuntimeBackendKind::CloudHypervisor, "sb-1"),
            None
        );
        fs::write(&sock, b"").unwrap();
        assert_eq!(
            resolve_local_vsock_socket(&dir, RuntimeBackendKind::CloudHypervisor, "sb-1"),
            Some(sock)
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
