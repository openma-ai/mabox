//! Firecracker control-plane client used by the mabox node agent.
//!
//! The client deliberately covers only the control API needed by the first
//! vertical slice. Workload bytes and guest file operations stay on the
//! virtual block and vsock paths.

use std::fmt;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Serialize;

/// A synchronous client for the Firecracker Unix-socket API.
#[derive(Clone, Debug)]
pub struct FirecrackerClient {
    socket_path: PathBuf,
    timeout: Duration,
}

impl FirecrackerClient {
    /// Creates a client for one Firecracker API socket.
    #[must_use]
    pub fn new(socket_path: impl AsRef<Path>) -> Self {
        Self {
            socket_path: socket_path.as_ref().to_owned(),
            timeout: Duration::from_secs(5),
        }
    }

    /// Overrides the connect and read/write timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Configures the guest kernel and boot arguments.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the configuration.
    pub fn put_boot_source(&self, source: &BootSource) -> Result<(), FirecrackerError> {
        self.put_json("/boot-source", source)
    }

    /// Configures the root or additional guest drive.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the configuration.
    pub fn put_drive(&self, drive: &Drive) -> Result<(), FirecrackerError> {
        self.put_json(&format!("/drives/{}", drive.drive_id), drive)
    }

    /// Configures vCPUs and guest memory.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the configuration.
    pub fn put_machine_config(&self, config: &MachineConfig) -> Result<(), FirecrackerError> {
        self.put_json("/machine-config", config)
    }

    /// Configures the guest vsock device and its host Unix socket.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the device configuration.
    pub fn put_vsock(&self, vsock: &Vsock) -> Result<(), FirecrackerError> {
        self.put_json("/vsock", vsock)
    }

    /// Starts a configured Firecracker instance.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the start action.
    pub fn start(&self) -> Result<(), FirecrackerError> {
        self.put_json(
            "/actions",
            &InstanceAction {
                action_type: "InstanceStart",
            },
        )
    }

    /// Pauses the running microVM so its state can be snapshotted.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the state transition.
    pub fn pause(&self) -> Result<(), FirecrackerError> {
        self.patch_json(
            "/vm",
            &VmStateRequest {
                state: VmState::Paused,
            },
        )
    }

    /// Resumes a paused microVM.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the state transition.
    pub fn resume(&self) -> Result<(), FirecrackerError> {
        self.patch_json(
            "/vm",
            &VmStateRequest {
                state: VmState::Resumed,
            },
        )
    }

    /// Creates a full or diff snapshot from a paused microVM.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the snapshot request.
    pub fn create_snapshot(&self, request: &SnapshotCreate) -> Result<(), FirecrackerError> {
        self.put_json("/snapshot/create", request)
    }

    /// Loads a snapshot into a fresh Firecracker process.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the snapshot request.
    pub fn load_snapshot(&self, request: &SnapshotLoad) -> Result<(), FirecrackerError> {
        self.put_json("/snapshot/load", request)
    }

    fn put_json<T: Serialize>(&self, path: &str, value: &T) -> Result<(), FirecrackerError> {
        self.request_json("PUT", path, value)
    }

    fn patch_json<T: Serialize>(&self, path: &str, value: &T) -> Result<(), FirecrackerError> {
        self.request_json("PATCH", path, value)
    }

    fn request_json<T: Serialize>(
        &self,
        method: &str,
        path: &str,
        value: &T,
    ) -> Result<(), FirecrackerError> {
        let body = serde_json::to_vec(value).map_err(FirecrackerError::Serialize)?;
        let request = render_json_request(method, path, &body);
        let mut stream =
            UnixStream::connect(&self.socket_path).map_err(FirecrackerError::Connect)?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(FirecrackerError::ConfigureSocket)?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(FirecrackerError::ConfigureSocket)?;
        stream
            .write_all(request.as_bytes())
            .map_err(FirecrackerError::Write)?;
        let response = read_http_response(&mut stream).map_err(FirecrackerError::Read)?;
        parse_response(&response)
    }
}

/// Firecracker boot source configuration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct BootSource {
    pub kernel_image_path: String,
    pub boot_args: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initrd_path: Option<String>,
}

/// Firecracker block drive configuration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Drive {
    pub drive_id: String,
    pub path_on_host: String,
    pub is_root_device: bool,
    pub is_read_only: bool,
}

/// Firecracker machine configuration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MachineConfig {
    pub vcpu_count: u8,
    pub mem_size_mib: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smt: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub track_dirty_pages: Option<bool>,
}

/// Firecracker guest vsock configuration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Vsock {
    pub vsock_id: String,
    pub guest_cid: u32,
    pub uds_path: String,
}

/// Desired state for the Firecracker microVM.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum VmState {
    #[serde(rename = "Paused")]
    Paused,
    #[serde(rename = "Resumed")]
    Resumed,
}

#[derive(Serialize)]
struct VmStateRequest {
    state: VmState,
}

/// Snapshot type accepted by Firecracker.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum SnapshotType {
    #[serde(rename = "Full")]
    Full,
    #[serde(rename = "Diff")]
    Diff,
}

/// Request for creating a snapshot from a paused microVM.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SnapshotCreate {
    pub snapshot_type: SnapshotType,
    pub snapshot_path: String,
    pub mem_file_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync_snapshot_files: Option<bool>,
}

/// Memory backing file used when loading a snapshot.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MemoryBackend {
    pub backend_path: String,
    pub backend_type: MemoryBackendType,
}

/// Host Unix socket override used when restoring a snapshot.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct VsockOverride {
    pub uds_path: String,
}

/// Supported Firecracker snapshot memory backend.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum MemoryBackendType {
    #[serde(rename = "File")]
    File,
}

/// Request for loading a snapshot into a fresh Firecracker process.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SnapshotLoad {
    pub snapshot_path: String,
    pub mem_backend: MemoryBackend,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub track_dirty_pages: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resume_vm: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vsock_override: Option<VsockOverride>,
}

#[derive(Serialize)]
struct InstanceAction {
    action_type: &'static str,
}

/// Errors returned by the Firecracker control API client.
#[derive(Debug)]
pub enum FirecrackerError {
    Connect(std::io::Error),
    ConfigureSocket(std::io::Error),
    Write(std::io::Error),
    Read(std::io::Error),
    Serialize(serde_json::Error),
    InvalidResponse(String),
    Api { status: u16, body: String },
}

impl fmt::Display for FirecrackerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(error) => write!(formatter, "failed to connect to Firecracker: {error}"),
            Self::ConfigureSocket(error) => {
                write!(formatter, "failed to configure Firecracker socket: {error}")
            }
            Self::Write(error) => write!(formatter, "failed to write Firecracker request: {error}"),
            Self::Read(error) => write!(formatter, "failed to read Firecracker response: {error}"),
            Self::Serialize(error) => write!(
                formatter,
                "failed to serialize Firecracker request: {error}"
            ),
            Self::InvalidResponse(message) => {
                write!(formatter, "invalid Firecracker response: {message}")
            }
            Self::Api { status, body } => {
                write!(formatter, "Firecracker returned HTTP {status}: {body}")
            }
        }
    }
}

impl std::error::Error for FirecrackerError {}

fn render_json_request(method: &str, path: &str, body: &[u8]) -> String {
    let body = String::from_utf8_lossy(body);
    format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn read_http_response(stream: &mut UnixStream) -> std::io::Result<Vec<u8>> {
    const HEADER_END: &[u8] = b"\r\n\r\n";
    let mut response = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 4096];

    loop {
        let bytes_read = stream.read(&mut chunk)?;
        if bytes_read == 0 {
            return Ok(response);
        }
        response.extend_from_slice(&chunk[..bytes_read]);

        let Some(header_end) = response
            .windows(HEADER_END.len())
            .position(|window| window == HEADER_END)
        else {
            continue;
        };
        let body_start = header_end + HEADER_END.len();
        let header = String::from_utf8_lossy(&response[..body_start]);
        let Some(content_length) = header.lines().find_map(content_length) else {
            return Ok(response);
        };
        let body_bytes = response.len().saturating_sub(body_start);
        if body_bytes >= content_length {
            response.truncate(body_start + content_length);
            return Ok(response);
        }

        let remaining = content_length - body_bytes;
        let mut tail = vec![0_u8; remaining];
        stream.read_exact(&mut tail)?;
        response.extend_from_slice(&tail);
        return Ok(response);
    }
}

fn content_length(line: &str) -> Option<usize> {
    let (name, value) = line.split_once(':')?;
    name.trim()
        .eq_ignore_ascii_case("content-length")
        .then(|| value.trim().parse().ok())
        .flatten()
}

fn parse_response(response: &[u8]) -> Result<(), FirecrackerError> {
    let response = String::from_utf8_lossy(response);
    let (header, body) = response.split_once("\r\n\r\n").ok_or_else(|| {
        FirecrackerError::InvalidResponse("missing HTTP header separator".to_owned())
    })?;
    let status = header
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| FirecrackerError::InvalidResponse("missing HTTP status".to_owned()))?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(FirecrackerError::Api {
            status,
            body: body.trim().to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{FirecrackerError, parse_response, render_json_request};

    #[test]
    fn renders_json_put_request() {
        let request = render_json_request("PUT", "/actions", br#"{"action_type":"InstanceStart"}"#);
        assert!(request.starts_with("PUT /actions HTTP/1.1\r\n"));
        assert!(request.ends_with("\r\n\r\n{\"action_type\":\"InstanceStart\"}"));
    }

    #[test]
    fn renders_patch_request_for_vm_state() {
        let request = render_json_request("PATCH", "/vm", br#"{"state":"Paused"}"#);
        assert!(request.starts_with("PATCH /vm HTTP/1.1\r\n"));
    }

    #[test]
    fn accepts_success_response() {
        assert!(parse_response(b"HTTP/1.1 204 No Content\r\n\r\n").is_ok());
    }

    #[test]
    fn exposes_api_error_body() {
        let error = parse_response(b"HTTP/1.1 400 Bad Request\r\n\r\ninvalid config")
            .expect_err("response must be an API error");
        assert!(matches!(
            error,
            FirecrackerError::Api { status: 400, body } if body == "invalid config"
        ));
    }
}
