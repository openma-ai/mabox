//! Firecracker control-plane client used by the mabox node agent.
//!
//! The client deliberately covers only the control API needed by the first
//! vertical slice. Workload bytes and guest file operations stay on the
//! virtual block and vsock paths.

use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Minimum socket read/write timeout for `PUT /snapshot/create` and
/// `PUT /snapshot/load`.
///
/// Full memory snapshots for 8–16 GiB microVMs on SATA SSDs or shared disks
/// can legitimately take 15–30 seconds to flush dirty pages, fsync, or load.
const SNAPSHOT_CREATE_MIN_TIMEOUT: Duration = Duration::from_secs(60);
const SNAPSHOT_LOAD_MIN_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_INTERIM_RESPONSES: usize = 8;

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

    /// Creates a persistent HTTP/1.1 keep-alive session targeting the same socket.
    #[must_use]
    pub fn session(&self) -> FirecrackerSession {
        FirecrackerSession::new(&self.socket_path).with_timeout(self.timeout)
    }

    /// Creates a persistent HTTP/1.1 keep-alive session seeded with an already
    /// connected Unix stream (for example, a readiness-probe connection).
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError::ConfigureSocket`] when socket timeouts
    /// cannot be applied.
    #[cfg(unix)]
    pub fn session_with_stream(
        &self,
        stream: UnixStream,
    ) -> Result<FirecrackerSession, FirecrackerError> {
        FirecrackerSession::from_stream(&self.socket_path, self.timeout, stream)
    }

    /// Queries Firecracker's reported version (`GET /version`) for runtime
    /// compatibility fingerprinting (ADR-012).
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// the version payload is invalid.
    pub fn get_version(&self) -> Result<FirecrackerVersionInfo, FirecrackerError> {
        let body = self.send_empty_request("GET", "/version")?;
        serde_json::from_slice(&body).map_err(|error| {
            FirecrackerError::InvalidResponse(format!("invalid /version JSON: {error}"))
        })
    }

    /// Configures a custom Firecracker CPU template JSON (`PUT /cpu-config`).
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the CPU configuration.
    pub fn put_cpu_config(&self, raw_json: &str) -> Result<(), FirecrackerError> {
        let parsed: serde_json::Value =
            serde_json::from_str(raw_json).map_err(FirecrackerError::Serialize)?;
        self.put_json("/cpu-config", &parsed)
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
        validate_path_segment("drive_id", &drive.drive_id)?;
        self.put_json(&format!("/drives/{}", drive.drive_id), drive)
    }

    /// Configures a `virtio-pmem` persistent-memory device (`PUT /pmem/{id}`,
    /// Firecracker >= v1.12) backed by a 2 MiB-aligned host file for DAX zero-copy reads.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached, `id`
    /// is invalid, or Firecracker rejects the `pmem` configuration.
    pub fn put_pmem(&self, pmem: &PmemDevice) -> Result<(), FirecrackerError> {
        validate_path_segment("pmem_id", &pmem.id)?;
        self.put_json(&format!("/pmem/{}", pmem.id), pmem)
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

    /// Configures a guest `virtio-net` network interface before boot.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the network interface configuration.
    pub fn put_network_interface(
        &self,
        interface: &NetworkInterface,
    ) -> Result<(), FirecrackerError> {
        validate_path_segment("iface_id", &interface.iface_id)?;
        self.put_json(
            &format!("/network-interfaces/{}", interface.iface_id),
            interface,
        )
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

    /// Configures the guest virtio-rng entropy device (`PUT /entropy`, Firecracker >= v1.4).
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the entropy device configuration.
    pub fn put_entropy(&self, entropy: &EntropyDevice) -> Result<(), FirecrackerError> {
        self.put_json("/entropy", entropy)
    }

    /// Configures the guest virtio-balloon device before boot.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the balloon configuration.
    pub fn put_balloon(&self, balloon: &BalloonConfig) -> Result<(), FirecrackerError> {
        self.put_json("/balloon", balloon)
    }

    /// Updates the target balloon size of a running microVM.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the balloon update.
    pub fn patch_balloon(&self, update: &BalloonUpdate) -> Result<(), FirecrackerError> {
        self.patch_json("/balloon", update)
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
        self.request_json_with_timeout(
            "PUT",
            "/snapshot/create",
            request,
            self.timeout.max(SNAPSHOT_CREATE_MIN_TIMEOUT),
        )
    }

    /// Loads a snapshot into a fresh Firecracker process.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the snapshot request.
    pub fn load_snapshot(&self, request: &SnapshotLoad) -> Result<(), FirecrackerError> {
        self.request_json_with_timeout(
            "PUT",
            "/snapshot/load",
            request,
            self.timeout.max(SNAPSHOT_LOAD_MIN_TIMEOUT),
        )
    }

    /// Queries `GET /` on the Firecracker API socket to verify the VMM is live
    /// and inspect its current state (`Not started`, `Running`, `Paused`).
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the socket is unreachable or the response
    /// cannot be decoded.
    pub fn get_instance_info(&self) -> Result<InstanceInfo, FirecrackerError> {
        #[cfg(unix)]
        {
            let request = render_get_request_bytes("/", "close");
            let stream = connect_unix_stream(&self.socket_path, self.timeout)?;
            let mut reader = BufReader::new(stream);
            reader
                .get_mut()
                .write_all(&request)
                .map_err(FirecrackerError::Write)?;
            let response =
                read_http_response(&mut reader).map_err(HttpReadError::into_client_error)?;
            check_http_response(&response)?;
            serde_json::from_slice(&response.body).map_err(|err| {
                FirecrackerError::InvalidResponse(format!(
                    "failed to decode Firecracker instance info: {err}"
                ))
            })
        }
        #[cfg(not(unix))]
        {
            Err(FirecrackerError::Connect(io::Error::new(
                io::ErrorKind::Unsupported,
                "Firecracker Unix socket API requires Linux/Unix",
            )))
        }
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
        self.request_json_with_timeout(method, path, value, self.timeout)
    }

    fn request_json_with_timeout<T: Serialize>(
        &self,
        method: &str,
        path: &str,
        value: &T,
        timeout: Duration,
    ) -> Result<(), FirecrackerError> {
        #[cfg(unix)]
        {
            let body = serde_json::to_vec(value).map_err(FirecrackerError::Serialize)?;
            let request = render_json_request_bytes(method, path, &body, "close");
            let stream = connect_unix_stream(&self.socket_path, timeout)?;
            let mut reader = BufReader::new(stream);
            reader
                .get_mut()
                .write_all(&request)
                .map_err(FirecrackerError::Write)?;
            let response =
                read_http_response(&mut reader).map_err(HttpReadError::into_client_error)?;
            check_http_response(&response)
        }
        #[cfg(not(unix))]
        {
            let _ = (method, path, value, timeout);
            Err(FirecrackerError::Connect(io::Error::new(
                io::ErrorKind::Unsupported,
                "Firecracker Unix socket API requires Linux/Unix",
            )))
        }
    }

    fn send_empty_request(&self, method: &str, path: &str) -> Result<Vec<u8>, FirecrackerError> {
        #[cfg(unix)]
        {
            let request = render_empty_request_bytes(method, path, "close");
            let stream = connect_unix_stream(&self.socket_path, self.timeout)?;
            let mut reader = BufReader::new(stream);
            reader
                .get_mut()
                .write_all(&request)
                .map_err(FirecrackerError::Write)?;
            let response =
                read_http_response(&mut reader).map_err(HttpReadError::into_client_error)?;
            check_http_response(&response)?;
            Ok(response.body)
        }
        #[cfg(not(unix))]
        {
            let _ = (method, path);
            Err(FirecrackerError::Connect(io::Error::new(
                io::ErrorKind::Unsupported,
                "Firecracker Unix socket API requires Linux/Unix",
            )))
        }
    }
}

/// Persistent HTTP/1.1 keep-alive session for the Firecracker Unix-socket API.
///
/// Reuses one `UnixStream` across sequential configuration and lifecycle calls
/// and transparently reconnects once if Firecracker closes an idle connection
/// before sending response headers.
#[derive(Debug)]
pub struct FirecrackerSession {
    socket_path: PathBuf,
    timeout: Duration,
    #[cfg(unix)]
    reader: Option<BufReader<UnixStream>>,
}

impl FirecrackerSession {
    /// Creates a keep-alive session that connects lazily on the first request.
    #[must_use]
    pub fn new(socket_path: impl AsRef<Path>) -> Self {
        Self {
            socket_path: socket_path.as_ref().to_owned(),
            timeout: Duration::from_secs(5),
            #[cfg(unix)]
            reader: None,
        }
    }

    /// Overrides the connect and read/write timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        #[cfg(unix)]
        if let Some(reader) = self.reader.as_ref() {
            let _ = reader.get_ref().set_read_timeout(Some(timeout));
            let _ = reader.get_ref().set_write_timeout(Some(timeout));
        }
        self
    }

    /// Creates a keep-alive session seeded with an existing connected stream.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError::ConfigureSocket`] when socket timeouts
    /// cannot be configured.
    #[cfg(unix)]
    pub fn from_stream(
        socket_path: impl AsRef<Path>,
        timeout: Duration,
        stream: UnixStream,
    ) -> Result<Self, FirecrackerError> {
        configure_unix_stream(&stream, timeout)?;
        Ok(Self {
            socket_path: socket_path.as_ref().to_owned(),
            timeout,
            reader: Some(BufReader::new(stream)),
        })
    }

    /// Queries Firecracker's reported version (`GET /version`).
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// the version payload is invalid.
    pub fn get_version(&mut self) -> Result<FirecrackerVersionInfo, FirecrackerError> {
        let body = self.request_empty_body("GET", "/version")?;
        serde_json::from_slice(&body).map_err(|error| {
            FirecrackerError::InvalidResponse(format!("invalid /version JSON: {error}"))
        })
    }

    /// Configures a custom Firecracker CPU template JSON (`PUT /cpu-config`).
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the CPU configuration.
    pub fn put_cpu_config(&mut self, raw_json: &str) -> Result<(), FirecrackerError> {
        let parsed: serde_json::Value =
            serde_json::from_str(raw_json).map_err(FirecrackerError::Serialize)?;
        self.put_json("/cpu-config", &parsed)
    }

    /// Configures the guest kernel and boot arguments.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the configuration.
    pub fn put_boot_source(&mut self, source: &BootSource) -> Result<(), FirecrackerError> {
        self.put_json("/boot-source", source)
    }

    /// Configures the root or additional guest drive.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the configuration.
    pub fn put_drive(&mut self, drive: &Drive) -> Result<(), FirecrackerError> {
        validate_path_segment("drive_id", &drive.drive_id)?;
        self.put_json(&format!("/drives/{}", drive.drive_id), drive)
    }

    /// Configures a `virtio-pmem` persistent-memory device (`PUT /pmem/{id}`,
    /// Firecracker >= v1.12) over this persistent keep-alive session.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached, `id`
    /// is invalid, or Firecracker rejects the `pmem` configuration.
    pub fn put_pmem(&mut self, pmem: &PmemDevice) -> Result<(), FirecrackerError> {
        validate_path_segment("pmem_id", &pmem.id)?;
        self.put_json(&format!("/pmem/{}", pmem.id), pmem)
    }

    /// Configures vCPUs and guest memory.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the configuration.
    pub fn put_machine_config(&mut self, config: &MachineConfig) -> Result<(), FirecrackerError> {
        self.put_json("/machine-config", config)
    }

    /// Configures a guest `virtio-net` network interface before boot.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the network interface configuration.
    pub fn put_network_interface(
        &mut self,
        interface: &NetworkInterface,
    ) -> Result<(), FirecrackerError> {
        validate_path_segment("iface_id", &interface.iface_id)?;
        self.put_json(
            &format!("/network-interfaces/{}", interface.iface_id),
            interface,
        )
    }

    /// Configures the guest vsock device and its host Unix socket.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the device configuration.
    pub fn put_vsock(&mut self, vsock: &Vsock) -> Result<(), FirecrackerError> {
        self.put_json("/vsock", vsock)
    }

    /// Configures the guest virtio-rng entropy device (`PUT /entropy`, Firecracker >= v1.4).
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the entropy device configuration.
    pub fn put_entropy(&mut self, entropy: &EntropyDevice) -> Result<(), FirecrackerError> {
        self.put_json("/entropy", entropy)
    }

    /// Configures the guest virtio-balloon device before boot.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the balloon configuration.
    pub fn put_balloon(&mut self, balloon: &BalloonConfig) -> Result<(), FirecrackerError> {
        self.put_json("/balloon", balloon)
    }

    /// Updates the target balloon size of a running microVM.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the balloon update.
    pub fn patch_balloon(&mut self, update: &BalloonUpdate) -> Result<(), FirecrackerError> {
        self.patch_json("/balloon", update)
    }

    /// Starts a configured Firecracker instance.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the start action.
    pub fn start(&mut self) -> Result<(), FirecrackerError> {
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
    pub fn pause(&mut self) -> Result<(), FirecrackerError> {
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
    pub fn resume(&mut self) -> Result<(), FirecrackerError> {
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
    pub fn create_snapshot(&mut self, request: &SnapshotCreate) -> Result<(), FirecrackerError> {
        self.request_json_with_timeout(
            "PUT",
            "/snapshot/create",
            request,
            self.timeout.max(SNAPSHOT_CREATE_MIN_TIMEOUT),
        )
    }

    /// Loads a snapshot into a fresh Firecracker process.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or
    /// Firecracker rejects the snapshot request.
    pub fn load_snapshot(&mut self, request: &SnapshotLoad) -> Result<(), FirecrackerError> {
        self.request_json_with_timeout(
            "PUT",
            "/snapshot/load",
            request,
            self.timeout.max(SNAPSHOT_LOAD_MIN_TIMEOUT),
        )
    }

    /// Queries `GET /` over the keep-alive session to verify an existing
    /// Firecracker VMM process is responsive during worker reattach.
    ///
    /// # Errors
    ///
    /// Returns [`FirecrackerError`] when the API socket cannot be reached or the
    /// response cannot be decoded.
    pub fn get_instance_info(&mut self) -> Result<InstanceInfo, FirecrackerError> {
        #[cfg(unix)]
        {
            let request = render_get_request_bytes("/", "keep-alive");
            for attempt in 0..2_u8 {
                let reused = self.reader.is_some();
                let reader = if let Some(reader) = self.reader.as_mut() {
                    reader
                } else {
                    let stream = connect_unix_stream(&self.socket_path, self.timeout)?;
                    self.reader.insert(BufReader::new(stream))
                };

                let response_result = if let Err(error) = reader.get_mut().write_all(&request) {
                    Err(SessionAttemptError::Write(error))
                } else {
                    read_http_response(reader).map_err(SessionAttemptError::Read)
                };

                match response_result {
                    Ok(response) => {
                        if !response.keep_alive {
                            self.reader = None;
                        }
                        check_http_response(&response)?;
                        return serde_json::from_slice(&response.body).map_err(|err| {
                            FirecrackerError::InvalidResponse(format!(
                                "failed to decode Firecracker instance info: {err}"
                            ))
                        });
                    }
                    Err(error) => {
                        self.reader = None;
                        if reused && attempt == 0 && error.is_retryable_on_reused(true) {
                            continue;
                        }
                        return Err(error.into_client_error());
                    }
                }
            }
            unreachable!("keep-alive request loop returns on attempt 0 or 1")
        }
        #[cfg(not(unix))]
        {
            let _ = (&self.socket_path, self.timeout);
            Err(FirecrackerError::Connect(io::Error::new(
                io::ErrorKind::Unsupported,
                "Firecracker Unix socket API requires Linux/Unix",
            )))
        }
    }

    fn put_json<T: Serialize>(&mut self, path: &str, value: &T) -> Result<(), FirecrackerError> {
        self.request_json("PUT", path, value)
    }

    fn patch_json<T: Serialize>(&mut self, path: &str, value: &T) -> Result<(), FirecrackerError> {
        self.request_json("PATCH", path, value)
    }

    fn request_json<T: Serialize>(
        &mut self,
        method: &str,
        path: &str,
        value: &T,
    ) -> Result<(), FirecrackerError> {
        self.request_json_with_timeout(method, path, value, self.timeout)
    }

    fn request_json_with_timeout<T: Serialize>(
        &mut self,
        method: &str,
        path: &str,
        value: &T,
        timeout: Duration,
    ) -> Result<(), FirecrackerError> {
        #[cfg(unix)]
        {
            let body = serde_json::to_vec(value).map_err(FirecrackerError::Serialize)?;
            let request = render_json_request_bytes(method, path, &body, "keep-alive");

            for attempt in 0..2_u8 {
                let reused = self.reader.is_some();
                let reader = if let Some(reader) = self.reader.as_mut() {
                    if timeout != self.timeout {
                        reader
                            .get_mut()
                            .set_read_timeout(Some(timeout))
                            .map_err(FirecrackerError::ConfigureSocket)?;
                        reader
                            .get_mut()
                            .set_write_timeout(Some(timeout))
                            .map_err(FirecrackerError::ConfigureSocket)?;
                    }
                    reader
                } else {
                    let stream = connect_unix_stream(&self.socket_path, timeout)?;
                    self.reader.insert(BufReader::new(stream))
                };

                let response_result = if let Err(error) = reader.get_mut().write_all(&request) {
                    Err(SessionAttemptError::Write(error))
                } else {
                    read_http_response(reader).map_err(SessionAttemptError::Read)
                };

                match response_result {
                    Ok(response) => {
                        if !response.keep_alive {
                            self.reader = None;
                        } else if timeout != self.timeout
                            && let Some(reader) = self.reader.as_mut()
                        {
                            let _ = reader.get_mut().set_read_timeout(Some(self.timeout));
                            let _ = reader.get_mut().set_write_timeout(Some(self.timeout));
                        }
                        return check_http_response(&response);
                    }
                    Err(error) => {
                        self.reader = None;
                        let allow_retry_after_write = method.eq_ignore_ascii_case("GET");
                        if reused
                            && attempt == 0
                            && error.is_retryable_on_reused(allow_retry_after_write)
                        {
                            continue;
                        }
                        return Err(error.into_client_error());
                    }
                }
            }

            unreachable!("keep-alive request loop returns on attempt 0 or 1")
        }
        #[cfg(not(unix))]
        {
            let _ = (
                &self.socket_path,
                self.timeout,
                method,
                path,
                value,
                timeout,
            );
            Err(FirecrackerError::Connect(io::Error::new(
                io::ErrorKind::Unsupported,
                "Firecracker Unix socket API requires Linux/Unix",
            )))
        }
    }

    fn request_empty_body(
        &mut self,
        method: &str,
        path: &str,
    ) -> Result<Vec<u8>, FirecrackerError> {
        #[cfg(unix)]
        {
            let request = render_empty_request_bytes(method, path, "keep-alive");

            for attempt in 0..2_u8 {
                let reused = self.reader.is_some();
                if self.reader.is_none() {
                    let stream = connect_unix_stream(&self.socket_path, self.timeout)?;
                    self.reader = Some(BufReader::new(stream));
                }

                let response_result = {
                    let reader = self
                        .reader
                        .as_mut()
                        .expect("session stream initialized above");
                    if let Err(error) = reader.get_mut().write_all(&request) {
                        Err(SessionAttemptError::Write(error))
                    } else {
                        read_http_response(reader).map_err(SessionAttemptError::Read)
                    }
                };

                match response_result {
                    Ok(response) => {
                        if !response.keep_alive {
                            self.reader = None;
                        }
                        check_http_response(&response)?;
                        return Ok(response.body);
                    }
                    Err(error) => {
                        self.reader = None;
                        let allow_retry_after_write = method.eq_ignore_ascii_case("GET");
                        if reused
                            && attempt == 0
                            && error.is_retryable_on_reused(allow_retry_after_write)
                        {
                            continue;
                        }
                        return Err(error.into_client_error());
                    }
                }
            }

            unreachable!("keep-alive request loop returns on attempt 0 or 1")
        }
        #[cfg(not(unix))]
        {
            let _ = (&self.socket_path, self.timeout, method, path);
            Err(FirecrackerError::Connect(io::Error::new(
                io::ErrorKind::Unsupported,
                "Firecracker Unix socket API requires Linux/Unix",
            )))
        }
    }
}

/// Firecracker VMM version metadata returned by `GET /version`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FirecrackerVersionInfo {
    pub firecracker_version: String,
}

impl FirecrackerVersionInfo {
    /// Returns the full capability matrix negotiated from this VMM version.
    #[must_use]
    pub fn capabilities(&self) -> FirecrackerCapabilities {
        FirecrackerCapabilities::from_version_str(&self.firecracker_version)
    }

    /// Returns `true` when the reported Firecracker VMM version supports
    /// `PUT /pmem/{id}` (`virtio-pmem` + DAX, introduced in Firecracker v1.12).
    #[must_use]
    pub fn supports_virtio_pmem(&self) -> bool {
        self.capabilities().virtio_pmem
    }
}

/// Pinned recommended Firecracker VMM release (kept in lockstep with `runtime-deps.toml`).
pub const RECOMMENDED_FIRECRACKER_VERSION: (u32, u32, u32) = (1, 18, 0);
/// Hard minimum supported Firecracker VMM release (kept in lockstep with `runtime-deps.toml`).
pub const MIN_SUPPORTED_FIRECRACKER_VERSION: (u32, u32, u32) = (1, 10, 0);
/// Minimum Firecracker VMM release supporting all production features (`PUT /entropy`,
/// `PUT /pmem/{id}`, `sync_snapshot_files`, and `free_page_reporting`).
pub const MIN_FULL_FEATURE_FIRECRACKER_VERSION: (u32, u32, u32) = (1, 14, 0);

/// Pinned Firecracker guest kernel version (kept in lockstep with `runtime-deps.toml`).
pub const RECOMMENDED_GUEST_KERNEL_VERSION: (u32, u32, u32) = (6, 1, 155);
/// Hard minimum supported Linux host kernel version (kept in lockstep with `runtime-deps.toml`).
pub const MIN_SUPPORTED_HOST_KERNEL_VERSION: (u32, u32, u32) = (5, 15, 0);
/// Minimum Linux host kernel version supporting `ublk_drv`, `io_uring SEND_ZC`, and
/// `UFFDIO_CONTINUE` (kept in lockstep with `runtime-deps.toml`).
pub const MIN_FULL_FEATURE_HOST_KERNEL_VERSION: (u32, u32, u32) = (6, 1, 0);
/// Recommended LTS Linux host kernel version unlocking every feature including
/// `FUSE_PASSTHROUGH` (`>= 6.9`, kept in lockstep with `runtime-deps.toml`).
pub const RECOMMENDED_HOST_KERNEL_VERSION: (u32, u32, u32) = (6, 12, 0);
/// Minimum Linux host kernel version for `FUSE_PASSTHROUGH` (`>= 6.9`).
pub const FUSE_PASSTHROUGH_HOST_KERNEL_MIN: (u32, u32, u32) = (6, 9, 0);
/// Minimum Linux host kernel version for `ublk_drv` and `io_uring SEND_ZC` (`>= 6.0`).
pub const UBLK_HOST_KERNEL_MIN: (u32, u32, u32) = (6, 0, 0);
/// Minimum Linux host kernel version for `UBLK_F_SUPPORT_ZERO_COPY` registered fixed buffers (`>= 6.14`).
pub const UBLK_ZERO_COPY_HOST_KERNEL_MIN: (u32, u32, u32) = (6, 14, 0);
/// Minimum Linux host kernel version for `UFFDIO_CONTINUE` (`>= 5.13`).
pub const UFFDIO_CONTINUE_HOST_KERNEL_MIN: (u32, u32, u32) = (5, 13, 0);

/// Extracts the first `(major, minor, patch)` semver-like version triple from a
/// CLI version string or Linux `osrelease` string (for example `"Firecracker v1.18.0"`,
/// `"1.14.0"`, `"6.8.0-151-generic"`, or `"6.12"`).
#[must_use]
pub fn parse_semver_triple(raw: &str) -> Option<(u32, u32, u32)> {
    for token in raw.split_whitespace() {
        let trimmed = token.trim_start_matches(['v', 'V']);
        let mut parts = trimmed.split('.');
        let Some(major_str) = parts.next() else {
            continue;
        };
        let Some(minor_str) = parts.next() else {
            continue;
        };
        if major_str.is_empty() || !major_str.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let minor_digits: String = minor_str.chars().take_while(char::is_ascii_digit).collect();
        if minor_digits.is_empty() {
            continue;
        }
        let patch_digits: String = parts
            .next()
            .map_or_default(|p| p.chars().take_while(char::is_ascii_digit).collect());
        let Ok(major) = major_str.parse::<u32>() else {
            continue;
        };
        let Ok(minor) = minor_digits.parse::<u32>() else {
            continue;
        };
        let patch = if patch_digits.is_empty() {
            0
        } else {
            patch_digits.parse::<u32>().unwrap_or(0)
        };
        return Some((major, minor, patch));
    }
    None
}

/// Unified Firecracker VMM capability matrix derived from a single version probe.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct FirecrackerCapabilities {
    /// Parsed `(major, minor, patch)` version when reported by the binary.
    pub version: Option<(u32, u32, u32)>,
    /// True iff `version >= MIN_SUPPORTED_FIRECRACKER_VERSION` (`1.10.0`).
    pub meets_min_supported: bool,
    /// True iff `version >= MIN_FULL_FEATURE_FIRECRACKER_VERSION` (`1.14.0`).
    pub meets_full_feature: bool,
    /// `PUT /entropy` (`virtio-rng`, Firecracker `>= 1.4`).
    pub entropy_device: bool,
    /// ACPI `VMGENID` snapshot fork entropy notification (Firecracker `>= 1.10`).
    pub vmgenid: bool,
    /// `PUT /pmem/{id}` (`virtio-pmem` + DAX, Firecracker `>= 1.12`).
    pub virtio_pmem: bool,
    /// `PUT /snapshot/create` `sync_snapshot_files` field (Firecracker `>= 1.12`).
    pub sync_snapshot_files: bool,
    /// `PUT /balloon` `free_page_reporting` field (Firecracker `>= 1.14`).
    pub free_page_reporting: bool,
}

impl FirecrackerCapabilities {
    /// Derives the Firecracker capability matrix from a parsed `(major, minor, patch)` version.
    #[must_use]
    pub const fn from_version(version: (u32, u32, u32)) -> Self {
        let (major, minor, _patch) = version;
        Self {
            version: Some(version),
            meets_min_supported: version_at_least(version, MIN_SUPPORTED_FIRECRACKER_VERSION),
            meets_full_feature: version_at_least(version, MIN_FULL_FEATURE_FIRECRACKER_VERSION),
            entropy_device: major > 1 || (major == 1 && minor >= 4),
            vmgenid: major > 1 || (major == 1 && minor >= 10),
            virtio_pmem: major > 1 || (major == 1 && minor >= 12),
            sync_snapshot_files: major > 1 || (major == 1 && minor >= 12),
            free_page_reporting: major > 1 || (major == 1 && minor >= 14),
        }
    }

    /// Parses a Firecracker version string (such as `"Firecracker v1.18.0\n..."` or `"1.11.0"`)
    /// into a [`FirecrackerCapabilities`] matrix.
    ///
    /// When no semver token is present (for example a custom wrapper binary), `version` is `None`
    /// and all version-gated optional features fail closed (`false`).
    #[must_use]
    pub fn from_version_str(raw: &str) -> Self {
        let first_line = raw.lines().next().unwrap_or(raw);
        parse_semver_triple(first_line).map_or_else(Self::default, Self::from_version)
    }

    /// Formats the parsed version as `"vX.Y.Z"` or `"unknown"`.
    #[must_use]
    pub fn version_label(&self) -> String {
        self.version.map_or_else(
            || "unknown".to_owned(),
            |(maj, min, pat)| format!("v{maj}.{min}.{pat}"),
        )
    }
}

/// Host Linux kernel version and feature compliance snapshot derived from `/proc/sys/kernel/osrelease`.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct HostKernelCapabilities {
    /// Parsed `(major, minor, patch)` kernel version on Linux, or `None` on non-Linux hosts.
    pub version: Option<(u32, u32, u32)>,
    /// True iff `version >= MIN_SUPPORTED_HOST_KERNEL_VERSION` (`5.15.0`).
    pub meets_min_supported: bool,
    /// True iff `version >= MIN_FULL_FEATURE_HOST_KERNEL_VERSION` (`6.1.0`).
    pub meets_full_feature: bool,
    /// True iff `version >= RECOMMENDED_HOST_KERNEL_VERSION` (`6.12.0`).
    pub meets_recommended: bool,
    /// True iff `version >= 5.13.0` (`UFFDIO_CONTINUE` shared lazy memory).
    pub supports_uffdio_continue: bool,
    /// True iff `version >= 6.0.0` (`ublk_drv` zero-copy `CoW` rootfs & `io_uring SEND_ZC`).
    pub supports_ublk_and_send_zc: bool,
    /// True iff `version >= 6.14.0` (`UBLK_F_SUPPORT_ZERO_COPY` registered fixed `io_uring` buffers).
    #[serde(default)]
    pub supports_ublk_zero_copy: bool,
    /// True iff `version >= 6.9.0` (`FUSE_PASSTHROUGH` cached zero-copy reads).
    pub supports_fuse_passthrough: bool,
}

impl HostKernelCapabilities {
    /// Derives host kernel capabilities from a parsed `(major, minor, patch)` version.
    #[must_use]
    pub const fn from_version(version: (u32, u32, u32)) -> Self {
        Self {
            version: Some(version),
            meets_min_supported: version_at_least(version, MIN_SUPPORTED_HOST_KERNEL_VERSION),
            meets_full_feature: version_at_least(version, MIN_FULL_FEATURE_HOST_KERNEL_VERSION),
            meets_recommended: version_at_least(version, RECOMMENDED_HOST_KERNEL_VERSION),
            supports_uffdio_continue: version_at_least(version, UFFDIO_CONTINUE_HOST_KERNEL_MIN),
            supports_ublk_and_send_zc: version_at_least(version, UBLK_HOST_KERNEL_MIN),
            supports_ublk_zero_copy: version_at_least(version, UBLK_ZERO_COPY_HOST_KERNEL_MIN),
            supports_fuse_passthrough: version_at_least(version, FUSE_PASSTHROUGH_HOST_KERNEL_MIN),
        }
    }

    /// Parses a Linux `osrelease` string (such as `"6.8.0-151-generic"` or `"6.12.9-lts"`).
    #[must_use]
    pub fn from_osrelease(raw: &str) -> Self {
        parse_semver_triple(raw).map_or_else(Self::default, Self::from_version)
    }

    /// Probes the current host Linux kernel from `/proc/sys/kernel/osrelease`.
    #[must_use]
    pub fn probe_current() -> Self {
        #[cfg(target_os = "linux")]
        {
            std::fs::read_to_string("/proc/sys/kernel/osrelease")
                .map_or_default(|s| Self::from_osrelease(&s))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self::default()
        }
    }

    /// Formats the parsed version as `"X.Y.Z"` or `"unknown"`.
    #[must_use]
    pub fn version_label(&self) -> String {
        self.version.map_or_else(
            || "unknown".to_owned(),
            |(maj, min, pat)| format!("{maj}.{min}.{pat}"),
        )
    }
}

const fn version_at_least(actual: (u32, u32, u32), required: (u32, u32, u32)) -> bool {
    if actual.0 != required.0 {
        return actual.0 > required.0;
    }
    if actual.1 != required.1 {
        return actual.1 > required.1;
    }
    actual.2 >= required.2
}

/// Parses a Firecracker version string (e.g. `"1.14.0"` or `"Firecracker v1.18.0"`)
/// and returns `Some(true)` if `virtio-balloon` `free_page_reporting` is supported
/// (`>= v1.14`, added in Firecracker PR #5491), `Some(false)` if older, or `None`
/// when no semver token is present.
#[must_use]
pub fn parse_firecracker_version_free_page_reporting(raw: &str) -> Option<bool> {
    let caps = FirecrackerCapabilities::from_version_str(raw);
    caps.version.map(|_| caps.free_page_reporting)
}

/// Parses a Firecracker version string (e.g., `"1.18.0"`, `"v1.12.1"`, or
/// `"Firecracker v1.18.0"`) and returns `true` iff `(major, minor) >= (1, 12)`.
#[must_use]
pub fn firecracker_version_supports_pmem(raw: &str) -> bool {
    FirecrackerCapabilities::from_version_str(raw).virtio_pmem
}

/// Parses a Firecracker version string and returns `Some(true)` if `PUT /snapshot/create`
/// accepts `sync_snapshot_files` (`>= v1.12`), `Some(false)` if older (`v1.11.x`), or
/// `None` when no semver token is present.
#[must_use]
pub fn parse_firecracker_version_sync_snapshot_files(raw: &str) -> Option<bool> {
    let caps = FirecrackerCapabilities::from_version_str(raw);
    caps.version.map(|_| caps.sync_snapshot_files)
}

/// Portable Firecracker static CPU template used to pin CPUID/MSR features
/// across heterogeneous worker generations (ADR-012).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum CpuTemplate {
    C3,
    T2,
    T2S,
    T2CL,
    T2A,
    V1N1,
    None,
}

impl CpuTemplate {
    /// Parses a case-insensitive Firecracker CPU template name.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "C3" => Some(Self::C3),
            "T2" => Some(Self::T2),
            "T2S" => Some(Self::T2S),
            "T2CL" => Some(Self::T2CL),
            "T2A" => Some(Self::T2A),
            "V1N1" => Some(Self::V1N1),
            "NONE" => Some(Self::None),
            _ => None,
        }
    }

    /// Returns the canonical Firecracker API string for this CPU template.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::C3 => "C3",
            Self::T2 => "T2",
            Self::T2S => "T2S",
            Self::T2CL => "T2CL",
            Self::T2A => "T2A",
            Self::V1N1 => "V1N1",
            Self::None => "None",
        }
    }
}

/// Live Firecracker instance metadata returned by `GET /`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstanceInfo {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub vmm_version: String,
    #[serde(default)]
    pub app_name: String,
}

/// Firecracker boot source configuration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct BootSource {
    pub kernel_image_path: String,
    pub boot_args: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initrd_path: Option<String>,
}

/// Firecracker `virtio-blk` host I/O engine (`PUT /drives/{drive_id}`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum DriveIoEngine {
    /// Synchronous blocking `pread`/`pwrite` backend (universal Linux compatibility).
    Sync,
    /// Asynchronous Linux `io_uring` backend (higher 4K random IOPS for CI/build workloads;
    /// requires host Linux >= 5.10.51 with `io_uring` enabled).
    Async,
}

/// Firecracker `virtio-blk` host cache flushing strategy (`PUT /drives/{drive_id}`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum DriveCacheType {
    /// Honors guest `VIRTIO_BLK_T_FLUSH` barriers via host `fsync` (safe default for durable disks).
    Writeback,
    /// Ignores guest flush requests for maximum ephemeral scratch/CI throughput.
    Unsafe,
}

/// Firecracker guest memory backing page size (`PUT /machine-config`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum HugePagesConfig {
    /// Standard 4 KiB pages (required for fine-grained 4 KiB UFFD lazy restore & ballooning).
    #[serde(rename = "None")]
    None,
    /// 2 MiB `hugetlbfs` pages (reduces EPT TLB misses for compiler/CI workloads).
    #[serde(rename = "2M")]
    Hugetlbfs2M,
}

/// Firecracker `virtio-pmem` device configuration (`PUT /pmem/{id}`, >= v1.12).
///
/// Maps a 2 MiB-aligned host file directly into the guest physical address space
/// so read-only WORM volumes (`ext4 -o ro,dax=always`) or per-TrustDomain
/// `mabox-vfs` read-only Chunk Slabs bypass guest page-cache duplication.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PmemDevice {
    pub id: String,
    pub path_on_host: String,
    pub root_device: bool,
    pub read_only: bool,
}

/// Firecracker block drive configuration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Drive {
    pub drive_id: String,
    pub path_on_host: String,
    pub is_root_device: bool,
    pub is_read_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_type: Option<DriveCacheType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub io_engine: Option<DriveIoEngine>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_limiter: Option<RateLimiter>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_template: Option<CpuTemplate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub huge_pages: Option<HugePagesConfig>,
}

/// Firecracker token-bucket rate limiter settings (bandwidth in bytes/refill or ops/refill).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TokenBucket {
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub one_time_burst: Option<u64>,
    pub refill_time: u64,
}

/// Optional Firecracker device rate limiter applied to `virtio-blk` drives or
/// `virtio-net` RX/TX queues.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RateLimiter {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bandwidth: Option<TokenBucket>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ops: Option<TokenBucket>,
}

impl RateLimiter {
    /// Builds a per-second token-bucket rate limiter from optional MiB/s bandwidth
    /// and IOPS caps. Returns `None` when both limits are unset or zero.
    #[must_use]
    pub fn from_disk_limits(bandwidth_mib_s: Option<u32>, iops_limit: Option<u32>) -> Option<Self> {
        let bandwidth = bandwidth_mib_s.filter(|&v| v > 0).map(|mib_s| TokenBucket {
            size: u64::from(mib_s).saturating_mul(1024 * 1024),
            one_time_burst: None,
            refill_time: 1000,
        });
        let ops = iops_limit.filter(|&v| v > 0).map(|iops| TokenBucket {
            size: u64::from(iops),
            one_time_burst: None,
            refill_time: 1000,
        });
        if bandwidth.is_none() && ops.is_none() {
            None
        } else {
            Some(Self { bandwidth, ops })
        }
    }
}

/// Firecracker `virtio-net` interface configuration (`PUT /network-interfaces/{iface_id}`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NetworkInterface {
    pub iface_id: String,
    pub host_dev_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guest_mac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rx_rate_limiter: Option<RateLimiter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_rate_limiter: Option<RateLimiter>,
}

/// Firecracker guest vsock configuration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Vsock {
    pub vsock_id: String,
    pub guest_cid: u32,
    pub uds_path: String,
}

/// Firecracker guest `virtio-rng` entropy device configuration (`PUT /entropy`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct EntropyDevice {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_limiter: Option<RateLimiter>,
}

/// Firecracker virtio-balloon device configuration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct BalloonConfig {
    pub amount_mib: u32,
    pub deflate_on_oom: bool,
    pub stats_polling_interval_s: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub free_page_reporting: Option<bool>,
}

/// Runtime target size update for a Firecracker virtio-balloon device.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct BalloonUpdate {
    pub amount_mib: u32,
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

/// Network device override supplied to `PUT /snapshot/load` so restored or
/// forked microVMs bind to a freshly provisioned host TAP device instead of
/// colliding with the source snapshot's original TAP interface.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NetworkOverride {
    pub iface_id: String,
    pub host_dev_name: String,
}

/// Supported Firecracker snapshot memory backend.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum MemoryBackendType {
    #[serde(rename = "File")]
    File,
    #[serde(rename = "Uffd")]
    Uffd,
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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub network_overrides: Vec<NetworkOverride>,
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

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
struct HttpResponse {
    status: u16,
    body: Vec<u8>,
    keep_alive: bool,
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
enum BodyFraming {
    Bodyless,
    Chunked,
    ContentLength(usize),
    ReadToEof,
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
struct ParsedHeaders {
    status: u16,
    framing: BodyFraming,
    keep_alive: bool,
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
enum HttpReadError {
    BeforeHeaders(io::Error),
    AfterHeaders(io::Error),
    InvalidResponse(String),
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
impl HttpReadError {
    fn into_client_error(self) -> FirecrackerError {
        match self {
            Self::BeforeHeaders(error) | Self::AfterHeaders(error) => FirecrackerError::Read(error),
            Self::InvalidResponse(message) => FirecrackerError::InvalidResponse(message),
        }
    }
}

#[cfg(unix)]
enum SessionAttemptError {
    Write(io::Error),
    Read(HttpReadError),
}

#[cfg(unix)]
impl SessionAttemptError {
    fn is_retryable_on_reused(&self, allow_retry_after_write: bool) -> bool {
        match self {
            Self::Write(error) => matches!(
                error.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::NotConnected
            ),
            Self::Read(HttpReadError::BeforeHeaders(error)) if allow_retry_after_write => matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
            ),
            Self::Read(
                HttpReadError::BeforeHeaders(_)
                | HttpReadError::AfterHeaders(_)
                | HttpReadError::InvalidResponse(_),
            ) => false,
        }
    }

    fn into_client_error(self) -> FirecrackerError {
        match self {
            Self::Write(error) => FirecrackerError::Write(error),
            Self::Read(error) => error.into_client_error(),
        }
    }
}

fn validate_path_segment(field: &str, value: &str) -> Result<(), FirecrackerError> {
    if value.is_empty()
        || value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '/' | '?' | '#'))
    {
        return Err(FirecrackerError::Write(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid Firecracker {field}: must be non-empty without whitespace, control characters, or URI delimiters"
            ),
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn connect_unix_stream(
    socket_path: &Path,
    timeout: Duration,
) -> Result<UnixStream, FirecrackerError> {
    let stream = UnixStream::connect(socket_path).map_err(FirecrackerError::Connect)?;
    configure_unix_stream(&stream, timeout)?;
    Ok(stream)
}

#[cfg(unix)]
fn configure_unix_stream(stream: &UnixStream, timeout: Duration) -> Result<(), FirecrackerError> {
    stream
        .set_read_timeout(Some(timeout))
        .map_err(FirecrackerError::ConfigureSocket)?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(FirecrackerError::ConfigureSocket)?;
    Ok(())
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
fn render_empty_request_bytes(method: &str, path: &str, connection: &str) -> Vec<u8> {
    let mut request = Vec::with_capacity(96 + path.len());
    let _ = write!(
        request,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nConnection: {connection}\r\n\r\n",
    );
    request
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
fn render_get_request_bytes(path: &str, connection: &str) -> Vec<u8> {
    render_empty_request_bytes("GET", path, connection)
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
fn render_json_request_bytes(method: &str, path: &str, body: &[u8], connection: &str) -> Vec<u8> {
    let mut request = Vec::with_capacity(160 + path.len() + body.len());
    let _ = write!(
        request,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {connection}\r\n\r\n",
        body.len(),
    );
    request.extend_from_slice(body);
    request
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
fn read_http_response<R: BufRead>(reader: &mut R) -> Result<HttpResponse, HttpReadError> {
    let headers = read_http_headers(reader)?;
    let body = match headers.framing {
        BodyFraming::Bodyless => Vec::new(),
        BodyFraming::Chunked => read_chunked_body(reader).map_err(HttpReadError::AfterHeaders)?,
        BodyFraming::ContentLength(length) => {
            if length > MAX_RESPONSE_BODY_BYTES {
                return Err(HttpReadError::InvalidResponse(
                    "response body exceeds limit".to_owned(),
                ));
            }
            let mut body = vec![0_u8; length];
            reader
                .read_exact(&mut body)
                .map_err(HttpReadError::AfterHeaders)?;
            body
        }
        BodyFraming::ReadToEof => {
            let mut body = Vec::new();
            let limit =
                u64::try_from(MAX_RESPONSE_BODY_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
            reader
                .by_ref()
                .take(limit)
                .read_to_end(&mut body)
                .map_err(HttpReadError::AfterHeaders)?;
            if body.len() > MAX_RESPONSE_BODY_BYTES {
                return Err(HttpReadError::InvalidResponse(
                    "response body exceeds limit".to_owned(),
                ));
            }
            body
        }
    };

    Ok(HttpResponse {
        status: headers.status,
        body,
        keep_alive: headers.keep_alive,
    })
}

fn read_http_headers<R: BufRead>(reader: &mut R) -> Result<ParsedHeaders, HttpReadError> {
    let mut line = Vec::with_capacity(128);
    let mut interim_count = 0_usize;
    loop {
        let parsed = read_single_http_headers(reader, &mut line, interim_count > 0)?;
        if (100..200).contains(&parsed.status) && parsed.status != 101 {
            interim_count += 1;
            if interim_count > MAX_INTERIM_RESPONSES {
                return Err(HttpReadError::InvalidResponse(
                    "too many HTTP 1xx interim responses".to_owned(),
                ));
            }
            continue;
        }
        return Ok(parsed);
    }
}

#[allow(clippy::too_many_lines)]
fn read_single_http_headers<R: BufRead>(
    reader: &mut R,
    line: &mut Vec<u8>,
    after_interim: bool,
) -> Result<ParsedHeaders, HttpReadError> {
    let status_bytes = match read_status_line(reader, line) {
        Ok(bytes) => bytes,
        Err(HttpReadError::BeforeHeaders(error)) if after_interim => {
            return Err(HttpReadError::AfterHeaders(error));
        }
        Err(error) => return Err(error),
    };
    let status_str = std::str::from_utf8(line)
        .map_err(|_| HttpReadError::InvalidResponse("non-UTF-8 HTTP status line".to_owned()))?;
    let mut parts = status_str.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| HttpReadError::InvalidResponse("missing HTTP version".to_owned()))?;
    if !version.starts_with("HTTP/1.") {
        return Err(HttpReadError::InvalidResponse(format!(
            "unsupported HTTP version: {version}"
        )));
    }
    let is_http_1_0 = version == "HTTP/1.0";
    let status = parts
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| HttpReadError::InvalidResponse("missing HTTP status".to_owned()))?;

    let mut total_header_bytes = status_bytes;
    let mut content_length = None;
    let mut chunked = false;
    let mut connection_close = false;
    let mut connection_keep_alive = false;

    loop {
        let bytes = read_http_line(reader, line, MAX_HEADER_LINE_BYTES)
            .map_err(HttpReadError::AfterHeaders)?;
        if bytes == 0 {
            return Err(HttpReadError::InvalidResponse(
                "missing HTTP header separator".to_owned(),
            ));
        }
        total_header_bytes = total_header_bytes.saturating_add(bytes);
        if total_header_bytes > MAX_HEADER_BYTES {
            return Err(HttpReadError::InvalidResponse(
                "HTTP headers exceed limit".to_owned(),
            ));
        }
        if line.is_empty() {
            break;
        }
        let header_line = std::str::from_utf8(line)
            .map_err(|_| HttpReadError::InvalidResponse("non-UTF-8 HTTP header".to_owned()))?;
        let Some((name, value)) = header_line.split_once(':') else {
            return Err(HttpReadError::InvalidResponse(
                "malformed HTTP header line".to_owned(),
            ));
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            let parsed = value.parse::<usize>().map_err(|_| {
                HttpReadError::InvalidResponse("invalid Content-Length header".to_owned())
            })?;
            if let Some(existing) = content_length
                && existing != parsed
            {
                return Err(HttpReadError::InvalidResponse(
                    "conflicting Content-Length headers".to_owned(),
                ));
            }
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if header_contains_token(value, "chunked") {
                chunked = true;
            }
        } else if name.eq_ignore_ascii_case("connection") {
            if header_contains_token(value, "close") {
                connection_close = true;
            }
            if header_contains_token(value, "keep-alive") {
                connection_keep_alive = true;
            }
        }
    }

    let bodyless = (100..200).contains(&status) || status == 204 || status == 304;
    let framing = if bodyless {
        BodyFraming::Bodyless
    } else if chunked {
        BodyFraming::Chunked
    } else if let Some(length) = content_length {
        BodyFraming::ContentLength(length)
    } else {
        BodyFraming::ReadToEof
    };
    let keep_alive = !matches!(framing, BodyFraming::ReadToEof)
        && !connection_close
        && (!is_http_1_0 || connection_keep_alive);

    Ok(ParsedHeaders {
        status,
        framing,
        keep_alive,
    })
}

fn read_status_line<R: BufRead>(reader: &mut R, buf: &mut Vec<u8>) -> Result<usize, HttpReadError> {
    buf.clear();
    let limit = u64::try_from(MAX_HEADER_LINE_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
    let read = match reader.by_ref().take(limit).read_until(b'\n', buf) {
        Ok(read) => read,
        Err(error) if buf.is_empty() => return Err(HttpReadError::BeforeHeaders(error)),
        Err(error) => return Err(HttpReadError::AfterHeaders(error)),
    };
    if read == 0 {
        return Err(HttpReadError::BeforeHeaders(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "peer closed connection before response headers",
        )));
    }
    if buf.last() != Some(&b'\n') {
        if buf.len() > MAX_HEADER_LINE_BYTES {
            return Err(HttpReadError::InvalidResponse(
                "HTTP status line exceeds limit".to_owned(),
            ));
        }
        return Err(HttpReadError::InvalidResponse(
            "missing HTTP header separator".to_owned(),
        ));
    }
    buf.pop();
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(read)
}

fn read_http_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_len: usize,
) -> io::Result<usize> {
    buf.clear();
    let limit = u64::try_from(max_len.saturating_add(1)).unwrap_or(u64::MAX);
    let read = reader.by_ref().take(limit).read_until(b'\n', buf)?;
    if read == 0 {
        return Ok(0);
    }
    if buf.last() != Some(&b'\n') {
        if buf.len() > max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP line exceeds limit",
            ));
        }
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "unexpected EOF while reading HTTP line",
        ));
    }
    buf.pop();
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(read)
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    let mut line = Vec::with_capacity(64);
    loop {
        let bytes = read_http_line(reader, &mut line, MAX_HEADER_LINE_BYTES)?;
        if bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF reading chunk size",
            ));
        }
        let line_str = std::str::from_utf8(&line)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk header"))?;
        let size_hex = line_str.split(';').next().unwrap_or_default().trim();
        if size_hex.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing chunk size",
            ));
        }
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        if chunk_size == 0 {
            let mut trailer_bytes = 0_usize;
            loop {
                let read = read_http_line(reader, &mut line, MAX_HEADER_LINE_BYTES)?;
                if read == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF reading chunk trailers",
                    ));
                }
                if line.is_empty() {
                    return Ok(body);
                }
                trailer_bytes = trailer_bytes.saturating_add(read);
                if trailer_bytes > MAX_HEADER_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "chunked response trailers exceed limit",
                    ));
                }
            }
        }
        if body.len().saturating_add(chunk_size) > MAX_RESPONSE_BODY_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunked response body exceeds limit",
            ));
        }
        let start = body.len();
        body.resize(start + chunk_size, 0);
        reader.read_exact(&mut body[start..])?;
        let mut crlf = [0_u8; 2];
        reader.read_exact(&mut crlf)?;
        if &crlf != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing CRLF after chunk payload",
            ));
        }
    }
}

fn header_contains_token(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case(token))
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
fn check_http_response(response: &HttpResponse) -> Result<(), FirecrackerError> {
    if (200..300).contains(&response.status) {
        Ok(())
    } else {
        Err(FirecrackerError::Api {
            status: response.status,
            body: String::from_utf8_lossy(&response.body).trim().to_owned(),
        })
    }
}

#[cfg(test)]
fn render_json_request(method: &str, path: &str, body: &[u8]) -> String {
    String::from_utf8_lossy(&render_json_request_bytes(method, path, body, "close")).into_owned()
}

#[cfg(test)]
fn parse_response(response: &[u8]) -> Result<(), FirecrackerError> {
    let mut reader = BufReader::new(io::Cursor::new(response));
    let parsed = read_http_response(&mut reader).map_err(HttpReadError::into_client_error)?;
    check_http_response(&parsed)
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::io::{BufRead, BufReader, Read, Write};
    #[cfg(unix)]
    use std::os::unix::net::{UnixListener, UnixStream};
    #[cfg(unix)]
    use std::sync::Arc;
    #[cfg(unix)]
    use std::sync::atomic::{AtomicUsize, Ordering};
    #[cfg(unix)]
    use std::sync::mpsc;
    #[cfg(unix)]
    use std::thread;
    #[cfg(unix)]
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::{
        BalloonConfig, BalloonUpdate, Drive, DriveCacheType, DriveIoEngine, FirecrackerError,
        HugePagesConfig, MachineConfig, MemoryBackend, MemoryBackendType, NetworkOverride,
        RateLimiter, SnapshotLoad, VsockOverride, parse_response, render_json_request,
    };
    #[cfg(unix)]
    use super::{BootSource, FirecrackerClient, NetworkInterface, TokenBucket, Vsock};

    #[cfg(unix)]
    fn read_test_http_request(reader: &mut BufReader<UnixStream>) -> Option<(String, Vec<u8>)> {
        let mut request_line = String::new();
        if reader
            .read_line(&mut request_line)
            .expect("request line should read")
            == 0
        {
            return None;
        }
        let mut content_length = 0_usize;
        let mut saw_keep_alive = false;
        loop {
            let mut header = String::new();
            let bytes = reader
                .read_line(&mut header)
                .expect("header line should read");
            assert!(bytes > 0, "unexpected EOF in request headers");
            if header == "\r\n" || header == "\n" {
                break;
            }
            if let Some((name, value)) = header.split_once(':') {
                if name.trim().eq_ignore_ascii_case("content-length") {
                    content_length = value
                        .trim()
                        .parse()
                        .expect("content-length should be numeric");
                } else if name.trim().eq_ignore_ascii_case("connection")
                    && value.trim().eq_ignore_ascii_case("keep-alive")
                {
                    saw_keep_alive = true;
                }
            }
        }
        assert!(
            saw_keep_alive,
            "session must request Connection: keep-alive"
        );
        let mut body = vec![0_u8; content_length];
        reader
            .read_exact(&mut body)
            .expect("request body should read");
        Some((request_line, body))
    }

    #[cfg(unix)]
    fn unique_socket_path(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos();
        // macOS limits sockaddr_un.sun_path to 104 bytes while $TMPDIR under
        // /var/folders/... can already consume 50+ bytes; prefer /tmp when
        // temp_dir() would risk exceeding SUN_LEN.
        let base = {
            let tmp = std::env::temp_dir();
            if tmp.as_os_str().len() > 32 && std::path::Path::new("/tmp").is_dir() {
                std::path::PathBuf::from("/tmp")
            } else {
                tmp
            }
        };
        base.join(format!(
            "mabox-fc-{label}-{}-{}.sock",
            std::process::id(),
            nanos % 1_000_000
        ))
    }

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

    #[cfg(unix)]
    #[test]
    fn session_reuses_keep_alive_connection_across_requests() {
        let socket_path = unique_socket_path("ka");
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("socket should bind");
        let accept_count = Arc::new(AtomicUsize::new(0));
        let request_count = Arc::new(AtomicUsize::new(0));
        let server_accepts = Arc::clone(&accept_count);
        let server_requests = Arc::clone(&request_count);

        let server = thread::spawn(move || {
            while server_requests.load(Ordering::SeqCst) < 5 {
                let (stream, _) = listener.accept().expect("client should connect");
                server_accepts.fetch_add(1, Ordering::SeqCst);
                let mut reader = BufReader::new(stream);
                while let Some((request_line, _)) = read_test_http_request(&mut reader) {
                    let seq = server_requests.fetch_add(1, Ordering::SeqCst) + 1;
                    let response: &[u8] = if seq == 2 {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\n{}"
                    } else if seq == 3 {
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n2\r\n{}\r\n0\r\n\r\n"
                    } else {
                        assert!(request_line.starts_with("PUT "));
                        b"HTTP/1.1 204 No Content\r\n\r\n"
                    };
                    reader
                        .get_mut()
                        .write_all(response)
                        .expect("response should write");
                    if seq >= 5 {
                        break;
                    }
                }
            }
        });

        let client = FirecrackerClient::new(&socket_path).with_timeout(Duration::from_secs(2));
        let mut session = client.session();
        session
            .put_boot_source(&BootSource {
                kernel_image_path: "/vmlinux".to_owned(),
                boot_args: "console=ttyS0".to_owned(),
                initrd_path: None,
            })
            .expect("boot source should succeed");
        session
            .put_drive(&Drive {
                drive_id: "rootfs".to_owned(),
                path_on_host: "/rootfs.ext4".to_owned(),
                is_root_device: true,
                is_read_only: false,
                cache_type: None,
                io_engine: None,
                rate_limiter: None,
            })
            .expect("drive should succeed");
        session
            .put_machine_config(&MachineConfig {
                vcpu_count: 1,
                mem_size_mib: 256,
                smt: Some(false),
                track_dirty_pages: Some(true),
                cpu_template: None,
                huge_pages: None,
            })
            .expect("machine config should succeed");
        session
            .put_vsock(&Vsock {
                vsock_id: "vsock0".to_owned(),
                guest_cid: 3,
                uds_path: "/tmp/guest.vsock".to_owned(),
            })
            .expect("vsock should succeed");
        session.start().expect("start should succeed");

        drop(session);
        server.join().expect("server should exit");
        let _ = std::fs::remove_file(&socket_path);

        assert_eq!(request_count.load(Ordering::SeqCst), 5);
        assert_eq!(accept_count.load(Ordering::SeqCst), 1);
    }

    #[cfg(unix)]
    #[test]
    fn session_and_client_put_entropy_send_exact_rest_payload() {
        let socket_path = unique_socket_path("ent");
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("socket should bind");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("server accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
            let req1 = read_test_http_request(&mut reader).expect("read default entropy");
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .expect("write 204");
            let req2 = read_test_http_request(&mut reader).expect("read rate-limited entropy");
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .expect("write 204");
            (req1, req2)
        });

        let mut session = crate::FirecrackerSession::new(&socket_path);
        session
            .put_entropy(&crate::EntropyDevice::default())
            .expect("session default put_entropy should succeed");
        session
            .put_entropy(&crate::EntropyDevice {
                rate_limiter: Some(crate::RateLimiter {
                    bandwidth: Some(crate::TokenBucket {
                        size: 4096,
                        one_time_burst: None,
                        refill_time: 100,
                    }),
                    ops: None,
                }),
            })
            .expect("session rate-limited put_entropy should succeed");

        let ((req1_line, body1), (req2_line, body2)) = server.join().expect("server should join");
        let _ = std::fs::remove_file(&socket_path);
        assert!(req1_line.starts_with("PUT /entropy HTTP/1.1"));
        assert_eq!(body1.as_slice(), b"{}");
        assert!(req2_line.starts_with("PUT /entropy HTTP/1.1"));
        let val2: serde_json::Value = serde_json::from_slice(&body2).expect("valid json");
        assert_eq!(val2["rate_limiter"]["bandwidth"]["size"], 4096);
    }

    #[cfg(unix)]
    #[test]
    fn session_reconnects_after_peer_closes_idle_connection() {
        let socket_path = unique_socket_path("rc");
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("socket should bind");
        let accept_count = Arc::new(AtomicUsize::new(0));
        let server_accepts = Arc::clone(&accept_count);
        let (closed_tx, closed_rx) = mpsc::sync_channel(1);

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("first connect should arrive");
            server_accepts.fetch_add(1, Ordering::SeqCst);
            let mut reader = BufReader::new(stream);
            let first = read_test_http_request(&mut reader).expect("first request");
            assert!(first.0.starts_with("PUT /boot-source "));
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
                .expect("first response should write");
            drop(reader);
            closed_tx.send(()).expect("signal close");

            let (stream, _) = listener.accept().expect("second connect should arrive");
            server_accepts.fetch_add(1, Ordering::SeqCst);
            let mut reader = BufReader::new(stream);
            let second = read_test_http_request(&mut reader).expect("second request");
            assert!(second.0.starts_with("PUT /actions "));
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .expect("second response should write");
        });

        let client = FirecrackerClient::new(&socket_path).with_timeout(Duration::from_secs(2));
        let mut session = client.session();
        session
            .put_boot_source(&BootSource {
                kernel_image_path: "/vmlinux".to_owned(),
                boot_args: "console=ttyS0".to_owned(),
                initrd_path: None,
            })
            .expect("first request should succeed");
        closed_rx.recv().expect("peer close notification");
        session
            .start()
            .expect("session should transparently reconnect after peer close");

        drop(session);
        server.join().expect("server should exit");
        let _ = std::fs::remove_file(&socket_path);

        assert_eq!(accept_count.load(Ordering::SeqCst), 2);
    }

    #[cfg(unix)]
    #[test]
    fn session_respects_connection_close_and_decodes_chunked_error() {
        let socket_path = unique_socket_path("cc");
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("socket should bind");
        let accept_count = Arc::new(AtomicUsize::new(0));
        let server_accepts = Arc::clone(&accept_count);

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("first connect should arrive");
            server_accepts.fetch_add(1, Ordering::SeqCst);
            let mut reader = BufReader::new(stream);
            let _ = read_test_http_request(&mut reader).expect("first request");
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .expect("first response should write");
            drop(reader);

            let (stream, _) = listener.accept().expect("second connect should arrive");
            server_accepts.fetch_add(1, Ordering::SeqCst);
            let mut reader = BufReader::new(stream);
            let _ = read_test_http_request(&mut reader).expect("second request");
            reader
                .get_mut()
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nTransfer-Encoding: chunked\r\n\r\n7\r\ninvalid\r\n6\r\n drive\r\n0\r\n\r\n",
                )
                .expect("chunked error response should write");
        });

        let client = FirecrackerClient::new(&socket_path).with_timeout(Duration::from_secs(2));
        let mut session = client.session();
        session.pause().expect("first request should succeed");
        let error = session.resume().expect_err("second request should fail");
        assert!(matches!(
            error,
            FirecrackerError::Api { status: 400, body } if body == "invalid drive"
        ));

        drop(session);
        server.join().expect("server should exit");
        let _ = std::fs::remove_file(&socket_path);

        assert_eq!(accept_count.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn serializes_balloon_config_and_update() {
        let without_fpr = BalloonConfig {
            amount_mib: 64,
            deflate_on_oom: true,
            stats_polling_interval_s: 5,
            free_page_reporting: None,
        };
        let encoded = serde_json::to_value(&without_fpr).expect("balloon config should serialize");
        assert_eq!(
            encoded,
            serde_json::json!({
                "amount_mib": 64,
                "deflate_on_oom": true,
                "stats_polling_interval_s": 5
            })
        );
        assert!(encoded.get("free_page_reporting").is_none());

        let with_fpr = BalloonConfig {
            amount_mib: 0,
            deflate_on_oom: true,
            stats_polling_interval_s: 0,
            free_page_reporting: Some(true),
        };
        assert_eq!(
            serde_json::to_value(&with_fpr).expect("balloon config with fpr should serialize"),
            serde_json::json!({
                "amount_mib": 0,
                "deflate_on_oom": true,
                "stats_polling_interval_s": 0,
                "free_page_reporting": true
            })
        );

        let update = BalloonUpdate { amount_mib: 128 };
        assert_eq!(
            serde_json::to_value(&update).expect("balloon update should serialize"),
            serde_json::json!({ "amount_mib": 128 })
        );
    }

    #[cfg(unix)]
    #[test]
    fn client_and_session_send_put_and_patch_balloon_over_uds() {
        let socket_path = unique_socket_path("balloon");
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("socket should bind");
        let (tx, rx) = mpsc::channel();

        let server = thread::spawn(move || {
            // 1) FirecrackerClient::put_balloon (Connection: close)
            // 2) FirecrackerClient::patch_balloon (Connection: close)
            // 3) FirecrackerSession::put_balloon + patch_balloon (keep-alive on 1 connection)
            for expected_requests in [1_usize, 1, 2] {
                let (stream, _) = listener.accept().expect("client should connect");
                let mut reader = BufReader::new(stream);
                for _ in 0..expected_requests {
                    let mut request_line = String::new();
                    let read = reader
                        .read_line(&mut request_line)
                        .expect("request line should read");
                    assert!(read > 0);
                    let mut content_length = 0_usize;
                    loop {
                        let mut header = String::new();
                        let bytes = reader
                            .read_line(&mut header)
                            .expect("header line should read");
                        assert!(bytes > 0);
                        if header == "\r\n" || header == "\n" {
                            break;
                        }
                        if let Some((name, value)) = header.split_once(':')
                            && name.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_length = value
                                .trim()
                                .parse()
                                .expect("content-length should be numeric");
                        }
                    }
                    let mut body = vec![0_u8; content_length];
                    reader
                        .read_exact(&mut body)
                        .expect("request body should read");
                    tx.send((request_line, body))
                        .expect("recorded request should send");
                    reader
                        .get_mut()
                        .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                        .expect("response should write");
                }
            }
        });

        let balloon = BalloonConfig {
            amount_mib: 64,
            deflate_on_oom: true,
            stats_polling_interval_s: 1,
            free_page_reporting: Some(true),
        };
        let update = BalloonUpdate { amount_mib: 32 };
        let client = FirecrackerClient::new(&socket_path).with_timeout(Duration::from_secs(2));
        client
            .put_balloon(&balloon)
            .expect("client put_balloon should succeed");
        client
            .patch_balloon(&update)
            .expect("client patch_balloon should succeed");

        let mut session = client.session();
        session
            .put_balloon(&balloon)
            .expect("session put_balloon should succeed");
        session
            .patch_balloon(&update)
            .expect("session patch_balloon should succeed");
        drop(session);

        server.join().expect("server should exit");
        let _ = std::fs::remove_file(&socket_path);

        let recorded: Vec<(String, Vec<u8>)> = rx.try_iter().collect();
        assert_eq!(recorded.len(), 4);
        let expected_put = serde_json::to_value(&balloon).expect("balloon JSON");
        let expected_patch = serde_json::to_value(&update).expect("update JSON");
        for idx in [0_usize, 2] {
            assert!(recorded[idx].0.starts_with("PUT /balloon HTTP/1.1"));
            let parsed: serde_json::Value =
                serde_json::from_slice(&recorded[idx].1).expect("put body JSON");
            assert_eq!(parsed, expected_put);
        }
        for idx in [1_usize, 3] {
            assert!(recorded[idx].0.starts_with("PATCH /balloon HTTP/1.1"));
            let parsed: serde_json::Value =
                serde_json::from_slice(&recorded[idx].1).expect("patch body JSON");
            assert_eq!(parsed, expected_patch);
        }
    }

    #[test]
    fn serializes_snapshot_load_with_uffd_backend() {
        let request = SnapshotLoad {
            snapshot_path: "/var/lib/mabox/snapshots/vmstate.snap".to_owned(),
            mem_backend: MemoryBackend {
                backend_path: "/run/mabox/vm-1.uffd.sock".to_owned(),
                backend_type: MemoryBackendType::Uffd,
            },
            track_dirty_pages: Some(true),
            resume_vm: Some(false),
            vsock_override: Some(VsockOverride {
                uds_path: "/run/mabox/vm-1.vsock".to_owned(),
            }),
            network_overrides: Vec::new(),
        };

        let encoded = serde_json::to_string(&request).expect("uffd snapshot load should serialize");
        assert!(encoded.contains("\"backend_type\":\"Uffd\""));
        assert!(encoded.contains("\"backend_path\":\"/run/mabox/vm-1.uffd.sock\""));
        assert!(encoded.contains("\"track_dirty_pages\":true"));
        assert!(encoded.contains("\"vsock_override\""));

        let value: serde_json::Value =
            serde_json::from_str(&encoded).expect("serialized JSON should parse");
        assert_eq!(
            value,
            serde_json::json!({
                "snapshot_path": "/var/lib/mabox/snapshots/vmstate.snap",
                "mem_backend": {
                    "backend_path": "/run/mabox/vm-1.uffd.sock",
                    "backend_type": "Uffd"
                },
                "track_dirty_pages": true,
                "resume_vm": false,
                "vsock_override": {
                    "uds_path": "/run/mabox/vm-1.vsock"
                }
            })
        );

        let minimal = SnapshotLoad {
            snapshot_path: "/snap/vmstate".to_owned(),
            mem_backend: MemoryBackend {
                backend_path: "/run/mabox/uffd.sock".to_owned(),
                backend_type: MemoryBackendType::Uffd,
            },
            track_dirty_pages: None,
            resume_vm: None,
            vsock_override: None,
            network_overrides: Vec::new(),
        };
        let minimal_val = serde_json::to_value(&minimal).expect("minimal snapshot load JSON");
        assert_eq!(
            minimal_val,
            serde_json::json!({
                "snapshot_path": "/snap/vmstate",
                "mem_backend": {
                    "backend_path": "/run/mabox/uffd.sock",
                    "backend_type": "Uffd"
                }
            })
        );
        assert!(minimal_val.get("track_dirty_pages").is_none());
        assert!(minimal_val.get("resume_vm").is_none());
        assert!(minimal_val.get("vsock_override").is_none());
        assert!(minimal_val.get("network_overrides").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn session_sends_uffd_snapshot_load_over_uds() {
        let socket_path = unique_socket_path("uffd-load");
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("socket should bind");

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("client should connect");
            let mut reader = BufReader::new(stream);
            let received =
                read_test_http_request(&mut reader).expect("snapshot load request should arrive");
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .expect("response should write");
            received
        });

        let request = SnapshotLoad {
            snapshot_path: "/var/lib/mabox/snapshots/base.vmstate".to_owned(),
            mem_backend: MemoryBackend {
                backend_path: "/run/mabox/sandbox-42.uffd.sock".to_owned(),
                backend_type: MemoryBackendType::Uffd,
            },
            track_dirty_pages: Some(true),
            resume_vm: Some(true),
            vsock_override: Some(VsockOverride {
                uds_path: "/run/mabox/sandbox-42.vsock".to_owned(),
            }),
            network_overrides: vec![NetworkOverride {
                iface_id: "eth0".to_owned(),
                host_dev_name: "mbxtap7".to_owned(),
            }],
        };

        let client = FirecrackerClient::new(&socket_path).with_timeout(Duration::from_secs(2));
        let mut session = client.session();
        session
            .load_snapshot(&request)
            .expect("session load_snapshot with Uffd should succeed");
        drop(session);

        let (request_line, body) = server.join().expect("server should exit");
        let _ = std::fs::remove_file(&socket_path);

        assert!(request_line.starts_with("PUT /snapshot/load HTTP/1.1"));
        let parsed: serde_json::Value =
            serde_json::from_slice(&body).expect("snapshot load body should be valid JSON");
        assert_eq!(
            parsed,
            serde_json::json!({
                "snapshot_path": "/var/lib/mabox/snapshots/base.vmstate",
                "mem_backend": {
                    "backend_path": "/run/mabox/sandbox-42.uffd.sock",
                    "backend_type": "Uffd"
                },
                "track_dirty_pages": true,
                "resume_vm": true,
                "vsock_override": {
                    "uds_path": "/run/mabox/sandbox-42.vsock"
                },
                "network_overrides": [
                    {
                        "iface_id": "eth0",
                        "host_dev_name": "mbxtap7"
                    }
                ]
            })
        );
    }

    #[cfg(unix)]
    #[test]
    fn session_queries_version_and_pins_cpu_template() {
        use super::CpuTemplate;

        let socket_path = unique_socket_path("version-cpu");
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("socket should bind");

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("client should connect");
            let mut reader = BufReader::new(stream);
            let req1 = read_test_http_request(&mut reader).expect("GET /version");
            let version_body = br#"{"firecracker_version":"1.18.0"}"#;
            let resp1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                version_body.len()
            );
            reader
                .get_mut()
                .write_all(resp1.as_bytes())
                .expect("write version headers");
            reader
                .get_mut()
                .write_all(version_body)
                .expect("write version body");
            let req2 = read_test_http_request(&mut reader).expect("PUT /machine-config");
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .expect("write machine-config response");
            (req1, req2)
        });

        let client = FirecrackerClient::new(&socket_path).with_timeout(Duration::from_secs(2));
        let mut session = client.session();
        let version = session.get_version().expect("get_version should succeed");
        assert_eq!(version.firecracker_version, "1.18.0");
        session
            .put_machine_config(&MachineConfig {
                vcpu_count: 2,
                mem_size_mib: 512,
                smt: Some(false),
                track_dirty_pages: Some(true),
                cpu_template: Some(CpuTemplate::T2S),
                huge_pages: None,
            })
            .expect("put_machine_config with cpu_template should succeed");
        drop(session);

        let ((line1, _), (line2, body2)) = server.join().expect("server should exit");
        let _ = std::fs::remove_file(&socket_path);

        assert!(line1.starts_with("GET /version HTTP/1.1"));
        assert!(line2.starts_with("PUT /machine-config HTTP/1.1"));
        let parsed: serde_json::Value = serde_json::from_slice(&body2).expect("valid JSON");
        assert_eq!(parsed["cpu_template"], "T2S");
        assert_eq!(CpuTemplate::parse("t2s"), Some(CpuTemplate::T2S));
        assert_eq!(CpuTemplate::T2CL.as_str(), "T2CL");
    }

    #[cfg(unix)]
    #[test]
    fn session_configures_virtio_net_network_interface_over_uds() {
        let socket_path = unique_socket_path("net-iface");
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("socket should bind");

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("client should connect");
            let mut reader = BufReader::new(stream);
            let received = read_test_http_request(&mut reader)
                .expect("network-interfaces request should arrive");
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .expect("response should write");
            received
        });

        let iface = NetworkInterface {
            iface_id: "eth0".to_owned(),
            host_dev_name: "mbxtap1".to_owned(),
            guest_mac: Some("06:00:ac:10:00:02".to_owned()),
            rx_rate_limiter: Some(RateLimiter {
                bandwidth: Some(TokenBucket {
                    size: 10 * 1024 * 1024,
                    one_time_burst: None,
                    refill_time: 1000,
                }),
                ops: None,
            }),
            tx_rate_limiter: None,
        };

        let client = FirecrackerClient::new(&socket_path).with_timeout(Duration::from_secs(2));
        let mut session = client.session();
        session
            .put_network_interface(&iface)
            .expect("put_network_interface should succeed");
        drop(session);

        let (request_line, body) = server.join().expect("server should exit");
        let _ = std::fs::remove_file(&socket_path);

        assert!(request_line.starts_with("PUT /network-interfaces/eth0 HTTP/1.1"));
        let parsed: serde_json::Value =
            serde_json::from_slice(&body).expect("network interface body JSON");
        assert_eq!(
            parsed,
            serde_json::json!({
                "iface_id": "eth0",
                "host_dev_name": "mbxtap1",
                "guest_mac": "06:00:ac:10:00:02",
                "rx_rate_limiter": {
                    "bandwidth": {
                        "size": 10 * 1024 * 1024,
                        "refill_time": 1000
                    }
                }
            })
        );
    }

    #[test]
    fn drive_and_machine_config_serialize_ci_performance_knobs_cleanly() {
        let minimal_drive = Drive {
            drive_id: "rootfs".to_owned(),
            path_on_host: "rootfs.ext4".to_owned(),
            is_root_device: true,
            is_read_only: false,
            cache_type: None,
            io_engine: None,
            rate_limiter: None,
        };
        assert_eq!(
            serde_json::to_value(&minimal_drive).expect("serialize minimal drive"),
            serde_json::json!({
                "drive_id": "rootfs",
                "path_on_host": "rootfs.ext4",
                "is_root_device": true,
                "is_read_only": false
            })
        );

        let ci_drive = Drive {
            drive_id: "rootfs".to_owned(),
            path_on_host: "rootfs.ext4".to_owned(),
            is_root_device: true,
            is_read_only: false,
            cache_type: Some(DriveCacheType::Unsafe),
            io_engine: Some(DriveIoEngine::Async),
            rate_limiter: RateLimiter::from_disk_limits(Some(500), Some(40_000)),
        };
        assert_eq!(
            serde_json::to_value(&ci_drive).expect("serialize ci drive"),
            serde_json::json!({
                "drive_id": "rootfs",
                "path_on_host": "rootfs.ext4",
                "is_root_device": true,
                "is_read_only": false,
                "cache_type": "Unsafe",
                "io_engine": "Async",
                "rate_limiter": {
                    "bandwidth": {
                        "size": 500_u64 * 1024 * 1024,
                        "refill_time": 1000
                    },
                    "ops": {
                        "size": 40_000,
                        "refill_time": 1000
                    }
                }
            })
        );

        let minimal_machine = MachineConfig {
            vcpu_count: 2,
            mem_size_mib: 512,
            smt: Some(false),
            track_dirty_pages: Some(true),
            cpu_template: None,
            huge_pages: None,
        };
        assert_eq!(
            serde_json::to_value(&minimal_machine).expect("serialize minimal machine"),
            serde_json::json!({
                "vcpu_count": 2,
                "mem_size_mib": 512,
                "smt": false,
                "track_dirty_pages": true
            })
        );

        let ci_machine = MachineConfig {
            vcpu_count: 8,
            mem_size_mib: 16_384,
            smt: Some(true),
            track_dirty_pages: Some(false),
            cpu_template: None,
            huge_pages: Some(HugePagesConfig::Hugetlbfs2M),
        };
        assert_eq!(
            serde_json::to_value(&ci_machine).expect("serialize ci machine"),
            serde_json::json!({
                "vcpu_count": 8,
                "mem_size_mib": 16_384,
                "smt": true,
                "track_dirty_pages": false,
                "huge_pages": "2M"
            })
        );

        assert_eq!(RateLimiter::from_disk_limits(None, None), None);
        assert_eq!(RateLimiter::from_disk_limits(Some(0), Some(0)), None);
    }

    #[cfg(unix)]
    #[test]
    fn get_instance_info_reads_live_vmm_state() {
        let socket_path = unique_socket_path("fc-info");
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("bind unix listener");

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut req_line = String::new();
            reader.read_line(&mut req_line).expect("read req line");
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).expect("read hdr");
                if h == "\r\n" || h.is_empty() {
                    break;
                }
            }
            let body = r#"{"id":"sb-reattach","state":"Running","vmm_version":"1.9.0","app_name":"Firecracker"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).expect("write resp");
            req_line
        });

        let mut session = crate::FirecrackerSession::new(&socket_path);
        let info = session.get_instance_info().expect("get_instance_info");
        assert_eq!(info.id, "sb-reattach");
        assert_eq!(info.state, "Running");
        assert_eq!(info.vmm_version, "1.9.0");
        assert_eq!(info.app_name, "Firecracker");

        let req_line = server.join().expect("server join");
        let _ = std::fs::remove_file(&socket_path);
        assert!(req_line.starts_with("GET / HTTP/1.1"));
    }

    #[cfg(unix)]
    #[test]
    fn create_snapshot_uses_extended_timeout_and_restores_session_timeout() {
        let socket_path = unique_socket_path("snap-to");
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("bind unix listener");

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));

            // Helper to read one HTTP request with Content-Length body.
            let mut read_req = || -> String {
                let mut req_line = String::new();
                reader.read_line(&mut req_line).expect("read req line");
                let mut content_len = 0_usize;
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).expect("read hdr");
                    if h == "\r\n" || h.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().expect("parse content-length");
                    }
                }
                if content_len > 0 {
                    let mut body = vec![0_u8; content_len];
                    reader.read_exact(&mut body).expect("read body");
                }
                req_line
            };

            // 1. Fast GET / to establish a keep-alive stream.
            let req1 = read_req();
            assert!(req1.starts_with("GET / HTTP/1.1"));
            let info_body = r#"{"id":"sb-snap","state":"Paused","vmm_version":"1.18.0","app_name":"Firecracker"}"#;
            let resp1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{info_body}",
                info_body.len()
            );
            stream.write_all(resp1.as_bytes()).expect("write resp1");

            // 2. Slow PUT /snapshot/create exceeding the session's 80ms default timeout.
            let req2 = read_req();
            assert!(req2.starts_with("PUT /snapshot/create HTTP/1.1"));
            std::thread::sleep(Duration::from_millis(220));
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
                .expect("write resp2");

            // 3. Another slow GET / to verify the session timeout was restored to 80ms.
            let req3 = read_req();
            assert!(req3.starts_with("GET / HTTP/1.1"));
            std::thread::sleep(Duration::from_millis(220));
            let _ = stream.write_all(resp1.as_bytes());
        });

        let mut session =
            crate::FirecrackerSession::new(&socket_path).with_timeout(Duration::from_millis(80));
        let info = session.get_instance_info().expect("initial keep-alive GET");
        assert_eq!(info.id, "sb-snap");

        // Must succeed even though server sleeps 220ms (> 80ms session timeout).
        session
            .create_snapshot(&crate::SnapshotCreate {
                snapshot_type: crate::SnapshotType::Full,
                snapshot_path: "/tmp/vmstate".to_owned(),
                mem_file_path: "/tmp/mem".to_owned(),
                sync_snapshot_files: Some(false),
            })
            .expect("create_snapshot should use extended timeout");

        // Subsequent non-snapshot call must time out again after 80ms.
        let err = session
            .get_instance_info()
            .expect_err("subsequent GET must restore short session timeout");
        assert!(matches!(err, crate::FirecrackerError::Read(_)));

        server.join().expect("server join");
        let _ = std::fs::remove_file(&socket_path);
    }

    #[cfg(unix)]
    #[test]
    fn load_snapshot_uses_extended_timeout_and_restores_session_timeout() {
        let socket_path = unique_socket_path("snap-load-to");
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("bind unix listener");

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut read_req = || -> String {
                let mut req_line = String::new();
                reader.read_line(&mut req_line).expect("read req line");
                let mut content_len = 0_usize;
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).expect("read hdr");
                    if h == "\r\n" || h.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().expect("parse content-length");
                    }
                }
                if content_len > 0 {
                    let mut body = vec![0_u8; content_len];
                    reader.read_exact(&mut body).expect("read body");
                }
                req_line
            };

            let req1 = read_req();
            assert!(req1.starts_with("GET / HTTP/1.1"));
            let info_body = r#"{"id":"sb-load","state":"Not started","vmm_version":"1.18.0","app_name":"Firecracker"}"#;
            let resp1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{info_body}",
                info_body.len()
            );
            stream.write_all(resp1.as_bytes()).expect("write resp1");

            let req2 = read_req();
            assert!(req2.starts_with("PUT /snapshot/load HTTP/1.1"));
            std::thread::sleep(Duration::from_millis(220));
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
                .expect("write resp2");

            let req3 = read_req();
            assert!(req3.starts_with("GET / HTTP/1.1"));
            std::thread::sleep(Duration::from_millis(220));
            let _ = stream.write_all(resp1.as_bytes());
        });

        let mut session =
            crate::FirecrackerSession::new(&socket_path).with_timeout(Duration::from_millis(80));
        let info = session.get_instance_info().expect("initial keep-alive GET");
        assert_eq!(info.id, "sb-load");

        session
            .load_snapshot(&SnapshotLoad {
                snapshot_path: "/tmp/vmstate".to_owned(),
                mem_backend: MemoryBackend {
                    backend_path: "/tmp/mem".to_owned(),
                    backend_type: MemoryBackendType::File,
                },
                track_dirty_pages: Some(true),
                resume_vm: Some(false),
                vsock_override: None,
                network_overrides: Vec::new(),
            })
            .expect("load_snapshot should use extended timeout");

        let err = session
            .get_instance_info()
            .expect_err("subsequent GET must restore short session timeout");
        assert!(matches!(err, crate::FirecrackerError::Read(_)));

        server.join().expect("server join");
        let _ = std::fs::remove_file(&socket_path);
    }

    #[cfg(unix)]
    #[test]
    fn session_does_not_retry_mutating_actions_after_write_reset() {
        let socket_path = unique_socket_path("no-retry-mut");
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("bind unix listener");
        let accept_count = Arc::new(AtomicUsize::new(0));
        let server_accepts = Arc::clone(&accept_count);

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("first connect should arrive");
            server_accepts.fetch_add(1, Ordering::SeqCst);
            let mut reader = BufReader::new(stream);
            let first = read_test_http_request(&mut reader).expect("first request");
            assert!(first.0.starts_with("PUT /boot-source "));
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
                .expect("first response");

            // Read the mutating PUT /actions completely, then close without headers.
            let second = read_test_http_request(&mut reader).expect("second request");
            assert!(second.0.starts_with("PUT /actions "));
            drop(reader);
        });

        let client = FirecrackerClient::new(&socket_path).with_timeout(Duration::from_secs(2));
        let mut session = client.session();
        session
            .put_boot_source(&BootSource {
                kernel_image_path: "/vmlinux".to_owned(),
                boot_args: "console=ttyS0".to_owned(),
                initrd_path: None,
            })
            .expect("boot source should succeed");

        let err = session
            .start()
            .expect_err("mutating PUT /actions must not auto-retry after write reset");
        assert!(matches!(err, FirecrackerError::Read(_)));
        drop(session);

        server.join().expect("server should exit");
        let _ = std::fs::remove_file(&socket_path);
        assert_eq!(accept_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn skips_http_1xx_interim_responses() {
        let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n";
        assert!(parse_response(raw).is_ok());

        let too_many =
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n";
        let err = parse_response(too_many).expect_err("excessive 1xx must fail");
        assert!(matches!(err, FirecrackerError::InvalidResponse(_)));
    }

    #[test]
    fn rejects_control_and_whitespace_in_drive_and_iface_ids() {
        let client = super::FirecrackerClient::new("/tmp/nonexistent-fc.sock");
        let bad_drive = Drive {
            drive_id: "rootfs\r\nX-Injected: 1".to_owned(),
            path_on_host: "/rootfs.ext4".to_owned(),
            is_root_device: true,
            is_read_only: false,
            cache_type: None,
            io_engine: None,
            rate_limiter: None,
        };
        let err = client
            .put_drive(&bad_drive)
            .expect_err("CRLF in drive_id must be rejected");
        assert!(matches!(err, FirecrackerError::Write(_)));

        let bad_iface = super::NetworkInterface {
            iface_id: "eth0 HTTP/1.1".to_owned(),
            host_dev_name: "mbxtap0".to_owned(),
            guest_mac: None,
            rx_rate_limiter: None,
            tx_rate_limiter: None,
        };
        let mut session = client.session();
        let err = session
            .put_network_interface(&bad_iface)
            .expect_err("whitespace in iface_id must be rejected");
        assert!(matches!(err, FirecrackerError::Write(_)));

        let bad_pmem = super::PmemDevice {
            id: "pmem0/escape".to_owned(),
            path_on_host: "mounts/data.ext4".to_owned(),
            root_device: false,
            read_only: true,
        };
        let err = client
            .put_pmem(&bad_pmem)
            .expect_err("slash in pmem id must be rejected");
        assert!(matches!(err, FirecrackerError::Write(_)));
    }

    #[test]
    fn firecracker_version_supports_pmem_detects_v1_12_and_above() {
        assert!(!super::firecracker_version_supports_pmem("1.11.0"));
        assert!(!super::firecracker_version_supports_pmem(
            "Firecracker v1.11.4"
        ));
        assert!(super::firecracker_version_supports_pmem("1.12.0"));
        assert!(super::firecracker_version_supports_pmem(
            "Firecracker v1.18.0"
        ));
        assert!(super::firecracker_version_supports_pmem("2.0.0-alpha.1"));
        assert!(!super::firecracker_version_supports_pmem("unknown"));
        let info = super::FirecrackerVersionInfo {
            firecracker_version: "1.18.0".to_owned(),
        };
        assert!(info.supports_virtio_pmem());
        assert_eq!(
            super::parse_firecracker_version_free_page_reporting("Firecracker v1.11.0"),
            Some(false)
        );
        assert_eq!(
            super::parse_firecracker_version_free_page_reporting("Firecracker v1.13.2"),
            Some(false)
        );
        assert_eq!(
            super::parse_firecracker_version_free_page_reporting("Firecracker v1.14.0"),
            Some(true)
        );
        assert_eq!(
            super::parse_firecracker_version_free_page_reporting("1.18.0"),
            Some(true)
        );
        assert_eq!(
            super::parse_firecracker_version_free_page_reporting("custom-wrapper"),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn session_put_pmem_sends_exact_rest_payload() {
        let socket_path = unique_socket_path("put-pmem");
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("bind unix listener");

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream);
            let (req_line, body) = read_test_http_request(&mut reader).expect("read request");
            assert!(req_line.starts_with("PUT /pmem/vfs_slab "));
            let json: serde_json::Value = serde_json::from_slice(&body).expect("json body");
            assert_eq!(json["id"], "vfs_slab");
            assert_eq!(json["path_on_host"], "mounts/vfs_slab.pmem");
            assert_eq!(json["root_device"], false);
            assert_eq!(json["read_only"], true);
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
                .expect("write response");
        });

        let mut session = crate::FirecrackerSession::new(&socket_path);
        session
            .put_pmem(&super::PmemDevice {
                id: "vfs_slab".to_owned(),
                path_on_host: "mounts/vfs_slab.pmem".to_owned(),
                root_device: false,
                read_only: true,
            })
            .expect("put_pmem");

        server.join().expect("server join");
        let _ = std::fs::remove_file(&socket_path);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn unified_firecracker_and_host_kernel_capabilities_match_runtime_deps_toml() {
        let toml_text = include_str!("../../../runtime-deps.toml");
        let lookup = |section: &str, key: &str| -> String {
            let mut in_sec = false;
            for line in toml_text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if trimmed.starts_with('[') && trimmed.ends_with(']') {
                    in_sec = &trimmed[1..trimmed.len() - 1] == section;
                    continue;
                }
                if in_sec
                    && let Some((k, v)) = trimmed.split_once('=')
                    && k.trim() == key
                {
                    return v.trim().trim_matches('"').to_owned();
                }
            }
            panic!("missing {section}.{key} in runtime-deps.toml");
        };

        assert_eq!(
            super::parse_semver_triple(&lookup("firecracker", "version")),
            Some(super::RECOMMENDED_FIRECRACKER_VERSION)
        );
        assert_eq!(
            super::parse_semver_triple(&lookup("firecracker", "min_supported")),
            Some(super::MIN_SUPPORTED_FIRECRACKER_VERSION)
        );
        assert_eq!(
            super::parse_semver_triple(&lookup("firecracker", "min_full_feature")),
            Some(super::MIN_FULL_FEATURE_FIRECRACKER_VERSION)
        );
        assert_eq!(
            super::parse_semver_triple(&lookup("guest_kernel", "version")),
            Some(super::RECOMMENDED_GUEST_KERNEL_VERSION)
        );
        assert_eq!(
            super::parse_semver_triple(&lookup("host_kernel", "min_supported")),
            Some(super::MIN_SUPPORTED_HOST_KERNEL_VERSION)
        );
        assert_eq!(
            super::parse_semver_triple(&lookup("host_kernel", "min_full_feature")),
            Some(super::MIN_FULL_FEATURE_HOST_KERNEL_VERSION)
        );
        assert_eq!(
            super::parse_semver_triple(&lookup("host_kernel", "recommended")),
            Some(super::RECOMMENDED_HOST_KERNEL_VERSION)
        );
        assert_eq!(
            super::parse_semver_triple(&lookup("host_kernel", "fuse_passthrough_min")),
            Some(super::FUSE_PASSTHROUGH_HOST_KERNEL_MIN)
        );
        assert_eq!(
            super::parse_semver_triple(&lookup("host_kernel", "ublk_min")),
            Some(super::UBLK_HOST_KERNEL_MIN)
        );
        assert_eq!(
            super::parse_semver_triple(&lookup("host_kernel", "ublk_zero_copy_min")),
            Some(super::UBLK_ZERO_COPY_HOST_KERNEL_MIN)
        );
        assert_eq!(
            super::parse_semver_triple(&lookup("host_kernel", "uffdio_continue_min")),
            Some(super::UFFDIO_CONTINUE_HOST_KERNEL_MIN)
        );

        let v19 = super::FirecrackerCapabilities::from_version_str("Firecracker v1.9.0\n");
        assert!(!v19.meets_min_supported);
        assert!(v19.entropy_device);
        assert!(!v19.vmgenid);

        let v110 = super::FirecrackerCapabilities::from_version_str("Firecracker v1.10.0\n");
        assert!(v110.meets_min_supported);
        assert!(v110.vmgenid);

        let v20 = super::FirecrackerCapabilities::from_version_str("Firecracker v2.0.0\n");
        assert!(v20.vmgenid);
        assert!(v20.free_page_reporting);

        let v111 = super::FirecrackerCapabilities::from_version_str("Firecracker v1.11.0\n");
        assert!(v111.meets_min_supported);
        assert!(!v111.meets_full_feature);
        assert!(v111.entropy_device);
        assert!(v111.vmgenid);
        assert!(!v111.virtio_pmem);
        assert!(!v111.sync_snapshot_files);
        assert!(!v111.free_page_reporting);

        let v112 = super::FirecrackerCapabilities::from_version_str("1.12.1");
        assert!(v112.virtio_pmem);
        assert!(v112.sync_snapshot_files);
        assert!(!v112.free_page_reporting);

        let v118 = super::FirecrackerCapabilities::from_version_str("Firecracker v1.18.0");
        assert!(v118.meets_min_supported);
        assert!(v118.meets_full_feature);
        assert!(v118.entropy_device);
        assert!(v118.virtio_pmem);
        assert!(v118.sync_snapshot_files);
        assert!(v118.free_page_reporting);
        assert_eq!(v118.version_label(), "v1.18.0");

        let k68 = super::HostKernelCapabilities::from_osrelease("6.8.0-151-generic");
        assert!(k68.meets_min_supported);
        assert!(k68.meets_full_feature);
        assert!(!k68.meets_recommended);
        assert!(k68.supports_uffdio_continue);
        assert!(k68.supports_ublk_and_send_zc);
        assert!(!k68.supports_fuse_passthrough);

        let k612 = super::HostKernelCapabilities::from_osrelease("6.12.9-lts");
        assert!(k612.meets_recommended);
        assert!(k612.supports_fuse_passthrough);
        assert!(!k612.supports_ublk_zero_copy);

        let k614 = super::HostKernelCapabilities::from_osrelease("6.14.0-generic");
        assert!(k614.supports_ublk_zero_copy);
        assert!(k614.supports_fuse_passthrough);

        let k70 = super::HostKernelCapabilities::from_osrelease("7.0.0-1022-gcp");
        assert!(k70.supports_ublk_zero_copy);
    }
}
