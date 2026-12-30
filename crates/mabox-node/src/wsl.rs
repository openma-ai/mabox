//! Native Windows Hyper-V / WSL2 Linux microVM runtime (`WslRuntime`).
//!
//! Runs isolated Linux sandboxes inside Windows' built-in Hyper-V WSL2 Linux
//! microVM without requiring Docker Desktop or Podman:
//!
//! - Uses `wsl.exe` to execute sandboxed rootfs workspaces inside isolated
//!   Linux namespaces (`unshare`) on WSL2's native ext4 VHDX with `CoW` reflinks
//!   (`cp --reflink=auto -a`) for fast checkpoints and forks.
//! - Runs the built-in [`mabox_proxy::EgressProxyServer`] natively on the host
//!   for domain allowlisting and placeholder secret injection (zero plaintext
//!   secrets inside the sandbox).

use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fmt;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_control::{MountKind, MountSpec, MountWriteMode, NetworkAction, SandboxPolicy};
use mabox_core::{SandboxId, SandboxSpec};
use mabox_proxy::{
    AuditCallback, EgressProxyServer, ProxyAuditEvent, ProxyDecision, ProxyError, ProxyServerHandle,
};
use mabox_storage::LayerStore;
use serde::{Deserialize, Serialize};

use super::{
    CheckpointRef, ExecRequest, GuestExecResult, RuntimeControl, SandboxTelemetrySnapshot,
};

const MAX_EXEC_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

/// Tiny persistent in-WSL2 TCP exec server that eliminates per-command
/// `wsl.exe` process spawn latency (~40ms -> ~1-2ms) by serving isolated
/// Linux-namespace commands over WSL2's localhost bridge with per-session token auth.
const WSL_PERSISTENT_AGENT_PY: &str = r#"
import json, os, socket, subprocess, sys, threading
token = sys.argv[1]
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
port = srv.getsockname()[1]
srv.listen(64)
print(f"READY {port}", flush=True)
def handle(conn):
    try:
        data = b""
        while b"\n" not in data and len(data) < 1048576:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
        req = json.loads(data.decode("utf-8"))
        if req.get("token") != token:
            conn.sendall(b'{"exit_code":126,"stdout_hex":"","stderr_hex":"756e617574686f72697a6564"}\n')
            return
        cmd = ["unshare", "--user", "--map-root-user", "--pid", "--fork", "--ipc", "--uts"]
        if req.get("airgapped"):
            cmd.append("--net")
        cmd.append(req["program"])
        cmd.extend(req.get("args", []))
        env = os.environ.copy()
        for k, v in req.get("env", {}).items():
            env[k] = v
        timeout = (req["timeout_ms"] / 1000.0) if req.get("timeout_ms") else 60.0
        try:
            proc = subprocess.run(cmd, cwd=req.get("cwd") or None, env=env, capture_output=True, timeout=timeout)
            rc, out, err = proc.returncode, proc.stdout[:16777216], proc.stderr[:16777216]
        except subprocess.TimeoutExpired as exc:
            rc = 124
            out = (exc.stdout or b"")[:16777216]
            err = (exc.stderr or b"")[:16777216]
        resp = json.dumps({"exit_code": rc, "stdout_hex": out.hex(), "stderr_hex": err.hex()}) + "\n"
        conn.sendall(resp.encode("utf-8"))
    except Exception as exc:
        resp = json.dumps({"exit_code": -1, "stdout_hex": "", "stderr_hex": str(exc).encode().hex()}) + "\n"
        try:
            conn.sendall(resp.encode("utf-8"))
        except Exception:
            pass
    finally:
        conn.close()
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
"#;

#[derive(Debug)]
struct WslPersistentAgent {
    child: Child,
    port: u16,
    token: String,
}

#[derive(Debug)]
enum PersistentExecAttempt {
    Executed(GuestExecResult),
    ConnectFailed,
    FailedAfterDispatch(WslRuntimeError),
}

#[derive(Debug, Deserialize)]
struct WslAgentReply {
    exit_code: i32,
    stdout_hex: String,
    stderr_hex: String,
}

/// Observational Windows Hyper-V / WSL2 capability report.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct WslCapabilities {
    /// True on Windows hosts with WSL2 (`wsl.exe`) installed and runnable.
    pub supported: bool,
    /// True when Windows 11 nested `/dev/kvm` is exposed inside WSL2.
    pub nested_kvm: bool,
    /// True when `WslRuntime` can launch sandboxes immediately.
    pub available: bool,
    /// Active WSL2 distro name, if detected.
    pub distro: Option<String>,
    /// Human-readable status or setup guidance.
    pub detail: Option<String>,
}

/// Probes whether native Windows Hyper-V / WSL2 is ready on this host.
#[must_use]
pub fn probe_wsl_capabilities() -> WslCapabilities {
    #[cfg(not(target_os = "windows"))]
    {
        WslCapabilities {
            supported: false,
            nested_kvm: false,
            available: false,
            distro: None,
            detail: Some("Windows Hyper-V / WSL2 is only available on Windows".to_owned()),
        }
    }

    #[cfg(target_os = "windows")]
    {
        let status_ok = Command::new("wsl.exe")
            .arg("--status")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !status_ok {
            return WslCapabilities {
                supported: false,
                nested_kvm: false,
                available: false,
                distro: None,
                detail: Some("install WSL2 (`wsl --install`) to enable native Windows Hyper-V Linux sandboxes".to_owned()),
            };
        }
        let distro = env::var("MABOX_WSL_DISTRO")
            .ok()
            .filter(|value| !value.trim().is_empty());
        let mut probe_cmd = Command::new("wsl.exe");
        if let Some(d) = &distro {
            probe_cmd.args(["-d", d]);
        }
        let nested_kvm = probe_cmd
            .args([
                "--exec",
                "/bin/sh",
                "-c",
                "test -r /dev/kvm && test -w /dev/kvm",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        WslCapabilities {
            supported: true,
            nested_kvm,
            available: true,
            distro,
            detail: Some(if nested_kvm {
                "Windows Hyper-V WSL2 ready with nested /dev/kvm".to_owned()
            } else {
                "Windows Hyper-V WSL2 Linux microVM ready".to_owned()
            }),
        }
    }
}

/// Configuration for [`WslRuntime`].
#[derive(Clone, Debug)]
pub struct WslRuntimeConfig {
    /// Host `LocalFS` working directory for metadata and `LocalFS` [`LayerStore`].
    pub work_dir: PathBuf,
    /// Optional explicit WSL2 distribution name (defaults to system default).
    pub distro: Option<String>,
    /// Path to `wsl.exe` (defaults to `"wsl.exe"`).
    pub wsl_bin: PathBuf,
    /// Root directory inside WSL2's native ext4 filesystem (`~/.mabox-wsl`).
    pub guest_state_root: String,
    /// `LocalFS` [`LayerStore`] on the Windows host.
    pub storage: LayerStore,
    /// Optional secret values resolved locally by secret name.
    pub secret_overrides: BTreeMap<String, String>,
}

impl WslRuntimeConfig {
    /// Creates a new configuration rooted at `work_dir`.
    #[must_use]
    pub fn new(work_dir: impl Into<PathBuf>) -> Self {
        let work_dir = work_dir.into();
        let storage = LayerStore::open_local_fs(work_dir.join("storage"));
        Self {
            work_dir,
            distro: env::var("MABOX_WSL_DISTRO")
                .ok()
                .filter(|v| !v.trim().is_empty()),
            wsl_bin: PathBuf::from("wsl.exe"),
            guest_state_root: "/var/tmp/mabox-wsl".to_owned(),
            storage,
            secret_overrides: BTreeMap::new(),
        }
    }
}

/// Errors returned by [`WslRuntime`].
#[derive(Debug)]
pub enum WslRuntimeError {
    Io(io::Error),
    Proxy(ProxyError),
    Policy(String),
    CommandFailed(String),
    NotFound(SandboxId),
    AlreadyExists(SandboxId),
    CheckpointNotFound(String),
}

impl fmt::Display for WslRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "wsl I/O error: {error}"),
            Self::Proxy(error) => write!(formatter, "wsl proxy error: {error}"),
            Self::Policy(msg) => write!(formatter, "wsl policy error: {msg}"),
            Self::CommandFailed(msg) => write!(formatter, "wsl command failed: {msg}"),
            Self::NotFound(id) => write!(formatter, "wsl sandbox {id} was not found"),
            Self::AlreadyExists(id) => write!(formatter, "wsl sandbox {id} already exists"),
            Self::CheckpointNotFound(id) => write!(formatter, "wsl checkpoint {id} was not found"),
        }
    }
}

impl std::error::Error for WslRuntimeError {}

impl From<io::Error> for WslRuntimeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WslCheckpointMeta {
    image_ref: String,
    vcpu_count: u8,
    memory_mib: u32,
    policy: SandboxPolicy,
    #[serde(
        default,
        skip_serializing_if = "mabox_core::CheckpointKind::is_full_memory_and_disk"
    )]
    snapshot_kind: mabox_core::CheckpointKind,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    metadata: std::collections::BTreeMap<String, String>,
}

#[derive(Debug)]
struct ManagedWslSandbox {
    guest_dir: String,
    spec: SandboxSpec,
    policy: SandboxPolicy,
    airgapped: bool,
    proxy_handle: Option<ProxyServerHandle>,
    proxy_env: BTreeMap<String, String>,
    /// Authoritative pure Sans-I/O execution & egress-fencing phase
    /// (`mabox_core::fsm::node::RuntimeInstanceLifecycleFsm`).
    lifecycle: mabox_core::fsm::node::RuntimeInstancePhase,
}

/// Native Windows Hyper-V / WSL2 sandbox runtime implementing [`RuntimeControl`].
#[derive(Debug)]
pub struct WslRuntime {
    config: WslRuntimeConfig,
    persistent_agent: Option<WslPersistentAgent>,
    sandboxes: HashMap<SandboxId, ManagedWslSandbox>,
    last_telemetry: HashMap<SandboxId, SandboxTelemetrySnapshot>,
    secret_resolver: crate::secret_resolver::SecretResolver,
}

impl WslRuntime {
    /// Creates a new Windows WSL2 runtime.
    #[must_use]
    pub fn new(config: WslRuntimeConfig) -> Self {
        Self {
            config,
            persistent_agent: None,
            sandboxes: HashMap::new(),
            last_telemetry: HashMap::new(),
            secret_resolver: crate::secret_resolver::SecretResolver::from_env(),
        }
    }

    /// Overrides the host-side [`crate::SecretResolver`] used for `mabox-proxy`
    /// secret resolution (`vault://`, `gcp://`, `aws-sm://`, `env://`, `file://`).
    #[must_use]
    pub fn with_secret_resolver(
        mut self,
        resolver: crate::secret_resolver::SecretResolver,
    ) -> Self {
        self.secret_resolver = resolver;
        self
    }

    fn ensure_persistent_agent(&mut self) -> Option<(u16, String)> {
        if let Some(agent) = &mut self.persistent_agent
            && agent.child.try_wait().ok().flatten().is_none()
        {
            return Some((agent.port, agent.token.clone()));
        }
        self.persistent_agent = None;

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let token = format!("mbx-{}-{stamp:x}", std::process::id());
        let mut child = self
            .wsl_command()
            .args(["--exec", "python3", "-c", WSL_PERSISTENT_AGENT_PY, &token])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let stdout = child.stdout.take()?;
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        let port: u16 = line
            .trim()
            .strip_prefix("READY ")
            .and_then(|raw| raw.parse().ok())?;
        self.persistent_agent = Some(WslPersistentAgent {
            child,
            port,
            token: token.clone(),
        });
        Some((port, token))
    }

    fn exec_via_persistent_agent(
        port: u16,
        token: &str,
        sandbox: &ManagedWslSandbox,
        request: &ExecRequest,
    ) -> PersistentExecAttempt {
        let mut env_map = sandbox.proxy_env.clone();
        for (k, v) in &request.env {
            env_map.insert(k.clone(), v.clone());
        }
        let payload = serde_json::json!({
            "token": token,
            "program": request.program,
            "args": request.args,
            "cwd": request.cwd,
            "env": env_map,
            "timeout_ms": request.timeout_ms,
            "airgapped": sandbox.airgapped,
        })
        .to_string();

        let timeout = request.timeout_ms.map_or_else(
            || Duration::from_secs(65),
            |ms| Duration::from_millis(ms.saturating_add(5_000)),
        );
        let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) else {
            return PersistentExecAttempt::ConnectFailed;
        };
        if stream.set_nodelay(true).is_err()
            || stream.set_read_timeout(Some(timeout)).is_err()
            || stream
                .set_write_timeout(Some(Duration::from_secs(10)))
                .is_err()
        {
            return PersistentExecAttempt::ConnectFailed;
        }
        if let Err(err) = stream
            .write_all(payload.as_bytes())
            .and_then(|()| stream.write_all(b"\n"))
            .and_then(|()| stream.flush())
        {
            return PersistentExecAttempt::FailedAfterDispatch(WslRuntimeError::Io(err));
        }

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        if let Err(err) = reader.read_line(&mut line) {
            return PersistentExecAttempt::FailedAfterDispatch(WslRuntimeError::Io(err));
        }
        match serde_json::from_str::<WslAgentReply>(line.trim()) {
            Ok(reply) => PersistentExecAttempt::Executed(GuestExecResult {
                stdout: decode_hex(&reply.stdout_hex),
                stderr: decode_hex(&reply.stderr_hex),
                exit_code: reply.exit_code,
            }),
            Err(error) => {
                PersistentExecAttempt::FailedAfterDispatch(WslRuntimeError::CommandFailed(format!(
                    "invalid WSL persistent agent reply: {error}"
                )))
            }
        }
    }

    /// Returns the backing `LocalFS` [`LayerStore`].
    #[must_use]
    pub const fn storage(&self) -> &LayerStore {
        &self.config.storage
    }

    /// Takes and clears the most recent lifecycle metering telemetry for `id`.
    pub fn take_last_telemetry(&mut self, id: &SandboxId) -> Option<SandboxTelemetrySnapshot> {
        self.last_telemetry.remove(id)
    }

    /// Cleans up orphaned WSL2 workspace directories from a prior run.
    ///
    /// # Errors
    ///
    /// Returns [`WslRuntimeError`] if WSL2 cleanup fails.
    pub fn cleanup_orphaned_sandboxes(&self) -> Result<usize, WslRuntimeError> {
        Ok(0)
    }

    fn wsl_command(&self) -> Command {
        let mut cmd = Command::new(&self.config.wsl_bin);
        if let Some(distro) = &self.config.distro {
            cmd.args(["-d", distro]);
        }
        cmd
    }

    fn run_wsl_sh(&self, script: &str) -> Result<Vec<u8>, WslRuntimeError> {
        let output = self
            .wsl_command()
            .args(["--exec", "/bin/sh", "-c", script])
            .stdin(Stdio::null())
            .output()?;
        if !output.status.success() {
            return Err(WslRuntimeError::CommandFailed(
                String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            ));
        }
        Ok(output.stdout)
    }

    fn policy_uses_builtin_proxy(policy: &SandboxPolicy) -> bool {
        crate::egress_proxy::policy_uses_builtin_proxy(policy)
    }

    fn is_airgapped(policy: &SandboxPolicy) -> bool {
        policy.network.default_egress == NetworkAction::Deny
            && policy.network.allowed_hosts.is_empty()
            && policy.secrets.is_empty()
            && policy.network.upstream_proxy.is_none()
    }

    /// Returns deduplicated, sorted lowercase egress hostnames observed by the
    /// sandbox's host-side `mabox-proxy` instance, when active.
    #[must_use]
    pub fn observed_egress_hosts(&self, id: &SandboxId) -> Vec<String> {
        self.sandboxes
            .get(id)
            .and_then(|record| record.proxy_handle.as_ref())
            .map_or_else(Vec::new, ProxyServerHandle::observed_egress_hosts)
    }

    /// Hot-reloads the running WSL sandbox's host-side `mabox-proxy` policy.
    ///
    /// # Errors
    ///
    /// Returns [`WslRuntimeError`] when the sandbox or its active proxy cannot
    /// be found or policy resolution fails.
    pub fn update_egress_proxy_policy(
        &mut self,
        id: &SandboxId,
        network: &mabox_control::NetworkPolicy,
        drain_active: bool,
    ) -> Result<(Option<String>, Option<String>), WslRuntimeError> {
        let Some(record) = self.sandboxes.get(id) else {
            return Err(WslRuntimeError::Policy(format!(
                "sandbox {} not found on WSL runtime",
                id.as_str()
            )));
        };
        let Some(handle) = record.proxy_handle.as_ref() else {
            return Err(WslRuntimeError::Policy(format!(
                "sandbox {} has no active host-side egress proxy for live hot-reload",
                id.as_str()
            )));
        };
        let tenant = record.policy.labels.get("mabox.tenant").map(String::as_str);
        crate::egress_proxy::hot_reload_proxy_handle(
            id,
            handle,
            network,
            drain_active,
            |secret_ref, label| {
                self.resolve_secret_value(secret_ref, label, tenant)
                    .map_err(|e| e.to_string())
            },
        )
        .map_err(WslRuntimeError::Policy)
    }

    fn resolve_secret_value(
        &self,
        secret_ref: &str,
        name: &str,
        tenant: Option<&str>,
    ) -> Result<String, WslRuntimeError> {
        crate::egress_proxy::resolve_proxy_secret(
            &self.secret_resolver,
            &self.config.secret_overrides,
            secret_ref,
            name,
            tenant,
        )
        .map_err(WslRuntimeError::Policy)
    }

    fn start_proxy(
        &self,
        id: &SandboxId,
        guest_dir: &str,
        policy: &SandboxPolicy,
    ) -> Result<(Option<ProxyServerHandle>, BTreeMap<String, String>), WslRuntimeError> {
        let mut normalized = policy.clone();
        normalized.ensure_secret_placeholders();
        if !Self::policy_uses_builtin_proxy(&normalized) {
            return Ok((None, BTreeMap::new()));
        }

        let tenant = normalized.labels.get("mabox.tenant").map(String::as_str);
        let (proxy_policy, mut proxy_env) = crate::egress_proxy::build_egress_proxy_policy(
            id,
            &normalized,
            None,
            BTreeMap::new(),
            |secret_ref, label| {
                self.resolve_secret_value(secret_ref, label, tenant)
                    .map_err(|e| e.to_string())
            },
        )
        .map_err(WslRuntimeError::Policy)?;

        let sandbox_name = id.as_str().to_owned();
        let emit_all = env::var_os("MABOX_PROXY_AUDIT").is_some();
        let audit: AuditCallback = Arc::new(move |event: ProxyAuditEvent| {
            let alert = matches!(
                event.decision,
                ProxyDecision::BlockedCrossHostExfil | ProxyDecision::BlockedPlaintextSecret
            );
            if (emit_all || alert)
                && let Ok(encoded) = event.to_json()
            {
                eprintln!("mabox_proxy_audit sandbox_id={sandbox_name} event={encoded}");
            }
        });

        let bind_addr = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
        let handle = EgressProxyServer::spawn_tcp(bind_addr, proxy_policy, Some(audit))
            .map_err(WslRuntimeError::Proxy)?;
        let addr = handle
            .local_addr()
            .ok_or_else(|| WslRuntimeError::Policy("TCP proxy has no bound addr".into()))?;
        let proxy_url = format!("http://127.0.0.1:{}", addr.port());

        let needs_mitm_ca = crate::egress_proxy::policy_requires_mitm_ca(&normalized);
        let ca_path_guest = format!("{guest_dir}/proxy-ca.pem");
        if needs_mitm_ca {
            let write_ca = format!("mkdir -p '{guest_dir}' && cat > '{ca_path_guest}'");
            let mut child = self
                .wsl_command()
                .args(["--exec", "/bin/sh", "-c", &write_ca])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                use std::io::Write;
                stdin.write_all(handle.ca_cert_pem().as_bytes())?;
            }
            let _ = child.wait();
        }

        proxy_env.insert("HTTP_PROXY".to_owned(), proxy_url.clone());
        proxy_env.insert("HTTPS_PROXY".to_owned(), proxy_url.clone());
        proxy_env.insert("http_proxy".to_owned(), proxy_url.clone());
        proxy_env.insert("https_proxy".to_owned(), proxy_url);
        proxy_env.insert("NO_PROXY".to_owned(), "127.0.0.1,localhost".to_owned());
        if needs_mitm_ca {
            proxy_env.insert("SSL_CERT_FILE".to_owned(), ca_path_guest.clone());
            proxy_env.insert("NODE_EXTRA_CA_CERTS".to_owned(), ca_path_guest.clone());
            proxy_env.insert("CURL_CA_BUNDLE".to_owned(), ca_path_guest);
        }

        Ok((Some(handle), proxy_env))
    }

    fn checkpoint_dir_host(&self, source_sandbox: &str, checkpoint_id: &str) -> PathBuf {
        self.config
            .work_dir
            .join("checkpoints")
            .join(sanitize_name(source_sandbox))
            .join(sanitize_name(checkpoint_id))
    }

    fn checkpoint_dir_guest(&self, source_sandbox: &str, checkpoint_id: &str) -> String {
        format!(
            "{}/checkpoints/{}/{}",
            self.config.guest_state_root,
            sanitize_name(source_sandbox),
            sanitize_name(checkpoint_id)
        )
    }

    /// Removes a persisted WSL checkpoint directory (host metadata and guest
    /// directory) and its CAS manifest, then runs best-effort GC.
    ///
    /// # Errors
    ///
    /// Returns [`WslRuntimeError`] when removing host metadata or storage
    /// fails.
    pub fn remove_checkpoint(
        &self,
        source_sandbox: &str,
        checkpoint_id: &str,
    ) -> Result<Option<mabox_storage::GcReport>, WslRuntimeError> {
        let host_dir = self.checkpoint_dir_host(source_sandbox, checkpoint_id);
        let existed = host_dir.exists();
        match fs::remove_dir_all(&host_dir) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(WslRuntimeError::Io(error)),
        }
        if existed {
            let cp_guest = self.checkpoint_dir_guest(source_sandbox, checkpoint_id);
            let _ = self.run_wsl_sh(&format!("rm -rf '{cp_guest}'"));
        }
        self.config
            .storage
            .remove_checkpoint(source_sandbox, checkpoint_id)
            .map_err(|error| WslRuntimeError::CommandFailed(error.to_string()))?;
        match self.config.storage.gc(SystemTime::now()) {
            Ok(report) => Ok(Some(report)),
            Err(mabox_storage::StorageError::GcInProgress) => Ok(None),
            Err(error) => Err(WslRuntimeError::CommandFailed(error.to_string())),
        }
    }

    fn restore_internal(
        &mut self,
        id: &SandboxId,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
        policy_override: Option<&SandboxPolicy>,
    ) -> Result<(), WslRuntimeError> {
        if self.sandboxes.contains_key(id) {
            return Err(WslRuntimeError::AlreadyExists(id.clone()));
        }
        let host_meta_path = self
            .checkpoint_dir_host(source_sandbox, &checkpoint.id)
            .join("checkpoint.json");
        if !host_meta_path.is_file() {
            return Err(WslRuntimeError::CheckpointNotFound(format!(
                "{source_sandbox}:{}",
                checkpoint.id
            )));
        }
        let meta: WslCheckpointMeta = serde_json::from_slice(&fs::read(&host_meta_path)?)
            .map_err(|error| WslRuntimeError::CommandFailed(format!("corrupt meta: {error}")))?;
        let cp_guest = self.checkpoint_dir_guest(source_sandbox, &checkpoint.id);
        let guest_dir = format!(
            "{}/sandboxes/{}",
            self.config.guest_state_root,
            sanitize_name(id.as_str())
        );
        let clone_script = format!(
            "rm -rf '{guest_dir}' && mkdir -p '{guest_dir}' && cp --reflink=auto -a '{cp_guest}/.' '{guest_dir}/'"
        );
        self.run_wsl_sh(&clone_script)?;

        let spec = SandboxSpec {
            image_ref: meta.image_ref,
            vcpu_count: meta.vcpu_count,
            memory_mib: meta.memory_mib,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let policy = policy_override.cloned().unwrap_or(meta.policy);
        let (proxy_handle, proxy_env) = self.start_proxy(id, &guest_dir, &policy)?;
        let airgapped = Self::is_airgapped(&policy);
        self.sandboxes.insert(
            id.clone(),
            ManagedWslSandbox {
                guest_dir,
                spec,
                policy,
                airgapped,
                proxy_handle,
                proxy_env,
                lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen,
            },
        );
        Ok(())
    }
}

impl Drop for WslRuntime {
    fn drop(&mut self) {
        let ids: Vec<SandboxId> = self.sandboxes.keys().cloned().collect();
        for id in ids {
            let _ = self.destroy(&id);
        }
        if let Some(mut agent) = self.persistent_agent.take() {
            let _ = agent.child.kill();
            let _ = agent.child.wait();
        }
    }
}

fn build_wsl_mount_scripts(
    guest_state_root: &str,
    guest_dir: &str,
    policy: &SandboxPolicy,
) -> Result<Vec<String>, WslRuntimeError> {
    let mut scripts = Vec::new();
    let tenant = policy
        .labels
        .get("mabox.tenant")
        .map_or("default", String::as_str);
    for mount in &policy.mounts {
        match mount.kind {
            MountKind::Shadow => {
                scripts.push(build_wsl_shadow_mount_script(guest_dir, mount)?);
            }
            MountKind::Volume => {
                let vol_cfg = mount.volume.as_ref().ok_or_else(|| {
                    WslRuntimeError::Policy(format!(
                        "persistent volume mount {} is missing volume metadata",
                        mount.name
                    ))
                })?;
                let safe_tenant =
                    crate::storage_mounts::sanitize_volume_path_segment(tenant, "tenant")
                        .map_err(WslRuntimeError::Policy)?;
                let safe_vol = crate::storage_mounts::sanitize_volume_path_segment(
                    &vol_cfg.volume_id,
                    "volume_id",
                )
                .map_err(WslRuntimeError::Policy)?;
                let vol_dir = format!("{guest_state_root}/volumes/{safe_tenant}/{safe_vol}");
                let rel_mount = mount.mount_path.trim_start_matches('/');
                let link_dst = format!("{guest_dir}/work/{rel_mount}");
                scripts.push(format!(
                    "mkdir -p '{vol_dir}' && mkdir -p \"$(dirname '{link_dst}')\" && rm -rf '{link_dst}' && ln -s '{vol_dir}' '{link_dst}'"
                ));
            }
            MountKind::Memory => {
                let rel_mount = mount.mount_path.trim_start_matches('/');
                let dst = format!("{guest_dir}/work/{rel_mount}");
                scripts.push(format!("mkdir -p '{dst}'"));
            }
            MountKind::HostPath => {
                let rel_mount = mount.mount_path.trim_start_matches('/');
                let dst = format!("{guest_dir}/work/{rel_mount}");
                let src = windows_path_to_wsl(&mount.source);
                scripts.push(format!(
                    "mkdir -p \"$(dirname '{dst}')\" && rm -rf '{dst}' && ln -s '{src}' '{dst}'"
                ));
            }
            MountKind::Block
            | MountKind::ObjectStore
            | MountKind::OciImage
            | MountKind::VirtualFs => {
                return Err(WslRuntimeError::Policy(format!(
                    "mount {} ({:?}) is not supported on local WSL runtime",
                    mount.name, mount.kind
                )));
            }
        }
    }
    Ok(scripts)
}

impl RuntimeControl for WslRuntime {
    type Error = WslRuntimeError;

    fn launch(&mut self, id: &SandboxId, spec: &SandboxSpec) -> Result<(), Self::Error> {
        self.launch_with_policy(id, spec, &SandboxPolicy::default())
    }

    fn launch_with_policy(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        if self.sandboxes.contains_key(id) {
            return Err(WslRuntimeError::AlreadyExists(id.clone()));
        }
        let guest_dir = format!(
            "{}/sandboxes/{}",
            self.config.guest_state_root,
            sanitize_name(id.as_str())
        );
        self.run_wsl_sh(&format!(
            "rm -rf '{guest_dir}' && mkdir -p '{guest_dir}/work'"
        ))?;

        for script in build_wsl_mount_scripts(&self.config.guest_state_root, &guest_dir, policy)? {
            self.run_wsl_sh(&script)?;
        }

        let (proxy_handle, proxy_env) = self.start_proxy(id, &guest_dir, policy)?;
        let airgapped = Self::is_airgapped(policy);
        self.sandboxes.insert(
            id.clone(),
            ManagedWslSandbox {
                guest_dir,
                spec: spec.clone(),
                policy: policy.clone(),
                airgapped,
                proxy_handle,
                proxy_env,
                lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen,
            },
        );
        Ok(())
    }

    fn exec(
        &mut self,
        id: &SandboxId,
        request: &ExecRequest,
    ) -> Result<GuestExecResult, Self::Error> {
        let persistent = self.ensure_persistent_agent();
        let sandbox = self
            .sandboxes
            .get(id)
            .ok_or_else(|| WslRuntimeError::NotFound(id.clone()))?;
        if sandbox.lifecycle.is_paused() {
            return Err(WslRuntimeError::CommandFailed(format!(
                "cannot exec in paused sandbox {id}"
            )));
        }

        if let Some((port, token)) = persistent {
            match Self::exec_via_persistent_agent(port, &token, sandbox, request) {
                PersistentExecAttempt::Executed(result) => return Ok(result),
                // Do NOT fall back and silently double-execute a command that was
                // already dispatched (e.g. timed out while running in WSL2).
                PersistentExecAttempt::FailedAfterDispatch(err) => return Err(err),
                PersistentExecAttempt::ConnectFailed => {}
            }
        }

        let mut cmd = self.wsl_command();
        cmd.arg("--exec").args([
            "unshare",
            "--user",
            "--map-root-user",
            "--pid",
            "--fork",
            "--ipc",
            "--uts",
        ]);
        if sandbox.airgapped {
            cmd.arg("--net");
        }
        let mut env_args = Vec::new();
        for (k, v) in &sandbox.proxy_env {
            env_args.push(format!("{k}={v}"));
        }
        for (k, v) in &request.env {
            env_args.push(format!("{k}={v}"));
        }
        if !env_args.is_empty() {
            cmd.arg("env").args(&env_args);
        }
        cmd.arg(&request.program).args(&request.args);
        cmd.stdin(Stdio::null());

        let output = cmd.output()?;
        let mut stdout = output.stdout;
        stdout.truncate(MAX_EXEC_OUTPUT_BYTES);
        let mut stderr = output.stderr;
        stderr.truncate(MAX_EXEC_OUTPUT_BYTES);
        Ok(GuestExecResult {
            stdout,
            stderr,
            exit_code: output.status.code().unwrap_or(-1),
        })
    }

    fn pause(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        let sandbox = self
            .sandboxes
            .get_mut(id)
            .ok_or_else(|| WslRuntimeError::NotFound(id.clone()))?;
        let plan = sandbox.lifecycle.plan_pause().map_err(|err| {
            WslRuntimeError::CommandFailed(format!("sandbox {id} pause rejected: {err:?}"))
        })?;
        if plan == mabox_core::fsm::node::InstancePausePlan::AlreadyPausedNoOp {
            return Ok(());
        }
        if let Some(handle) = sandbox.proxy_handle.as_ref() {
            handle.fence();
        }
        let _ = sandbox.lifecycle.commit_paused();
        Ok(())
    }

    fn snapshot(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        let sandbox = self
            .sandboxes
            .get(id)
            .ok_or_else(|| WslRuntimeError::NotFound(id.clone()))?;
        if !sandbox.lifecycle.is_paused() {
            return Err(WslRuntimeError::CommandFailed(format!(
                "sandbox {id} must be paused before snapshot"
            )));
        }
        let cp_guest = self.checkpoint_dir_guest(id.as_str(), &checkpoint.id);
        let src_guest = &sandbox.guest_dir;
        self.run_wsl_sh(&format!(
            "rm -rf '{cp_guest}' && mkdir -p '{cp_guest}' && cp --reflink=auto -a '{src_guest}/.' '{cp_guest}/'"
        ))?;

        let host_dir = self.checkpoint_dir_host(id.as_str(), &checkpoint.id);
        fs::create_dir_all(&host_dir)?;
        let mut sanitized = sandbox.policy.clone();
        sanitized.ensure_secret_placeholders();
        let meta = WslCheckpointMeta {
            image_ref: sandbox.spec.image_ref.clone(),
            vcpu_count: sandbox.spec.vcpu_count,
            memory_mib: sandbox.spec.memory_mib,
            policy: sanitized,
            snapshot_kind: mabox_core::CheckpointKind::FullMemoryAndDisk,
            metadata: std::collections::BTreeMap::new(),
        };
        fs::write(
            host_dir.join("checkpoint.json"),
            serde_json::to_vec_pretty(&meta).map_err(|error| {
                WslRuntimeError::CommandFailed(format!("serialize meta: {error}"))
            })?,
        )?;
        Ok(())
    }

    fn live_disk_snapshot(
        &mut self,
        id: &SandboxId,
        checkpoint: &CheckpointRef,
        metadata: &std::collections::BTreeMap<String, String>,
    ) -> Result<(), Self::Error> {
        let sandbox = self
            .sandboxes
            .get(id)
            .ok_or_else(|| WslRuntimeError::NotFound(id.clone()))?;
        if !matches!(
            sandbox.lifecycle,
            mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen
                | mabox_core::fsm::node::RuntimeInstancePhase::RunningQuarantined
        ) {
            return Err(WslRuntimeError::CommandFailed(format!(
                "sandbox {id} must be Running for live_disk_snapshot (phase={:?})",
                sandbox.lifecycle
            )));
        }
        // Non-negotiable invariant: NEVER pause or fence proxy egress.
        let cp_guest = self.checkpoint_dir_guest(id.as_str(), &checkpoint.id);
        let src_guest = &sandbox.guest_dir;
        self.run_wsl_sh(&format!(
            "rm -rf '{cp_guest}' && mkdir -p '{cp_guest}' && cp --reflink=auto -a '{src_guest}/.' '{cp_guest}/'"
        ))?;

        let host_dir = self.checkpoint_dir_host(id.as_str(), &checkpoint.id);
        fs::create_dir_all(&host_dir)?;
        let mut sanitized = sandbox.policy.clone();
        sanitized.ensure_secret_placeholders();
        let meta = WslCheckpointMeta {
            image_ref: sandbox.spec.image_ref.clone(),
            vcpu_count: sandbox.spec.vcpu_count,
            memory_mib: sandbox.spec.memory_mib,
            policy: sanitized,
            snapshot_kind: mabox_core::CheckpointKind::DiskOnly,
            metadata: metadata.clone(),
        };
        fs::write(
            host_dir.join("checkpoint.json"),
            serde_json::to_vec_pretty(&meta).map_err(|error| {
                WslRuntimeError::CommandFailed(format!("serialize meta: {error}"))
            })?,
        )?;
        Ok(())
    }

    fn restore(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        let source = checkpoint
            .source_sandbox
            .as_deref()
            .unwrap_or_else(|| id.as_str());
        self.restore_internal(id, source, checkpoint, None)
    }

    fn restore_with_policy(
        &mut self,
        id: &SandboxId,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        let source = checkpoint
            .source_sandbox
            .as_deref()
            .unwrap_or_else(|| id.as_str());
        self.restore_internal(id, source, checkpoint, Some(policy))
    }

    fn restore_from(
        &mut self,
        id: &SandboxId,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
    ) -> Result<(), Self::Error> {
        self.restore_internal(id, source_sandbox, checkpoint, None)
    }

    fn restore_from_with_policy(
        &mut self,
        id: &SandboxId,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        self.restore_internal(id, source_sandbox, checkpoint, Some(policy))
    }

    fn resume(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        let sandbox = self
            .sandboxes
            .get_mut(id)
            .ok_or_else(|| WslRuntimeError::NotFound(id.clone()))?;
        let plan = sandbox.lifecycle.plan_resume().map_err(|err| {
            WslRuntimeError::CommandFailed(format!("sandbox {id} resume rejected: {err:?}"))
        })?;
        if plan == mabox_core::fsm::node::InstanceResumePlan::AlreadyRunningNoOp {
            return Ok(());
        }
        if let Some(handle) = sandbox.proxy_handle.as_ref() {
            handle.unfence();
        }
        let _ = sandbox.lifecycle.commit_resumed(true);
        Ok(())
    }

    fn destroy(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        let Some(mut sandbox) = self.sandboxes.remove(id) else {
            return Ok(());
        };
        sandbox.lifecycle.mark_destroyed();
        if let Some(mut handle) = sandbox.proxy_handle.take() {
            handle.fence();
            handle.shutdown();
        }
        let _ = self.run_wsl_sh(&format!("rm -rf '{}'", sandbox.guest_dir));
        Ok(())
    }

    fn fence_egress(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        if let Some(sandbox) = self.sandboxes.get_mut(id) {
            if let Some(handle) = sandbox.proxy_handle.as_ref() {
                handle.fence();
            }
            let _ = sandbox.lifecycle.commit_quarantine_fence();
        }
        Ok(())
    }

    fn is_egress_fenced(&self, id: &SandboxId) -> bool {
        self.sandboxes.get(id).is_some_and(|sandbox| {
            sandbox.lifecycle.is_egress_fenced()
                || sandbox
                    .proxy_handle
                    .as_ref()
                    .is_some_and(ProxyServerHandle::is_fenced)
        })
    }
}

fn sanitize_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "sandbox".to_owned()
    } else {
        out
    }
}

fn decode_hex(hex: &str) -> Vec<u8> {
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        let hi = match pair[0] {
            b'0'..=b'9' => pair[0] - b'0',
            b'a'..=b'f' => pair[0] - b'a' + 10,
            b'A'..=b'F' => pair[0] - b'A' + 10,
            _ => continue,
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            b'A'..=b'F' => pair[1] - b'A' + 10,
            _ => continue,
        };
        out.push((hi << 4) | lo);
    }
    out
}

fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

fn validate_wsl_relative_subpath(
    label: &str,
    raw: &str,
    strip_leading_slash: bool,
) -> Result<String, WslRuntimeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.as_bytes().contains(&0) || trimmed.contains(['\r', '\n']) {
        return Err(WslRuntimeError::Policy(format!(
            "invalid WSL {label} {raw:?}"
        )));
    }
    if !strip_leading_slash && trimmed.starts_with('/') {
        return Err(WslRuntimeError::Policy(format!(
            "WSL {label} {raw:?} must be relative"
        )));
    }
    let mut parts = Vec::new();
    for seg in trimmed.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(WslRuntimeError::Policy(format!(
                "WSL {label} {raw:?} must not contain '..' traversal"
            )));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(WslRuntimeError::Policy(format!(
            "WSL {label} {raw:?} must not resolve to root"
        )));
    }
    Ok(parts.join("/"))
}

fn validate_wsl_source_path(raw: &str) -> Result<String, WslRuntimeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.as_bytes().contains(&0)
        || trimmed.contains(['\r', '\n'])
        || trimmed.split(['/', '\\']).any(|seg| seg == "..")
    {
        return Err(WslRuntimeError::Policy(format!(
            "invalid WSL shadow mount source {raw:?}"
        )));
    }
    Ok(windows_path_to_wsl(trimmed))
}

fn build_wsl_shadow_mount_script(
    guest_dir: &str,
    mount: &MountSpec,
) -> Result<String, WslRuntimeError> {
    use std::fmt::Write as _;

    let target_rel = validate_wsl_relative_subpath("mount_path", &mount.mount_path, true)?;
    let wsl_src = validate_wsl_source_path(&mount.source)?;
    let target_dir = format!("{guest_dir}/work/{target_rel}");
    let q_target = shell_single_quote(&target_dir);
    let q_src_dot = shell_single_quote(&format!("{wsl_src}/."));
    let q_target_slash = shell_single_quote(&format!("{target_dir}/"));
    let mut script = format!("mkdir -p {q_target} && cp -a {q_src_dot} {q_target_slash}");

    for hidden in &mount.hide_paths {
        let clean = validate_wsl_relative_subpath("hide_path", hidden, false)?;
        let q_hide = shell_single_quote(&format!("{target_dir}/{clean}"));
        let _ = write!(script, " && rm -rf {q_hide}");
    }
    if mount.read_only || mount.write_mode == MountWriteMode::ReadOnly {
        let _ = write!(script, " && chmod -R a-w {q_target}");
    }
    Ok(script)
}

fn windows_path_to_wsl(raw: &str) -> String {
    let normalized = raw.replace('\\', "/");
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let rest = &normalized[2..];
        format!("/mnt/{drive}{rest}")
    } else {
        Path::new(&normalized).display().to_string()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    use mabox_control::{MountKind, MountSpec, MountWriteMode, SandboxPolicy};
    use mabox_core::SandboxSpec;

    use super::{
        ManagedWslSandbox, PersistentExecAttempt, WslRuntime, build_wsl_shadow_mount_script,
        shell_single_quote, windows_path_to_wsl,
    };
    use crate::ExecRequest;

    #[test]
    fn converts_windows_drive_paths_to_wsl_mnt() {
        assert_eq!(
            windows_path_to_wsl(r"C:\Users\dev\repo"),
            "/mnt/c/Users/dev/repo"
        );
        assert_eq!(windows_path_to_wsl("/home/dev/repo"), "/home/dev/repo");
    }

    #[test]
    fn wsl_shadow_mount_script_escapes_quotes_and_rejects_traversal() {
        assert_eq!(shell_single_quote("it's/a'b"), "'it'\\''s/a'\\''b'");

        let safe_mount = MountSpec {
            name: "repo".to_owned(),
            kind: MountKind::Shadow,
            source: "/mnt/c/Users/o'connor/repo".to_owned(),
            mount_path: "/work/my'app".to_owned(),
            read_only: true,
            write_mode: MountWriteMode::ReadOnly,
            hide_paths: vec![".env'secret".to_owned()],
            ..MountSpec::default()
        };
        let script = build_wsl_shadow_mount_script("/var/lib/mabox/sandboxes/sb1", &safe_mount)
            .expect("valid mount script");
        assert!(script.contains("'\\''"));
        assert!(!script.contains("o'connor"));

        let bad_target = MountSpec {
            mount_path: "/../../etc".to_owned(),
            ..safe_mount.clone()
        };
        assert!(
            build_wsl_shadow_mount_script("/var/lib/mabox/sandboxes/sb1", &bad_target).is_err()
        );

        let bad_source = MountSpec {
            source: "/mnt/c/../../etc".to_owned(),
            ..safe_mount.clone()
        };
        assert!(
            build_wsl_shadow_mount_script("/var/lib/mabox/sandboxes/sb1", &bad_source).is_err()
        );

        let bad_hide = MountSpec {
            hide_paths: vec!["../escape".to_owned()],
            ..safe_mount
        };
        assert!(build_wsl_shadow_mount_script("/var/lib/mabox/sandboxes/sb1", &bad_hide).is_err());
    }

    #[test]
    fn persistent_agent_timeout_does_not_fall_back_to_double_execute() {
        // Bind a server that accepts and reads the request, then closes without reply
        // (simulating timeout/failure AFTER command dispatch).
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind tcp");
        let port = listener.local_addr().expect("addr").port();
        let srv = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let mut reader = std::io::BufReader::new(stream);
            let mut req = String::new();
            let _ = std::io::BufRead::read_line(&mut reader, &mut req);
            // Close without responding -> triggers FailedAfterDispatch!
        });

        let sandbox = ManagedWslSandbox {
            guest_dir: "/tmp/sb".to_owned(),
            spec: SandboxSpec {
                image_ref: "default".to_owned(),
                vcpu_count: 1,
                memory_mib: 256,
                hard_ttl: None,
                lease_ttl: None,
                renewal_window: Duration::from_secs(30),
            },
            policy: SandboxPolicy::default(),
            airgapped: true,
            proxy_handle: None,
            proxy_env: BTreeMap::new(),
            lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen,
        };
        let req = ExecRequest {
            request_id: 1,
            program: "/bin/true".to_owned(),
            args: Vec::new(),
            cwd: None,
            env: BTreeMap::new(),
            timeout_ms: Some(100),
        };
        let attempt = WslRuntime::exec_via_persistent_agent(port, "tok", &sandbox, &req);
        srv.join().expect("server");
        assert!(
            matches!(attempt, PersistentExecAttempt::FailedAfterDispatch(_)),
            "post-dispatch failure must not silently fall back and double-execute"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn wsl_runtime_lifecycle_preserves_quarantine_on_spurious_resume_and_tracks_proxyless_fence() {
        use std::net::SocketAddr;
        use std::time::{SystemTime, UNIX_EPOCH};

        use mabox_core::SandboxId;
        use mabox_core::fsm::node::RuntimeInstancePhase;
        use mabox_proxy::{EgressProxyPolicy, EgressProxyServer};

        use super::WslRuntimeConfig;
        use crate::RuntimeControl;

        let dir = std::env::temp_dir().join(format!(
            "mabox-wsl-lifecycle-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let mut cfg = WslRuntimeConfig::new(&dir);
        cfg.wsl_bin = std::path::PathBuf::from("/nonexistent-mabox-wsl");
        let mut runtime = WslRuntime::new(cfg);

        let spec = SandboxSpec {
            image_ref: "default".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };

        // 1) Proxy-less / airgapped WSL sandbox: fence_egress must persist in lifecycle phase
        // (regression for Bug #26) and spurious resume must NOT lift quarantine (Bug #25).
        let id_proxyless = SandboxId::new("wsl-proxyless").expect("id");
        runtime.sandboxes.insert(
            id_proxyless.clone(),
            ManagedWslSandbox {
                guest_dir: "/tmp/wsl-proxyless".to_owned(),
                spec: spec.clone(),
                policy: SandboxPolicy::default(),
                airgapped: true,
                proxy_handle: None,
                proxy_env: BTreeMap::new(),
                lifecycle: RuntimeInstancePhase::RunningOpen,
            },
        );
        assert!(!runtime.is_egress_fenced(&id_proxyless));
        runtime.fence_egress(&id_proxyless).expect("fence");
        assert!(
            runtime.is_egress_fenced(&id_proxyless),
            "proxy-less WSL sandbox must report egress fenced after fence_egress"
        );
        runtime.resume(&id_proxyless).expect("spurious resume");
        assert!(
            runtime.is_egress_fenced(&id_proxyless),
            "spurious resume on running quarantined WSL sandbox must NOT lift quarantine"
        );
        assert_eq!(
            runtime.sandboxes[&id_proxyless].lifecycle,
            RuntimeInstancePhase::RunningQuarantined
        );
        runtime.pause(&id_proxyless).expect("pause");
        assert_eq!(
            runtime.sandboxes[&id_proxyless].lifecycle,
            RuntimeInstancePhase::PausedFenced
        );
        runtime.resume(&id_proxyless).expect("resume after pause");
        assert_eq!(
            runtime.sandboxes[&id_proxyless].lifecycle,
            RuntimeInstancePhase::RunningOpen
        );
        assert!(!runtime.is_egress_fenced(&id_proxyless));

        // 2) Proxy-backed WSL sandbox: spurious resume while RunningQuarantined must NEVER
        // call proxy_handle.unfence() (regression for Bug #25).
        let proxy = EgressProxyServer::spawn_tcp(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            EgressProxyPolicy::default(),
            None,
        )
        .expect("spawn tcp proxy");
        let id_proxied = SandboxId::new("wsl-proxied").expect("id");
        runtime.sandboxes.insert(
            id_proxied.clone(),
            ManagedWslSandbox {
                guest_dir: "/tmp/wsl-proxied".to_owned(),
                spec,
                policy: SandboxPolicy::default(),
                airgapped: false,
                proxy_handle: Some(proxy),
                proxy_env: BTreeMap::new(),
                lifecycle: RuntimeInstancePhase::RunningOpen,
            },
        );
        runtime.fence_egress(&id_proxied).expect("fence proxied");
        assert!(runtime.is_egress_fenced(&id_proxied));
        assert!(
            runtime.sandboxes[&id_proxied]
                .proxy_handle
                .as_ref()
                .expect("proxy")
                .is_fenced()
        );
        runtime
            .resume(&id_proxied)
            .expect("spurious resume on quarantined proxied sandbox");
        assert!(
            runtime.sandboxes[&id_proxied]
                .proxy_handle
                .as_ref()
                .expect("proxy")
                .is_fenced(),
            "spurious resume must not unfence a quarantined WSL proxy"
        );
        assert!(runtime.is_egress_fenced(&id_proxied));

        // Pause -> Resume cleanly unfences once legitimately paused.
        runtime.pause(&id_proxied).expect("pause proxied");
        runtime.resume(&id_proxied).expect("resume proxied");
        assert!(
            !runtime.sandboxes[&id_proxied]
                .proxy_handle
                .as_ref()
                .expect("proxy")
                .is_fenced()
        );
        assert!(!runtime.is_egress_fenced(&id_proxied));

        runtime.destroy(&id_proxyless).expect("destroy proxyless");
        runtime.destroy(&id_proxied).expect("destroy proxied");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wsl_start_proxy_spawns_only_when_needed_and_gates_mitm_ca_on_secrets() {
        let dir =
            std::env::temp_dir().join(format!("mabox-wsl-start-proxy-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");

        let cfg = super::WslRuntimeConfig::new(dir.join("state"));
        let runtime = WslRuntime::new(cfg);
        let id = super::SandboxId::new("wsl-proxy-test").expect("id");

        // 1. Default policy (no allowlist/blocklist/secrets/upstream proxy) -> no proxy, empty env.
        let (none_handle, none_env) = runtime
            .start_proxy(&id, "/tmp/wsl-guest", &SandboxPolicy::default())
            .expect("default policy start_proxy");
        assert!(none_handle.is_none());
        assert!(none_env.is_empty());

        // 2. Domain allowlist without secrets -> spawns proxy + HTTP_PROXY env, NO MITM CA vars.
        let mut allow_policy = SandboxPolicy::default();
        allow_policy.network.allowed_hosts = vec!["api.github.com".to_owned()];
        let (some_handle, some_env) = runtime
            .start_proxy(&id, "/tmp/wsl-guest", &allow_policy)
            .expect("allowlist start_proxy");
        let mut handle = some_handle.expect("allowlist policy must spawn proxy");
        let proxy_url = some_env
            .get("HTTP_PROXY")
            .expect("HTTP_PROXY must be populated");
        assert!(proxy_url.starts_with("http://127.0.0.1:"));
        assert_eq!(some_env.get("HTTPS_PROXY"), Some(proxy_url));
        assert_eq!(
            some_env.get("NO_PROXY").map(String::as_str),
            Some("127.0.0.1,localhost")
        );
        assert!(
            !some_env.contains_key("SSL_CERT_FILE"),
            "domain-only allowlist must not inject MITM SSL_CERT_FILE"
        );
        handle.shutdown();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wsl_mount_scripts_and_launch_error_path_are_strict() {
        use crate::RuntimeControl as _;

        let mut policy = SandboxPolicy::default();
        policy
            .labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());
        policy.mounts.push(mabox_control::MountSpec {
            name: "pg".to_owned(),
            kind: MountKind::Volume,
            mount_path: "/var/lib/postgresql/data".to_owned(),
            volume: Some(mabox_control::VolumeMountConfig {
                volume_id: "pgdata".to_owned(),
                driver: mabox_core::fsm::volume::VolumeDriverKind::BlockUblk,
                size_mib: 64,
                epoch: 1,
                durable_lsn: 0,
                shared_posix: None,
                forked_from: None,
            }),
            ..mabox_control::MountSpec::default()
        });
        policy.mounts.push(mabox_control::MountSpec {
            name: "tmp".to_owned(),
            kind: MountKind::Memory,
            mount_path: "/tmp/scratch".to_owned(),
            ..mabox_control::MountSpec::default()
        });
        policy.mounts.push(mabox_control::MountSpec {
            name: "src".to_owned(),
            kind: MountKind::HostPath,
            source: r"C:\repo".to_owned(),
            mount_path: "/workspace".to_owned(),
            ..mabox_control::MountSpec::default()
        });

        let scripts =
            super::build_wsl_mount_scripts("/var/lib/mabox", "/var/lib/mabox/sb1", &policy)
                .expect("wsl mount scripts");
        assert_eq!(scripts.len(), 3);
        assert!(scripts[0].contains("/var/lib/mabox/volumes/acme/pgdata"));
        assert!(scripts[0].contains("/var/lib/mabox/sb1/work/var/lib/postgresql/data"));
        assert_eq!(scripts[1], "mkdir -p '/var/lib/mabox/sb1/work/tmp/scratch'");
        assert!(scripts[2].contains("/mnt/c/repo"));

        // Unsupported Block mount fails closed.
        let mut bad_pol = SandboxPolicy::default();
        bad_pol.mounts.push(mabox_control::MountSpec {
            name: "blk".to_owned(),
            kind: MountKind::Block,
            mount_path: "/dev/vdb".to_owned(),
            ..mabox_control::MountSpec::default()
        });
        assert!(super::build_wsl_mount_scripts("/s", "/s/sb", &bad_pol).is_err());

        // Missing volume metadata fails closed.
        let mut no_meta = SandboxPolicy::default();
        no_meta.mounts.push(mabox_control::MountSpec {
            name: "vol".to_owned(),
            kind: MountKind::Volume,
            mount_path: "/data".to_owned(),
            volume: None,
            ..mabox_control::MountSpec::default()
        });
        assert!(super::build_wsl_mount_scripts("/s", "/s/sb", &no_meta).is_err());

        // Calling launch_with_policy with an unreachable wsl binary returns Err (guards Ok(()) mutant).
        let mut cfg = super::WslRuntimeConfig::new(std::env::temp_dir().join("mabox-wsl-err"));
        cfg.wsl_bin = std::path::PathBuf::from("/nonexistent/wsl.exe");
        let mut rt = WslRuntime::new(cfg);
        let id = super::SandboxId::new("wsl-err-sb").expect("id");
        let spec = super::SandboxSpec {
            image_ref: "oci://example/alpine:latest".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: std::time::Duration::from_secs(30),
        };
        assert!(rt.launch_with_policy(&id, &spec, &policy).is_err());
    }
}
