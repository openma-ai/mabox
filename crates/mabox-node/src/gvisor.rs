//! gVisor-backed runtime support for local integration tests.
//!
//! This backend intentionally keeps the production default unchanged. It is
//! useful when a Linux CI runner has no KVM device but can run `runsc`. The
//! OCI bundle is supplied by the caller and is reused by every container. The
//! runtime state is kept in a separate runsc root directory.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use mabox_core::{SandboxId, SandboxSpec};

use super::{CheckpointRef, ExecRequest, GuestExecResult, RuntimeControl};

/// Configuration for a gVisor `runsc` runtime.
#[derive(Clone, Debug)]
pub struct GVisorRuntimeConfig {
    /// Path to the `runsc` executable.
    pub runsc_bin: PathBuf,
    /// Directory containing OCI bundles. A relative `SandboxSpec::image_ref`
    /// is resolved below this directory. Absolute image references are used
    /// directly.
    pub bundle_root: PathBuf,
    /// runsc state directory passed with `--root`.
    pub state_dir: PathBuf,
    /// Maximum aggregate virtual CPU units accepted by this runtime. A value
    /// of zero disables the aggregate CPU limit.
    pub capacity_vcpus: u32,
    /// Maximum aggregate memory accepted by this runtime. A value of zero
    /// disables the aggregate memory limit.
    pub capacity_memory_mib: u64,
    /// Timeout retained for callers that want a bounded startup policy. The
    /// runsc command itself is still bounded by the caller's process policy.
    pub startup_timeout: Duration,
}

impl GVisorRuntimeConfig {
    /// Creates a configuration with conservative local defaults.
    #[must_use]
    pub fn new(
        runsc_bin: impl Into<PathBuf>,
        bundle_root: impl Into<PathBuf>,
        state_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            runsc_bin: runsc_bin.into(),
            bundle_root: bundle_root.into(),
            state_dir: state_dir.into(),
            capacity_vcpus: std::thread::available_parallelism()
                .map_or(1, std::num::NonZeroUsize::get)
                .try_into()
                .unwrap_or(u32::MAX),
            capacity_memory_mib: 0,
            startup_timeout: Duration::from_secs(10),
        }
    }

    /// Sets the aggregate resource budget used before starting a container.
    #[must_use]
    pub const fn with_capacity(mut self, vcpus: u32, memory_mib: u64) -> Self {
        self.capacity_vcpus = vcpus;
        self.capacity_memory_mib = memory_mib;
        self
    }
}

#[derive(Clone, Debug)]
struct GVisorRecord {
    vcpus: u32,
    memory_mib: u64,
}

/// Errors returned by the gVisor runtime backend.
#[derive(Debug)]
pub enum GVisorRuntimeError {
    /// A host process operation failed before runsc could return a status.
    Io(io::Error),
    /// runsc rejected an operation.
    CommandFailed {
        operation: &'static str,
        status: Option<i32>,
        stderr: String,
    },
    /// The sandbox specification cannot be mapped to an OCI bundle.
    InvalidBundle(String),
    /// The runtime has no capacity for the requested sandbox.
    Capacity {
        requested_vcpus: u32,
        requested_memory_mib: u64,
        available_vcpus: Option<u32>,
        available_memory_mib: Option<u64>,
    },
    /// The operation is not provided by this backend.
    Unsupported(&'static str),
    /// The lifecycle requested a sandbox that is not tracked by this runtime.
    NotFound(SandboxId),
    /// A second launch used an existing sandbox identifier.
    AlreadyExists(SandboxId),
}

impl fmt::Display for GVisorRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "gVisor I/O failed: {error}"),
            Self::CommandFailed {
                operation,
                status,
                stderr,
            } => write!(
                formatter,
                "gVisor {operation} failed status={status:?}: {stderr}"
            ),
            Self::InvalidBundle(message) => write!(formatter, "invalid gVisor bundle: {message}"),
            Self::Capacity {
                requested_vcpus,
                requested_memory_mib,
                available_vcpus,
                available_memory_mib,
            } => write!(
                formatter,
                "gVisor capacity exceeded requested_vcpus={requested_vcpus} requested_memory_mib={requested_memory_mib} available_vcpus={available_vcpus:?} available_memory_mib={available_memory_mib:?}"
            ),
            Self::Unsupported(operation) => {
                write!(formatter, "gVisor does not support {operation}")
            }
            Self::NotFound(id) => write!(formatter, "gVisor sandbox {id} was not found"),
            Self::AlreadyExists(id) => write!(formatter, "gVisor sandbox {id} already exists"),
        }
    }
}

impl std::error::Error for GVisorRuntimeError {}

impl From<io::Error> for GVisorRuntimeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// A `RuntimeControl` implementation backed by gVisor's `runsc` command.
///
/// Create, exec, pause, resume, and destroy map to runsc lifecycle commands.
/// Snapshot and restore return an explicit unsupported error because portable
/// gVisor checkpoint/restore is not available on every CI installation.
#[derive(Debug)]
pub struct GVisorRuntime {
    config: GVisorRuntimeConfig,
    sandboxes: HashMap<SandboxId, GVisorRecord>,
    used_vcpus: u32,
    used_memory_mib: u64,
}

impl GVisorRuntime {
    /// Creates an empty gVisor runtime.
    #[must_use]
    pub fn new(config: GVisorRuntimeConfig) -> Self {
        Self {
            config,
            sandboxes: HashMap::new(),
            used_vcpus: 0,
            used_memory_mib: 0,
        }
    }

    /// Returns the configured runsc state root.
    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.config.state_dir
    }

    /// Returns the OCI bundle selected for a sandbox specification.
    fn bundle_path(&self, spec: &SandboxSpec) -> Result<PathBuf, GVisorRuntimeError> {
        let image = Path::new(&spec.image_ref);
        let bundle = if image.is_absolute() {
            image.to_path_buf()
        } else {
            self.config.bundle_root.join(image)
        };
        if !bundle.is_dir() {
            return Err(GVisorRuntimeError::InvalidBundle(format!(
                "bundle {} is not a directory",
                bundle.display()
            )));
        }
        if !bundle.join("config.json").is_file() {
            return Err(GVisorRuntimeError::InvalidBundle(format!(
                "bundle {} has no config.json",
                bundle.display()
            )));
        }
        Ok(bundle)
    }

    fn reserve(&mut self, spec: &SandboxSpec) -> Result<(u32, u64), GVisorRuntimeError> {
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
            return Err(GVisorRuntimeError::Capacity {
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

    fn release(&mut self, record: &GVisorRecord) {
        self.used_vcpus = self.used_vcpus.saturating_sub(record.vcpus);
        self.used_memory_mib = self.used_memory_mib.saturating_sub(record.memory_mib);
    }

    fn command(&self) -> Command {
        let mut command = Command::new(&self.config.runsc_bin);
        command.arg("--root").arg(&self.config.state_dir);
        command
    }

    fn run_command(
        &self,
        operation: &'static str,
        mut command: Command,
    ) -> Result<Output, GVisorRuntimeError> {
        let output = command.output()?;
        if output.status.success() {
            Ok(output)
        } else {
            Err(GVisorRuntimeError::CommandFailed {
                operation,
                status: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            })
        }
    }

    fn execute(
        &self,
        id: &SandboxId,
        request: &ExecRequest,
    ) -> Result<GuestExecResult, GVisorRuntimeError> {
        let mut command = self.command();
        command.arg("exec");
        if let Some(cwd) = &request.cwd {
            command.arg("--cwd").arg(cwd);
        }
        command
            .arg(id.as_str())
            .arg(&request.program)
            .args(&request.args);
        let output = command.output()?;
        Ok(GuestExecResult {
            stdout: output.stdout,
            stderr: output.stderr,
            exit_code: output.status.code().unwrap_or(-1),
        })
    }
}

impl RuntimeControl for GVisorRuntime {
    type Error = GVisorRuntimeError;

    fn launch(&mut self, id: &SandboxId, spec: &SandboxSpec) -> Result<(), Self::Error> {
        if self.sandboxes.contains_key(id) {
            return Err(GVisorRuntimeError::AlreadyExists(id.clone()));
        }
        let bundle = self.bundle_path(spec)?;
        let (vcpus, memory_mib) = self.reserve(spec)?;
        let mut command = self.command();
        command
            .arg("run")
            .arg("--detach")
            .arg("--bundle")
            .arg(bundle.as_os_str())
            .arg(id.as_str());
        if let Err(error) = self.run_command("launch", command) {
            self.used_vcpus = self.used_vcpus.saturating_sub(vcpus);
            self.used_memory_mib = self.used_memory_mib.saturating_sub(memory_mib);
            return Err(error);
        }
        self.sandboxes
            .insert(id.clone(), GVisorRecord { vcpus, memory_mib });
        Ok(())
    }

    fn exec(
        &mut self,
        id: &SandboxId,
        request: &ExecRequest,
    ) -> Result<GuestExecResult, Self::Error> {
        if !self.sandboxes.contains_key(id) {
            return Err(GVisorRuntimeError::NotFound(id.clone()));
        }
        self.execute(id, request)
    }

    fn pause(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        if !self.sandboxes.contains_key(id) {
            return Err(GVisorRuntimeError::NotFound(id.clone()));
        }
        let mut command = self.command();
        command.arg("pause").arg(id.as_str());
        self.run_command("pause", command).map(|_| ())
    }

    fn snapshot(
        &mut self,
        _id: &SandboxId,
        _checkpoint: &CheckpointRef,
    ) -> Result<(), Self::Error> {
        Err(GVisorRuntimeError::Unsupported("snapshot"))
    }

    fn restore(&mut self, _id: &SandboxId, _checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        Err(GVisorRuntimeError::Unsupported("restore"))
    }

    fn resume(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        if !self.sandboxes.contains_key(id) {
            return Err(GVisorRuntimeError::NotFound(id.clone()));
        }
        let mut command = self.command();
        command.arg("resume").arg(id.as_str());
        self.run_command("resume", command).map(|_| ())
    }

    fn destroy(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        let record = self
            .sandboxes
            .get(id)
            .cloned()
            .ok_or_else(|| GVisorRuntimeError::NotFound(id.clone()))?;
        let mut kill = self.command();
        kill.arg("kill").arg(id.as_str()).arg("KILL");
        self.run_command("destroy", kill)?;
        let mut delete = self.command();
        delete.arg("delete").arg(id.as_str());
        if let Err(error) = self.run_command("delete", delete) {
            return Err(error);
        }
        self.sandboxes.remove(id);
        self.release(&record);
        Ok(())
    }
}
