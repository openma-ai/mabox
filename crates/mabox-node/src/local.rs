//! Lightweight local runtime and deterministic chaos harness.
//!
//! `InMemoryRuntime` deliberately models lifecycle behavior without starting a
//! process or allocating a VM. It is intended for high-volume integration and
//! state-machine tests. It must never be used as a production isolation
//! boundary.

use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use mabox_core::{SandboxId, SandboxSpec, SandboxState};
use serde::Serialize;

use super::{CheckpointRef, ExecRequest, GuestExecResult, NodeAgent, RuntimeControl};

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

#[derive(Clone, Debug)]
struct InMemoryRecord {
    state: InMemoryState,
    vcpus: u32,
    memory_mib: u64,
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
        }
    }
}

impl std::error::Error for InMemoryRuntimeError {}

/// Runtime implementation for large local state-machine tests.
#[derive(Debug)]
pub struct InMemoryRuntime {
    config: InMemoryRuntimeConfig,
    sandboxes: HashMap<SandboxId, InMemoryRecord>,
    checkpoints: HashMap<String, (u32, u64)>,
    used_vcpus: u32,
    used_memory_mib: u64,
    operation_count: usize,
}

impl InMemoryRuntime {
    /// Creates an empty runtime with the provided aggregate resource budget.
    #[must_use]
    pub fn new(config: InMemoryRuntimeConfig) -> Self {
        Self {
            config,
            sandboxes: HashMap::new(),
            checkpoints: HashMap::new(),
            used_vcpus: 0,
            used_memory_mib: 0,
            operation_count: 0,
        }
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
        scoped || bare
    }

    /// Removes one persistent volume entry from the in-memory runtime (no-op).
    pub const fn remove_volume(&mut self, _volume_id: &str) -> bool {
        true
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
        self.checkpoints.insert(
            checkpoint_key(checkpoint),
            (record.vcpus, record.memory_mib),
        );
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
            },
        );
        Ok(())
    }

    fn exec(
        &mut self,
        id: &SandboxId,
        request: &ExecRequest,
    ) -> Result<GuestExecResult, Self::Error> {
        self.begin("exec")?;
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
        let mut stdout = Vec::new();
        let exit_code = if request.program == "/bin/false" || request.program == "false" {
            1
        } else if request.program == "/bin/echo" || request.program == "echo" {
            stdout.extend_from_slice(request.args.join(" ").as_bytes());
            stdout.push(b'\n');
            0
        } else {
            stdout.extend_from_slice(b"in-memory-runtime\n");
            0
        };
        Ok(GuestExecResult {
            stdout,
            stderr: Vec::new(),
            exit_code,
        })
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
        Ok(())
    }

    fn snapshot(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        self.begin("snapshot")?;
        self.reserve_checkpoint(id, checkpoint)
    }

    fn restore(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        self.begin("restore")?;
        if self.sandboxes.contains_key(id) {
            return Err(InMemoryRuntimeError::AlreadyExists(id.clone()));
        }
        let (vcpus, memory_mib) = self
            .checkpoints
            .get(&checkpoint_key(checkpoint))
            .copied()
            .unwrap_or((1, 1));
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
        self.sandboxes.insert(
            id.clone(),
            InMemoryRecord {
                state: InMemoryState::Running,
                vcpus,
                memory_mib,
            },
        );
        Ok(())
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
        Ok(())
    }

    fn destroy(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        self.begin("destroy")?;
        let record = self
            .sandboxes
            .remove(id)
            .ok_or_else(|| InMemoryRuntimeError::NotFound(id.clone()))?;
        self.release(&record);
        Ok(())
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
}
