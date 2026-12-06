//! Thin immutable PID-1 in-Pod supervisor (`mabox-node-supervisor`) for
//! Kubernetes `DaemonSet` Track A zero-pause agent upgrades (ADR-012).
//!
//! Because deleting a Kubernetes Pod sends `SIGKILL` to the entire Pod cgroup
//! (terminating every running `mabox-vm-shim` and Firecracker process inside
//! it), `mabox-node-supervisor` acts as a rarely changed PID-1 wrapper inside
//! the `DaemonSet` container:
//! 1. Launches `mabox-node-agent` (`v_old`).
//! 2. Watches a handover trigger file (`handover.json`) containing the path
//!    and SHA-256 digest of a staged `v_new` binary.
//! 3. Verifies the `v_new` binary's SHA-256 digest (fail-closed on mismatch).
//! 4. Sends `SIGUSR2` to `v_old` (entering passive Side-by-Side `MaboxMux`
//!    Stream Drain mode without touching any running `mabox-vm-shim` or VM).
//! 5. Launches `v_new` concurrently inside the same Pod cgroup so `v_new`
//!    reattaches all live shims immediately while `v_old` drains open streams.
//! 6. Reaps exited child processes cleanly and forwards `SIGTERM` on real Pod
//!    teardown (Track B).

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::Duration;

use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::guest_vfs::{
    NodeSupervisorEffect, NodeSupervisorEvent, NodeSupervisorFsm, NodeSupervisorState,
};
use mabox_storage::{Digest, verify_file_sha256};
use serde::{Deserialize, Serialize};

use crate::ShimError;

/// On-disk JSON trigger written by the `DaemonSet` artifact syncer / release
/// controller to initiate a zero-pause in-Pod `v_old -> v_new` agent handover.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HandoverSpec {
    /// Target release identifier (`MABOX_RELEASE_ID` passed to `v_new`).
    pub release_id: String,
    /// Absolute path to the staged `mabox-node-agent` binary for `v_new`.
    pub binary_path: PathBuf,
    /// Expected hex-encoded SHA-256 digest of `binary_path`.
    pub sha256: String,
    /// Optional extra arguments replacing the default agent arguments.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
}

/// Configuration for [`run_node_supervisor`].
#[derive(Clone, Debug)]
pub struct NodeSupervisorConfig {
    /// Initial `mabox-node-agent` binary path.
    pub initial_binary: PathBuf,
    /// Arguments passed to `mabox-node-agent`.
    pub agent_args: Vec<String>,
    /// Path polled for JSON [`HandoverSpec`] files to trigger in-Pod handover.
    pub handover_file: PathBuf,
    /// Poll interval for checking child exits and handover trigger files.
    pub poll_interval: Duration,
}

/// Reads and verifies a [`HandoverSpec`] file, including fail-closed SHA-256
/// verification of the target `v_new` binary before any handover begins.
///
/// # Errors
///
/// Returns [`ShimError`] if the handover JSON is invalid, the digest is not
/// valid 64-char hex, or the binary's SHA-256 does not match.
pub fn load_and_verify_handover(path: &Path) -> Result<HandoverSpec, ShimError> {
    let bytes = fs::read(path)?;
    let spec: HandoverSpec = serde_json::from_slice(&bytes)?;
    let expected = Digest::parse(&spec.sha256).map_err(|err| {
        ShimError::Protocol(format!("invalid handover sha256 {}: {err}", spec.sha256))
    })?;
    verify_file_sha256(&spec.binary_path, &expected).map_err(|err| {
        ShimError::Protocol(format!(
            "handover binary SHA-256 verification failed for {}: {err}",
            spec.binary_path.display()
        ))
    })?;
    Ok(spec)
}

/// Executes one verified in-Pod handover step: sends `SIGUSR2` to `active`
/// (placing `v_old` in passive `StreamDrain` mode), moves it into `draining`,
/// and spawns `v_new` with `MABOX_RELEASE_ID` and `MABOX_REATTACH_ENABLED=true`.
///
/// # Errors
///
/// Returns [`ShimError`] if spawning `v_new` fails (in which case `active` is
/// untouched if verification failed before signaling).
pub fn execute_handover_step(
    spec: &HandoverSpec,
    default_args: &[String],
    active: &mut Option<Child>,
    draining: &mut Vec<Child>,
) -> Result<(), ShimError> {
    let meta = fs::metadata(&spec.binary_path)?;
    if !meta.is_file() {
        return Err(ShimError::Protocol(format!(
            "handover binary {} is not a regular file",
            spec.binary_path.display()
        )));
    }
    #[cfg(unix)]
    if meta.permissions().mode() & 0o111 == 0 {
        return Err(ShimError::Protocol(format!(
            "handover binary {} is not executable",
            spec.binary_path.display()
        )));
    }

    if let Some(old_child) = active.take() {
        #[cfg(unix)]
        if let Ok(raw_pid) = i32::try_from(old_child.id()) {
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(raw_pid),
                nix::sys::signal::Signal::SIGUSR2,
            );
        }
        draining.push(old_child);
    }

    let args = if spec.args.is_empty() {
        default_args
    } else {
        &spec.args
    };
    let child = Command::new(&spec.binary_path)
        .args(args)
        .env("MABOX_RELEASE_ID", &spec.release_id)
        .env("MABOX_REATTACH_ENABLED", "true")
        .spawn()?;
    *active = Some(child);
    Ok(())
}

/// Reaps any exited draining children without blocking.
pub fn reap_draining_children(draining: &mut Vec<Child>) {
    draining.retain_mut(|child| matches!(child.try_wait(), Ok(None)));
}

#[derive(Clone, Debug)]
struct RunningBinary {
    path: PathBuf,
    args: Vec<String>,
    release_id: String,
}

fn spawn_fallback_agent(target: &RunningBinary) -> Result<Child, ShimError> {
    let mut cmd = Command::new(&target.path);
    cmd.args(&target.args).env("MABOX_REATTACH_ENABLED", "true");
    if !target.release_id.is_empty() {
        cmd.env("MABOX_RELEASE_ID", &target.release_id);
    }
    Ok(cmd.spawn()?)
}

fn step_supervisor(
    fsm: &mut NodeSupervisorState,
    event: NodeSupervisorEvent,
) -> Vec<NodeSupervisorEffect> {
    let outcome = NodeSupervisorFsm::step(fsm, &event).unwrap_or_else(|err| {
        panic!("node supervisor FSM rejected event {event:?} in state {fsm:?}: {err:?}")
    });
    mabox_core::invariant!(
        NodeSupervisorFsm::check_invariants(&outcome.state).is_ok(),
        "node supervisor FSM violated PID-1 safety invariant"
    );
    *fsm = outcome.state;
    outcome.effects
}

/// Runs the PID-1 `mabox-node-supervisor` loop until `SIGTERM`/`SIGINT` arrives
/// or all active and draining agents have exited without a pending handover.
///
/// # Errors
///
/// Returns [`ShimError`] if spawning the initial agent fails.
#[allow(clippy::too_many_lines)]
pub async fn run_node_supervisor(config: NodeSupervisorConfig) -> Result<i32, ShimError> {
    let mut active = Some(
        Command::new(&config.initial_binary)
            .args(&config.agent_args)
            .env("MABOX_REATTACH_ENABLED", "true")
            .spawn()?,
    );
    let mut draining: Vec<Child> = Vec::new();
    let mut current_binary = RunningBinary {
        path: config.initial_binary.clone(),
        args: config.agent_args.clone(),
        release_id: String::new(),
    };
    let mut rollback_binary: Option<RunningBinary> = None;
    let mut last_release = String::new();
    let mut fsm = NodeSupervisorState::initial_running();

    #[cfg(unix)]
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut ticker = tokio::time::interval(config.poll_interval.max(Duration::from_millis(50)));

    let exit_code = loop {
        #[cfg(unix)]
        let terminate = tokio::select! {
            _ = sigterm.recv() => true,
            _ = tokio::signal::ctrl_c() => true,
            _ = ticker.tick() => false,
        };
        #[cfg(not(unix))]
        let terminate = tokio::select! {
            _ = tokio::signal::ctrl_c() => true,
            _ = ticker.tick() => false,
        };

        if terminate {
            for effect in step_supervisor(&mut fsm, NodeSupervisorEvent::TerminateSignal) {
                match effect {
                    NodeSupervisorEffect::ForwardSigtermAndWaitAll => {
                        forward_sigterm(active.as_ref());
                        for child in &draining {
                            forward_sigterm(Some(child));
                        }
                        if let Some(mut child) = active.take() {
                            let _ = child.wait();
                        }
                        for mut child in draining.drain(..) {
                            let _ = child.wait();
                        }
                    }
                    NodeSupervisorEffect::ExitSupervisor(code) => return Ok(code),
                    _ => {}
                }
            }
            break 0;
        }

        reap_draining_children(&mut draining);
        let _ = step_supervisor(
            &mut fsm,
            NodeSupervisorEvent::DrainingCountUpdated {
                remaining_draining: draining.len(),
            },
        );

        if config.handover_file.is_file() {
            match load_and_verify_handover(&config.handover_file) {
                Ok(spec) => {
                    let is_same_release = spec.release_id == last_release;
                    for effect in step_supervisor(
                        &mut fsm,
                        NodeSupervisorEvent::HandoverVerified { is_same_release },
                    ) {
                        match effect {
                            NodeSupervisorEffect::RemoveHandoverFile => {
                                let _ = fs::remove_file(&config.handover_file);
                            }
                            NodeSupervisorEffect::ExecuteHandover => {
                                eprintln!(
                                    "mabox-node-supervisor initiating verified Track-A handover release_id={} binary={}",
                                    spec.release_id,
                                    spec.binary_path.display()
                                );
                                let prev_binary = current_binary.clone();
                                match execute_handover_step(
                                    &spec,
                                    &config.agent_args,
                                    &mut active,
                                    &mut draining,
                                ) {
                                    Ok(()) => {
                                        let next_args = if spec.args.is_empty() {
                                            config.agent_args.clone()
                                        } else {
                                            spec.args.clone()
                                        };
                                        rollback_binary = Some(prev_binary);
                                        current_binary = RunningBinary {
                                            path: spec.binary_path.clone(),
                                            args: next_args,
                                            release_id: spec.release_id.clone(),
                                        };
                                        last_release.clone_from(&spec.release_id);
                                        for post in step_supervisor(
                                            &mut fsm,
                                            NodeSupervisorEvent::HandoverSucceeded {
                                                draining_count: draining.len(),
                                            },
                                        ) {
                                            if post == NodeSupervisorEffect::RemoveHandoverFile {
                                                let _ = fs::remove_file(&config.handover_file);
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        eprintln!(
                                            "mabox-node-supervisor handover spawn failed: {err}"
                                        );
                                        for post in step_supervisor(
                                            &mut fsm,
                                            NodeSupervisorEvent::HandoverSpawnFailed {
                                                active_still_alive: active.is_some(),
                                                draining_count: draining.len(),
                                            },
                                        ) {
                                            if post == NodeSupervisorEffect::SpawnRollbackAgent {
                                                let succeeded = match spawn_fallback_agent(
                                                    &prev_binary,
                                                ) {
                                                    Ok(child) => {
                                                        eprintln!(
                                                            "mabox-node-supervisor rolled back to previous binary {}",
                                                            prev_binary.path.display()
                                                        );
                                                        active = Some(child);
                                                        true
                                                    }
                                                    Err(fb_err) => {
                                                        eprintln!(
                                                            "mabox-node-supervisor fallback respawn failed: {fb_err}"
                                                        );
                                                        false
                                                    }
                                                };
                                                let _ = step_supervisor(
                                                    &mut fsm,
                                                    NodeSupervisorEvent::RollbackSpawnOutcome {
                                                        succeeded,
                                                    },
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Err(ShimError::Json(err)) => {
                    // Partial/in-progress non-atomic write: keep handover.json and retry next poll.
                    eprintln!(
                        "mabox-node-supervisor waiting on incomplete handover JSON (will retry): {err}"
                    );
                }
                Err(ShimError::Io(err)) => {
                    // Transient read error while file is being written: retry next poll.
                    eprintln!(
                        "mabox-node-supervisor transient handover read error (will retry): {err}"
                    );
                }
                Err(err) => {
                    eprintln!("mabox-node-supervisor rejected invalid handover spec: {err}");
                    let _ = fs::remove_file(&config.handover_file);
                }
            }
        }

        if let Some(child) = active.as_mut()
            && let Ok(Some(status)) = child.try_wait()
        {
            let code = status.code().unwrap_or(1);
            active = None;
            for effect in step_supervisor(
                &mut fsm,
                NodeSupervisorEvent::ActiveAgentExited { exit_code: code },
            ) {
                if effect == NodeSupervisorEffect::SpawnRollbackAgent
                    && let Some(prev) = rollback_binary.clone()
                {
                    eprintln!(
                        "mabox-node-supervisor active agent exited with code {code}; rolling back to {}",
                        prev.path.display()
                    );
                    let succeeded = match spawn_fallback_agent(&prev) {
                        Ok(child) => {
                            current_binary = prev;
                            active = Some(child);
                            true
                        }
                        Err(err) => {
                            eprintln!("mabox-node-supervisor rollback spawn failed: {err}");
                            false
                        }
                    };
                    let _ = step_supervisor(
                        &mut fsm,
                        NodeSupervisorEvent::RollbackSpawnOutcome { succeeded },
                    );
                }
            }
        }

        // Never exit PID 1 while draining children are still alive (that would
        // cause Kubernetes to SIGKILL the Pod cgroup and terminate all VMs).
        for effect in step_supervisor(&mut fsm, NodeSupervisorEvent::EvaluateExit) {
            if let NodeSupervisorEffect::ExitSupervisor(code) = effect {
                return Ok(code);
            }
        }
    };

    Ok(exit_code)
}

fn forward_sigterm(child: Option<&Child>) {
    #[cfg(unix)]
    if let Some(child) = child
        && let Ok(raw_pid) = i32::try_from(child.id())
    {
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(raw_pid),
            nix::sys::signal::Signal::SIGTERM,
        );
    }
    #[cfg(not(unix))]
    let _ = child;
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use mabox_storage::compute_file_sha256;

    use super::{
        HandoverSpec, execute_handover_step, load_and_verify_handover, reap_draining_children,
    };
    use crate::unix_now_ms;

    #[test]
    fn supervisor_verifies_sha256_fails_closed_on_tamper_and_hands_over_cleanly() {
        let dir =
            std::env::temp_dir().join(format!("mbx-sup-{}-{}", std::process::id(), unix_now_ms()));
        fs::create_dir_all(&dir).expect("mkdir");
        let bin_v2 = dir.join("fake-agent-v2.sh");
        fs::write(&bin_v2, "#!/bin/sh\nsleep 2\n").expect("write v2");
        fs::set_permissions(&bin_v2, fs::Permissions::from_mode(0o755)).expect("chmod");
        let real_digest = compute_file_sha256(&bin_v2).expect("sha256");

        let handover_path = dir.join("handover.json");
        // 1. Tampered digest fails closed.
        let bad_spec = HandoverSpec {
            release_id: "rel-v2".to_owned(),
            binary_path: bin_v2.clone(),
            sha256: "0".repeat(64),
            args: Vec::new(),
        };
        fs::write(&handover_path, serde_json::to_vec(&bad_spec).unwrap()).expect("write bad");
        assert!(load_and_verify_handover(&handover_path).is_err());

        // 2. Valid digest verifies cleanly and executes handover step.
        let good_spec = HandoverSpec {
            release_id: "rel-v2".to_owned(),
            binary_path: bin_v2,
            sha256: real_digest.as_str().to_owned(),
            args: Vec::new(),
        };
        fs::write(&handover_path, serde_json::to_vec(&good_spec).unwrap()).expect("write good");
        let verified = load_and_verify_handover(&handover_path).expect("verified handover");
        assert_eq!(verified.release_id, "rel-v2");

        let old_child = std::process::Command::new("/bin/sleep")
            .arg("5")
            .spawn()
            .expect("spawn old");
        let mut active = Some(old_child);
        let mut draining = Vec::new();
        execute_handover_step(&verified, &[], &mut active, &mut draining)
            .expect("execute handover");
        assert!(active.is_some());
        assert_eq!(draining.len(), 1);

        // Clean up test children.
        if let Some(mut c) = active.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        for mut c in draining.drain(..) {
            let _ = c.kill();
            let _ = c.wait();
        }
        reap_draining_children(&mut draining);
        let _ = fs::remove_dir_all(&dir);
        let _ = PathBuf::new();
    }

    #[test]
    fn execute_handover_step_rejects_non_executable_without_signaling_active() {
        let dir = std::env::temp_dir().join(format!(
            "mbx-sup-noexec-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        let bin_v2 = dir.join("not-exec.sh");
        fs::write(&bin_v2, "#!/bin/sh\nexit 0\n").expect("write");
        fs::set_permissions(&bin_v2, fs::Permissions::from_mode(0o644)).expect("chmod 644");
        let digest = compute_file_sha256(&bin_v2).expect("sha256");

        let spec = HandoverSpec {
            release_id: "rel-noexec".to_owned(),
            binary_path: bin_v2,
            sha256: digest.as_str().to_owned(),
            args: Vec::new(),
        };

        let old_child = std::process::Command::new("/bin/sleep")
            .arg("5")
            .spawn()
            .expect("spawn old");
        let mut active = Some(old_child);
        let mut draining = Vec::new();
        assert!(execute_handover_step(&spec, &[], &mut active, &mut draining).is_err());
        assert!(active.is_some(), "active agent must remain untouched");
        assert!(draining.is_empty(), "draining must remain empty");

        if let Some(mut c) = active.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn supervisor_preserves_partial_handover_and_waits_for_draining_when_new_crashes() {
        use std::time::Duration;

        let dir = std::env::temp_dir().join(format!(
            "mbx-sup-drain-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        let marker = dir.join("v1-drained");
        let ready = dir.join("v1-ready");
        let v1_bin = dir.join("v1.sh");
        // Initial v1 registers SIGUSR2 trap first, then writes `ready` and waits so
        // the test never races signal delivery against shell startup. On SIGUSR2 it
        // sleeps briefly (simulating stream drain), writes `marker`, then exits 0.
        // Fallback v1 (when `ready` already exists) exits quickly so the supervisor
        // hits `active.is_none() && !draining.is_empty()` and must stay alive until
        // draining v1 finishes.
        let v1_script = format!(
            "#!/bin/sh\ntrap 'sleep 0.25; touch \"{}\"; exit 0' USR2\nif [ ! -f \"{}\" ]; then\n  touch \"{}\"\n  sleep 5 &\n  wait $!\nelse\n  sleep 0.05\nfi\nexit 0\n",
            marker.display(),
            ready.display(),
            ready.display(),
        );
        fs::write(&v1_bin, v1_script).expect("write v1");
        fs::set_permissions(&v1_bin, fs::Permissions::from_mode(0o755)).expect("chmod v1");

        let v2_bin = dir.join("v2-crash.sh");
        fs::write(&v2_bin, "#!/bin/sh\nexit 42\n").expect("write v2");
        fs::set_permissions(&v2_bin, fs::Permissions::from_mode(0o755)).expect("chmod v2");
        let v2_digest = compute_file_sha256(&v2_bin).expect("sha256 v2");

        let handover_path = dir.join("handover.json");
        // Write truncated JSON first to simulate a partial non-atomic write.
        fs::write(&handover_path, b"{\"release_id\":").expect("write partial");

        let sup_handover = handover_path.clone();
        let sup_v1 = v1_bin.clone();
        let handle = tokio::spawn(async move {
            super::run_node_supervisor(super::NodeSupervisorConfig {
                initial_binary: sup_v1,
                agent_args: Vec::new(),
                handover_file: sup_handover,
                poll_interval: Duration::from_millis(50),
            })
            .await
        });

        // Wait until v1 has definitely armed its SIGUSR2 trap, plus a couple of poll
        // cycles so we also prove partial handover.json is NOT deleted on parse error.
        tokio::time::timeout(Duration::from_secs(3), async {
            while !ready.is_file() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("initial v1 should arm SIGUSR2 trap and create ready marker");
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            handover_path.is_file(),
            "partial handover.json must not be deleted on transient JSON parse error"
        );

        // Now complete writing handover.json with valid v2 (which exits 42 immediately).
        let spec = HandoverSpec {
            release_id: "rel-v2-crash".to_owned(),
            binary_path: v2_bin,
            sha256: v2_digest.as_str().to_owned(),
            args: Vec::new(),
        };
        fs::write(&handover_path, serde_json::to_vec(&spec).unwrap()).expect("write full spec");

        let code = tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("supervisor should finish after drain + fallback exit")
            .expect("join")
            .expect("supervisor result");
        assert!(
            marker.is_file(),
            "supervisor must stay alive until draining v1 finishes"
        );
        assert_eq!(code, 0);
        let _ = fs::remove_dir_all(&dir);
    }
}
