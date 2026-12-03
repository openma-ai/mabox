//! Dual-architecture Technology Compatibility Kit (TCK) for [`RuntimeControl`].
//!
//! Exercises the exact same [`NodeAgent`] + [`LoopbackNode`] lifecycle,
//! fencing, idempotent command/exec replay, pause/checkpoint, fork
//! (`restore_from`), resume, and destroy contract across multiple runtime
//! backends (`InMemoryRuntime`, mocked `ContainerRuntime`, and opt-in live
//! `AppleVzRuntime` when `MABOX_LIVE_VZ_TEST=1`).

use std::collections::BTreeMap;
use std::env;
use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_control::{
    CheckpointRef as ControlCheckpointRef, ExecRequest as ControlExecRequest, NodeCommand,
    NodeCommandKind, NodeExecRequest, SandboxPolicy, SandboxStateWire,
};
use mabox_core::{SandboxId, SandboxSpec, SandboxState};
use mabox_node::{
    ContainerRuntime, ContainerRuntimeConfig, InMemoryRuntime, InMemoryRuntimeConfig, LoopbackNode,
    NodeAgent, RuntimeControl,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = env::temp_dir().join(format!(
            "mabox-runtime-tck-{prefix}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Runs the full `RuntimeControl` + `NodeAgent` + `LoopbackNode` conformance
/// contract against any runtime implementation.
#[allow(clippy::too_many_lines)]
fn run_runtime_tck<R>(backend: &str, runtime: R, spec: &SandboxSpec, policy: &SandboxPolicy)
where
    R: RuntimeControl,
    R::Error: fmt::Display + fmt::Debug,
{
    let mut node = LoopbackNode::new(NodeAgent::new(runtime));

    // 1. Start + idempotent replay (exact same command returns cached event).
    let start_cmd = NodeCommand {
        operation_id: "op-tck-start".to_owned(),
        sandbox: "sb-tck-parent".to_owned(),
        kind: NodeCommandKind::Start,
        generation: 1,
        fence_token: 1,
    };
    let ev1 = node
        .apply_with_policy(&start_cmd, spec, policy)
        .unwrap_or_else(|e| panic!("[{backend}] start failed: {e}"));
    assert_eq!(ev1.observed, SandboxStateWire::Running);
    assert_eq!(ev1.generation, 1);

    let ev1_replay = node
        .apply_with_policy(&start_cmd, spec, policy)
        .unwrap_or_else(|e| panic!("[{backend}] start replay failed: {e}"));
    assert_eq!(
        ev1_replay, ev1,
        "[{backend}] start replay must match cached event"
    );

    // 2. Exec + idempotent replay + stale fence rejection.
    let exec_req = NodeExecRequest {
        operation_id: "op-tck-exec-1".to_owned(),
        sandbox: "sb-tck-parent".to_owned(),
        generation: ev1.generation,
        fence_token: 1,
        request: ControlExecRequest {
            request_id: 1,
            program: "/bin/echo".to_owned(),
            args: vec!["tck-hello".to_owned()],
            cwd: None,
            env: BTreeMap::new(),
            timeout_ms: Some(10_000),
        },
    };
    let exec_output = node
        .exec(&exec_req)
        .unwrap_or_else(|e| panic!("[{backend}] exec failed: {e}"));
    assert_eq!(exec_output.exit_code, 0, "[{backend}] exec exit_code");
    assert!(
        exec_output.error.is_none(),
        "[{backend}] unexpected exec error: {:?}",
        exec_output.error
    );

    let exec_replay = node
        .exec(&exec_req)
        .unwrap_or_else(|e| panic!("[{backend}] exec replay failed: {e}"));
    assert_eq!(exec_replay, exec_output);

    let stale_exec = NodeExecRequest {
        operation_id: "op-tck-exec-stale".to_owned(),
        sandbox: "sb-tck-parent".to_owned(),
        generation: ev1.generation,
        fence_token: 0,
        request: ControlExecRequest {
            request_id: 2,
            program: "/bin/echo".to_owned(),
            args: vec!["should-fail".to_owned()],
            cwd: None,
            env: BTreeMap::new(),
            timeout_ms: Some(5_000),
        },
    };
    assert!(
        node.exec(&stale_exec).is_err(),
        "[{backend}] stale fence token exec must be rejected"
    );

    // 3. Pause with checkpoint -> exec must be rejected while paused.
    let cp = ControlCheckpointRef {
        source_sandbox: "sb-tck-parent".to_owned(),
        checkpoint_id: "cp-tck-fork".to_owned(),
    };
    let pause_cmd = NodeCommand {
        operation_id: "op-tck-pause".to_owned(),
        sandbox: "sb-tck-parent".to_owned(),
        kind: NodeCommandKind::Snapshot {
            checkpoint_id: cp.checkpoint_id.clone(),
        },
        generation: ev1.generation,
        fence_token: 1,
    };
    let paused_ev = node
        .apply_with_policy(&pause_cmd, spec, policy)
        .unwrap_or_else(|e| panic!("[{backend}] pause failed: {e}"));
    assert_eq!(paused_ev.observed, SandboxStateWire::Paused);

    let paused_exec = NodeExecRequest {
        operation_id: "op-tck-exec-paused".to_owned(),
        sandbox: "sb-tck-parent".to_owned(),
        generation: paused_ev.generation,
        fence_token: 1,
        request: ControlExecRequest {
            request_id: 3,
            program: "/bin/echo".to_owned(),
            args: vec!["nope".to_owned()],
            cwd: None,
            env: BTreeMap::new(),
            timeout_ms: Some(5_000),
        },
    };
    assert!(
        node.exec(&paused_exec).is_err(),
        "[{backend}] exec while paused must be rejected"
    );

    // 4. Fork (Restore from parent's checkpoint into a new child sandbox).
    let fork_cmd = NodeCommand {
        operation_id: "op-tck-fork-restore".to_owned(),
        sandbox: "sb-tck-child".to_owned(),
        kind: NodeCommandKind::Restore { checkpoint: cp },
        generation: 1,
        fence_token: 1,
    };
    let child_ev = node
        .apply_with_policy(&fork_cmd, spec, policy)
        .unwrap_or_else(|e| panic!("[{backend}] fork restore failed: {e}"));
    assert_eq!(child_ev.observed, SandboxStateWire::Running);

    let child_exec = node
        .exec(&NodeExecRequest {
            operation_id: "op-tck-child-exec".to_owned(),
            sandbox: "sb-tck-child".to_owned(),
            generation: child_ev.generation,
            fence_token: 1,
            request: ControlExecRequest {
                request_id: 4,
                program: "/bin/echo".to_owned(),
                args: vec!["child-ok".to_owned()],
                cwd: None,
                env: BTreeMap::new(),
                timeout_ms: Some(10_000),
            },
        })
        .unwrap_or_else(|e| panic!("[{backend}] child exec failed: {e}"));
    assert_eq!(child_exec.exit_code, 0);

    // 5. Resume parent -> exec succeeds again.
    let resume_cmd = NodeCommand {
        operation_id: "op-tck-resume".to_owned(),
        sandbox: "sb-tck-parent".to_owned(),
        kind: NodeCommandKind::Resume,
        generation: paused_ev.generation,
        fence_token: 1,
    };
    let resumed_ev = node
        .apply_with_policy(&resume_cmd, spec, policy)
        .unwrap_or_else(|e| panic!("[{backend}] resume failed: {e}"));
    assert_eq!(resumed_ev.observed, SandboxStateWire::Running);

    let resumed_exec = node
        .exec(&NodeExecRequest {
            operation_id: "op-tck-parent-exec-after-resume".to_owned(),
            sandbox: "sb-tck-parent".to_owned(),
            generation: resumed_ev.generation,
            fence_token: 1,
            request: ControlExecRequest {
                request_id: 5,
                program: "/bin/echo".to_owned(),
                args: vec!["resumed-ok".to_owned()],
                cwd: None,
                env: BTreeMap::new(),
                timeout_ms: Some(10_000),
            },
        })
        .unwrap_or_else(|e| panic!("[{backend}] resumed exec failed: {e}"));
    assert_eq!(resumed_exec.exit_code, 0);

    // 6. Destroy both sandboxes cleanly and confirm zero active sandboxes remain.
    for (sb, op_id, generation) in [
        (
            "sb-tck-parent",
            "op-tck-destroy-parent",
            resumed_ev.generation,
        ),
        ("sb-tck-child", "op-tck-destroy-child", child_ev.generation),
    ] {
        let destroy_cmd = NodeCommand {
            operation_id: op_id.to_owned(),
            sandbox: sb.to_owned(),
            kind: NodeCommandKind::Destroy,
            generation,
            fence_token: 1,
        };
        let destroyed = node
            .apply_with_policy(&destroy_cmd, spec, policy)
            .unwrap_or_else(|e| panic!("[{backend}] destroy {sb} failed: {e}"));
        assert_eq!(destroyed.observed, SandboxStateWire::Stopped);
        let id = SandboxId::new(sb).expect("valid id");
        let status = node.agent().status(&id);
        assert!(
            status.is_none_or(|s| s.state == SandboxState::Stopped),
            "[{backend}] {sb} must not remain active after destroy"
        );
    }
    assert!(
        node.agent().active_sandbox_ids().is_empty(),
        "[{backend}] zero active sandboxes must remain after cleanup"
    );
}

#[test]
fn runtime_tck_in_memory() {
    let runtime = InMemoryRuntime::new(InMemoryRuntimeConfig {
        capacity_vcpus: 16,
        capacity_memory_mib: 8192,
        fail_every: None,
    });
    let spec = SandboxSpec {
        image_ref: "alpine:latest".to_owned(),
        vcpu_count: 1,
        memory_mib: 256,
        hard_ttl: None,
        lease_ttl: None,
        renewal_window: Duration::from_secs(30),
    };
    run_runtime_tck("in-memory", runtime, &spec, &SandboxPolicy::default());
}

#[cfg(unix)]
#[test]
fn runtime_tck_mocked_container_runtime() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("container-mock");
    let engine = dir.0.join("fake-docker");
    fs::write(
        &engine,
        r#"#!/bin/sh
cmd="$1"
shift
case "$cmd" in
  run)
    echo "cid-mock"
    exit 0
    ;;
  exec)
    while [ "$#" -gt 0 ]; do
      case "$1" in
        -e|-w) shift 2 ;;
        -i) shift ;;
        *) break ;;
      esac
    done
    # skip container name
    shift
    exec "$@"
    ;;
  pause|unpause|rm|commit|image)
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
"#,
    )
    .expect("write fake docker");
    fs::set_permissions(&engine, fs::Permissions::from_mode(0o755)).expect("chmod");

    let cfg = ContainerRuntimeConfig::new(engine, dir.0.join("state"))
        .with_node_id("tck-container-node")
        .with_capacity(16, 8192);
    let runtime = ContainerRuntime::new(cfg);
    let spec = SandboxSpec {
        image_ref: "alpine:3.20".to_owned(),
        vcpu_count: 1,
        memory_mib: 256,
        hard_ttl: None,
        lease_ttl: None,
        renewal_window: Duration::from_secs(30),
    };
    run_runtime_tck("container-mock", runtime, &spec, &SandboxPolicy::default());
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "live macOS Apple Virtualization.framework TCK (set MABOX_LIVE_VZ_TEST=1 with initialized artifacts)"]
fn runtime_tck_live_apple_vz() {
    if env::var("MABOX_LIVE_VZ_TEST").as_deref() != Ok("1") {
        return;
    }
    let caps = mabox_node::probe_apple_vz_capabilities();
    assert!(caps.available, "Apple VZ not ready: {:?}", caps.detail);
    let dir = TempDir::new("live-vz");
    let cfg = mabox_node::AppleVzRuntimeConfig::new(
        dir.0.join("vz"),
        caps.kernel_path.expect("kernel"),
        caps.rootfs_path.expect("rootfs"),
    );
    let runtime = mabox_node::AppleVzRuntime::new(cfg);
    let spec = SandboxSpec {
        image_ref: "alpine:3.20".to_owned(),
        vcpu_count: 1,
        memory_mib: 256,
        hard_ttl: None,
        lease_ttl: None,
        renewal_window: Duration::from_secs(30),
    };
    run_runtime_tck("apple-vz-live", runtime, &spec, &SandboxPolicy::default());
}
