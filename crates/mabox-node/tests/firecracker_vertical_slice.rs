//! Real Firecracker coverage for a Linux host with KVM.
//!
//! The test is ignored in ordinary CI because it requires a Firecracker
//! binary, a guest kernel, a rootfs containing the mabox guest agent, and
//! `/dev/kvm`. Run it explicitly through the privileged integration lane.

use std::env;
use std::fs;
use std::time::{Duration, Instant};

use mabox_core::{SandboxId, SandboxSpec};
use mabox_node::{
    CheckpointRef, ExecRequest, FirecrackerRuntime, FirecrackerRuntimeConfig, GuestExecResult,
    NodeAgent, NodeError, RuntimeControl,
};

#[test]
#[ignore = "requires Linux KVM, Firecracker, kernel, and guest rootfs"]
fn firecracker_create_exec_pause_resume_destroy() {
    let firecracker_bin = required_path("MABOX_FIRECRACKER_BIN");
    let kernel_image = required_path("MABOX_KERNEL_IMAGE");
    let rootfs = required_path("MABOX_ROOTFS");
    let state_dir = env::var("MABOX_TEST_STATE_DIR")
        .unwrap_or_else(|_| format!("{}/mabox-firecracker-test", env::temp_dir().display()));
    fs::create_dir_all(&state_dir).expect("test state directory should be creatable");
    let host_secret = format!("{state_dir}/host-secret");
    fs::write(&host_secret, b"host-only-secret").expect("host marker should be writable");

    let runtime = FirecrackerRuntime::new(build_runtime_config(
        &firecracker_bin,
        &kernel_image,
        &state_dir,
    ));
    let mut agent = NodeAgent::new(runtime);
    let id = SandboxId::new("integration-sandbox").expect("test id is valid");
    let spec = SandboxSpec {
        image_ref: rootfs,
        vcpu_count: 1,
        memory_mib: 256,
        hard_ttl: Some(Duration::from_secs(300)),
        lease_ttl: Some(Duration::from_secs(60)),
        renewal_window: Duration::from_secs(15),
    };

    let create_started = Instant::now();
    agent.create(&id, &spec).expect("Firecracker should boot");
    let create_elapsed = create_started.elapsed();

    let isolation = exec_shell_when_ready(
        &mut agent,
        &id,
        0,
        &format!("test ! -e {host_secret}"),
        Duration::from_secs(10),
    )
    .expect("guest isolation probe should execute");
    assert_eq!(isolation.exit_code, 0, "guest must not see host files");

    let exec_started = Instant::now();
    let pid = exec_shell(
        &mut agent,
        &id,
        1,
        "sleep 60 >/dev/null 2>&1 & echo $!".to_owned(),
    )
    .expect("guest exec should succeed");
    let exec_elapsed = exec_started.elapsed();
    assert_eq!(pid.exit_code, 0);
    let child_pid = String::from_utf8_lossy(&pid.stdout).trim().to_owned();
    assert!(!child_pid.is_empty(), "guest should return a child pid");

    let pause_started = Instant::now();
    agent
        .pause(&id, CheckpointRef::new("integration-checkpoint"))
        .expect("snapshot should succeed");
    let pause_elapsed = pause_started.elapsed();

    let resume_started = Instant::now();
    agent.resume(&id).expect("resume should succeed");
    let resume_elapsed = resume_started.elapsed();

    let process = exec_shell(&mut agent, &id, 2, format!("kill -0 {child_pid}"))
        .expect("guest should still accept commands after resume");
    assert_eq!(process.exit_code, 0, "guest process should survive resume");

    let destroy_for_restore_started = Instant::now();
    agent
        .destroy(&id)
        .expect("the paused checkpoint runtime should be destroyable");
    let destroy_for_restore_elapsed = destroy_for_restore_started.elapsed();

    let restore_runtime = FirecrackerRuntime::new(build_runtime_config(
        &firecracker_bin,
        &kernel_image,
        &state_dir,
    ));
    let mut restored_agent = NodeAgent::new(restore_runtime);
    let restore_started = Instant::now();
    restored_agent
        .restore(&id, &spec, CheckpointRef::new("integration-checkpoint"))
        .expect("a fresh Firecracker process should restore the checkpoint");
    let restore_elapsed = restore_started.elapsed();
    let restored_process = exec_shell(&mut restored_agent, &id, 3, format!("kill -0 {child_pid}"))
        .expect("restored guest should accept commands");
    assert_eq!(
        restored_process.exit_code, 0,
        "guest process should survive fresh-process restore"
    );

    let destroy_started = Instant::now();
    restored_agent
        .destroy(&id)
        .expect("destroy should succeed after restore");
    let destroy_elapsed = destroy_started.elapsed();

    println!(
        "mabox_firecracker_vertical_slice {{\"create_ms\":{},\"exec_ms\":{},\"pause_ms\":{},\"resume_ms\":{},\"destroy_before_restore_ms\":{},\"restore_ms\":{},\"destroy_ms\":{}}}",
        create_elapsed.as_secs_f64() * 1000.0,
        exec_elapsed.as_secs_f64() * 1000.0,
        pause_elapsed.as_secs_f64() * 1000.0,
        resume_elapsed.as_secs_f64() * 1000.0,
        destroy_for_restore_elapsed.as_secs_f64() * 1000.0,
        restore_elapsed.as_secs_f64() * 1000.0,
        destroy_elapsed.as_secs_f64() * 1000.0,
    );

    let _ = fs::remove_file(host_secret);
}

fn required_path(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("{name} must point to a Linux test artifact"))
}

fn build_runtime_config(
    firecracker_bin: &str,
    kernel_image: &str,
    state_dir: &str,
) -> FirecrackerRuntimeConfig {
    let mut config = FirecrackerRuntimeConfig::new(firecracker_bin, kernel_image, state_dir);
    if let Ok(boot_args) = env::var("MABOX_BOOT_ARGS")
        && !boot_args.trim().is_empty()
    {
        config.boot_args = boot_args;
    }
    config
}

fn exec_shell_when_ready<R>(
    agent: &mut NodeAgent<R>,
    id: &SandboxId,
    request_id: u64,
    command: &str,
    timeout: Duration,
) -> Result<GuestExecResult, NodeError<R::Error>>
where
    R: RuntimeControl,
    R::Error: std::fmt::Display,
{
    let deadline = Instant::now() + timeout;
    loop {
        match exec_shell(agent, id, request_id, command.to_owned()) {
            Ok(result) => return Ok(result),
            Err(err) if Instant::now() < deadline => {
                let _ = err;
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(err) => return Err(err),
        }
    }
}

fn exec_shell<R>(
    agent: &mut NodeAgent<R>,
    id: &SandboxId,
    request_id: u64,
    command: String,
) -> Result<GuestExecResult, NodeError<R::Error>>
where
    R: RuntimeControl,
    R::Error: std::fmt::Display,
{
    agent.exec(
        id,
        &ExecRequest {
            request_id,
            program: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), command],
            cwd: None,
            ..ExecRequest::default()
        },
    )
}
