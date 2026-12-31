use std::fs;
use std::process::Command;

#[test]
#[allow(clippy::too_many_lines)]
fn node_agent_serve_control_wires_permanent_r2_storage_and_fails_closed() {
    let bin = env!("CARGO_BIN_EXE_mabox-node-agent");
    let base = std::env::temp_dir().join(format!("mabox-node-agent-r2-cli-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("mkdir");

    // 1. Missing MABOX_CONTROL_ENDPOINT fails closed in serve_control.
    let out_missing = Command::new(bin)
        .args(["serve-control", "--role", "cache-only"])
        .env_remove("MABOX_CONTROL_ENDPOINT")
        .env("MABOX_STATE_DIR", base.join("missing"))
        .output()
        .expect("run missing control endpoint");
    assert!(!out_missing.status.success());

    // 2. Unknown object-store provider fails closed in validate_storage_config.
    let out_bad_provider = Command::new(bin)
        .args(["serve-control", "--role", "cache-only"])
        .env("MABOX_CONTROL_ENDPOINT", "http://127.0.0.1:1")
        .env("MABOX_CLOUD_ONLY", "1")
        .env("MABOX_CONTROL_API_TOKEN", "test-token")
        .env("MABOX_STATE_DIR", base.join("bad-provider"))
        .env("MABOX_STORAGE_BACKEND", "object")
        .env(
            "MABOX_OBJECT_STORE_ENDPOINT",
            "https://acct.r2.cloudflarestorage.com",
        )
        .env("MABOX_OBJECT_STORE_PROVIDER", "bogus")
        .output()
        .expect("run bad provider");
    assert!(!out_bad_provider.status.success());
    let stderr_bad = String::from_utf8_lossy(&out_bad_provider.stderr);
    assert!(
        stderr_bad.contains("r2"),
        "expected r2 in provider validation error: {stderr_bad}"
    );

    // 3. Valid `r2` provider without bucket fails specifically inside build_remote_artifact_backend.
    let out_no_bucket = Command::new(bin)
        .args(["serve-control", "--role", "cache-only"])
        .env("MABOX_CONTROL_ENDPOINT", "http://127.0.0.1:1")
        .env("MABOX_CLOUD_ONLY", "0")
        .env("MABOX_STATE_DIR", base.join("no-bucket"))
        .env("MABOX_STORAGE_BACKEND", "object")
        .env(
            "MABOX_OBJECT_STORE_ENDPOINT",
            "https://acct.r2.cloudflarestorage.com",
        )
        .env("MABOX_OBJECT_STORE_PROVIDER", "r2")
        .env_remove("MABOX_OBJECT_STORE_BUCKET")
        .output()
        .expect("run r2 no bucket");
    assert!(!out_no_bucket.status.success());
    let stderr_no_bucket = String::from_utf8_lossy(&out_no_bucket.stderr);
    assert!(
        stderr_no_bucket.contains("MABOX_OBJECT_STORE_BUCKET is required"),
        "expected bucket error from build_remote_artifact_backend: {stderr_no_bucket}"
    );

    // 4. Valid `r2` provider + bucket wires both artifact backend and raw OTLP shipper store
    //    (auto-defaulting region to `auto`), then exits cleanly on invalid OTLP bind address.
    let out_r2_raw = Command::new(bin)
        .args(["serve-control", "--role", "cache-only"])
        .env("MABOX_CONTROL_ENDPOINT", "http://127.0.0.1:1")
        .env("MABOX_CLOUD_ONLY", "0")
        .env("MABOX_STATE_DIR", base.join("r2-raw"))
        .env("MABOX_PEER_LISTEN_ADDR", "127.0.0.1:0")
        .env("MABOX_PEER_AUTH_TOKEN", "test-peer-token")
        .env("MABOX_STORAGE_BACKEND", "object")
        .env(
            "MABOX_OBJECT_STORE_ENDPOINT",
            "https://acct.r2.cloudflarestorage.com",
        )
        .env("MABOX_OBJECT_STORE_PROVIDER", "r2")
        .env("MABOX_OBJECT_STORE_BUCKET", "mabox-bench")
        .env("MABOX_OBJECT_STORE_ACCESS_KEY_ID", "ak")
        .env("MABOX_OBJECT_STORE_SECRET_ACCESS_KEY", "sk")
        .env_remove("MABOX_OBJECT_STORE_REGION")
        .env("MABOX_TELEMETRY_SPOOL_DIR", base.join("r2-raw-spool"))
        .env("MABOX_OTLP_LISTEN_ADDR", "not-a-valid-addr")
        .env("RUST_LOG", "info")
        .output()
        .expect("run r2 raw object store");
    assert!(!out_r2_raw.status.success());
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out_r2_raw.stdout),
        String::from_utf8_lossy(&out_r2_raw.stderr)
    );
    assert!(
        combined.contains("remote_shipper=true"),
        "expected build_remote_raw_object_store to wire R2 remote_shipper=true: {combined}"
    );
    assert!(
        combined.contains("invalid MABOX_OTLP_LISTEN_ADDR"),
        "expected clean exit at OTLP bind validation: {combined}"
    );

    // 5. `probe` subcommand exercises probe_crun_capabilities() with MABOX_NVIDIA_SMI_BIN stub.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        let smi_stub = base.join("fake-nvidia-smi.sh");
        fs::write(
            &smi_stub,
            "#!/bin/sh\necho '8.0, 580.105.08, 81920, NVIDIA A100-SXM4-80GB'\n",
        )
        .expect("write smi stub");
        fs::set_permissions(&smi_stub, fs::Permissions::from_mode(0o755)).expect("chmod smi");
        let out_probe = Command::new(bin)
            .arg("probe")
            .env("MABOX_NVIDIA_SMI_BIN", &smi_stub)
            .output()
            .expect("run probe");
        assert!(out_probe.status.success());
        let report: serde_json::Value =
            serde_json::from_slice(&out_probe.stdout).expect("parse probe json");
        let crun = &report["crun"];
        assert!(
            crun["supported"].as_bool().unwrap_or(false) || crun["detail"].is_string(),
            "expected non-default crun capabilities: {crun}"
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            crun["gpu_vram_mib"].as_u64(),
            Some(81_920),
            "expected MABOX_NVIDIA_SMI_BIN override to populate crun.gpu_vram_mib: {crun}"
        );
    }

    // 6. Compute-role `MABOX_RUNTIME=gvisor` MUST also wire `MABOX_STORAGE_BACKEND=object`
    //    (fail-closed on missing bucket AND report `remote_storage=true` when configured, #279).
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt as _;

        let fake_runsc = base.join("fake-runsc-r2.sh");
        fs::write(
            &fake_runsc,
            "#!/bin/sh\ncase \"$1\" in\n  --version) echo 'runsc version release-20261214.0' ;;\n  flags) echo '  -overlay2 string' ;;\n  *) exit 0 ;;\nesac\n",
        )
        .expect("write fake runsc");
        fs::set_permissions(&fake_runsc, fs::Permissions::from_mode(0o755))
            .expect("chmod fake runsc");

        let out_gv_no_bucket = Command::new(bin)
            .args(["serve-control"])
            .env("MABOX_CONTROL_ENDPOINT", "http://127.0.0.1:1")
            .env("MABOX_CLOUD_ONLY", "0")
            .env("MABOX_RUNTIME", "gvisor")
            .env("MABOX_RUNSC_BIN", &fake_runsc)
            .env("MABOX_STATE_DIR", base.join("gv-no-bucket"))
            .env("MABOX_STORAGE_BACKEND", "object")
            .env(
                "MABOX_OBJECT_STORE_ENDPOINT",
                "https://acct.r2.cloudflarestorage.com",
            )
            .env("MABOX_OBJECT_STORE_PROVIDER", "r2")
            .env_remove("MABOX_OBJECT_STORE_BUCKET")
            .output()
            .expect("run gvisor r2 no bucket");
        assert!(!out_gv_no_bucket.status.success());
        let stderr_gv = String::from_utf8_lossy(&out_gv_no_bucket.stderr);
        assert!(
            stderr_gv.contains("MABOX_OBJECT_STORE_BUCKET is required"),
            "expected gvisor compute role to validate/build remote R2 backend: {stderr_gv}"
        );

        let out_gv_r2 = Command::new(bin)
            .args(["serve-control"])
            .env("MABOX_CONTROL_ENDPOINT", "http://127.0.0.1:1")
            .env("MABOX_CLOUD_ONLY", "0")
            .env("MABOX_RUNTIME", "gvisor")
            .env("MABOX_RUNSC_BIN", &fake_runsc)
            .env("MABOX_STATE_DIR", base.join("gv-r2-ok"))
            .env("MABOX_STORAGE_BACKEND", "object")
            .env(
                "MABOX_OBJECT_STORE_ENDPOINT",
                "https://acct.r2.cloudflarestorage.com",
            )
            .env("MABOX_OBJECT_STORE_PROVIDER", "r2")
            .env("MABOX_OBJECT_STORE_BUCKET", "mabox-gpu-r2")
            .env("MABOX_OBJECT_STORE_ACCESS_KEY_ID", "ak")
            .env("MABOX_OBJECT_STORE_SECRET_ACCESS_KEY", "sk")
            .env_remove("MABOX_OBJECT_STORE_REGION")
            .env("MABOX_TELEMETRY_SPOOL_DIR", base.join("gv-r2-spool"))
            .env("MABOX_OTLP_LISTEN_ADDR", "not-a-valid-addr")
            .output()
            .expect("run gvisor r2 ok");
        assert!(!out_gv_r2.status.success());
        let gv_combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out_gv_r2.stdout),
            String::from_utf8_lossy(&out_gv_r2.stderr)
        );
        assert!(
            gv_combined.contains("runtime=gvisor") && gv_combined.contains("remote_storage=true"),
            "expected gvisor compute banner to confirm remote_storage=true: {gv_combined}"
        );
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn node_agent_http_control_transport_posts_node_poll_issue_196() {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    let bin = env!("CARGO_BIN_EXE_mabox-node-agent");
    let base = std::env::temp_dir().join(format!(
        "mabox-node-agent-http-poll-196-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("mkdir");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock control");
    let addr = listener.local_addr().expect("local_addr");
    listener
        .set_nonblocking(true)
        .expect("set_nonblocking mock control");

    let saw_poll = Arc::new(AtomicBool::new(false));
    let saw_rdma_domain = Arc::new(AtomicBool::new(false));
    let stop_server = Arc::new(AtomicBool::new(false));
    let saw_poll_srv = Arc::clone(&saw_poll);
    let saw_rdma_srv = Arc::clone(&saw_rdma_domain);
    let stop_srv = Arc::clone(&stop_server);
    let server_handle = thread::spawn(move || {
        while !stop_srv.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0_u8; 8192];
                    if let Ok(n) = stream.read(&mut buf) {
                        let req = String::from_utf8_lossy(&buf[..n]);
                        if req.starts_with("POST /v1/node/poll ") {
                            saw_poll_srv.store(true, Ordering::Release);
                            if req.contains("\"rdma_topology_domain\":\"ib-rack-07\"") {
                                saw_rdma_srv.store(true, Ordering::Release);
                            }
                        }
                    }
                    let body = r#"{"commands":[],"execs":[],"orphan_reaps":[]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let mut child = Command::new(bin)
        .args(["serve-control", "--role", "cache-only"])
        .env("MABOX_CONTROL_ENDPOINT", format!("http://{addr}"))
        .env("MABOX_CLOUD_ONLY", "0")
        .env("MABOX_STATE_DIR", &base)
        .env("MABOX_PEER_LISTEN_ADDR", "127.0.0.1:0")
        .env("MABOX_PEER_AUTH_TOKEN", "test-peer-token")
        .env("MABOX_POLL_INTERVAL_MS", "20")
        .env("MABOX_RDMA_TOPOLOGY_DOMAIN", "  ib-rack-07  ")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn mabox-node-agent");

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !saw_poll.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(20));
    }

    let _ = child.kill();
    let _ = child.wait();
    stop_server.store(true, Ordering::Release);
    let _ = server_handle.join();
    let _ = fs::remove_dir_all(&base);

    assert!(
        saw_poll.load(Ordering::Acquire),
        "mabox-node-agent must invoke HttpControlTransport::poll against POST /v1/node/poll"
    );
    assert!(
        saw_rdma_domain.load(Ordering::Acquire),
        "mabox-node-agent must normalize and advertise MABOX_RDMA_TOPOLOGY_DOMAIN in POST /v1/node/poll"
    );
}

#[test]
fn node_agent_serve_control_rejects_invalid_pressure_thresholds_issue_145() {
    use std::thread;
    use std::time::{Duration, Instant};

    let bin = env!("CARGO_BIN_EXE_mabox-node-agent");
    let base = std::env::temp_dir().join(format!(
        "mabox-node-agent-pressure-validate-145-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("mkdir");

    // Balloon deflate >= soft reclaim MUST fail closed on startup (`overcommit.validate()`).
    let mut child = Command::new(bin)
        .args(["serve-control", "--role", "cache-only"])
        .env("MABOX_CONTROL_ENDPOINT", "http://127.0.0.1:1")
        .env("MABOX_CLOUD_ONLY", "0")
        .env("MABOX_STATE_DIR", &base)
        .env("MABOX_PEER_LISTEN_ADDR", "127.0.0.1:0")
        .env("MABOX_PEER_AUTH_TOKEN", "test-peer-token")
        .env("MABOX_BALLOON_RECLAIM_THRESHOLD_PCT", "75")
        .env("MABOX_BALLOON_DEFLATE_MEM_PCT", "80")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn mabox-node-agent");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut exit_status = None;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().expect("try_wait") {
            exit_status = Some(status);
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    if exit_status.is_none() {
        let _ = child.kill();
    }
    let _ = child.wait();
    let _ = fs::remove_dir_all(&base);
    let status = exit_status.expect(
        "mabox-node-agent must exit promptly instead of running when balloon_deflate >= soft_reclaim",
    );
    assert!(
        !status.success(),
        "mabox-node-agent must fail closed when balloon_deflate >= soft_reclaim"
    );
}

#[test]
fn node_agent_help_documents_async_evict_reap_flag_issue_350() {
    let bin = env!("CARGO_BIN_EXE_mabox-node-agent");
    let out = Command::new(bin)
        .arg("--help")
        .output()
        .expect("run mabox-node-agent --help");
    assert!(out.status.success(), "mabox-node-agent --help must succeed");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("MABOX_ASYNC_EVICT_REAP"),
        "help output must document MABOX_ASYNC_EVICT_REAP: {stdout}"
    );
}
