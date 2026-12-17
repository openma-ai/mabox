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
