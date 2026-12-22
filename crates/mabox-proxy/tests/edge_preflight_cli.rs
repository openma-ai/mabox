use std::process::Command;

#[test]
fn edge_proxy_cli_help_and_fail_closed_env_preflight() {
    let bin = env!("CARGO_BIN_EXE_mabox-edge-proxy");

    let help = Command::new(bin)
        .arg("--help")
        .output()
        .expect("run mabox-edge-proxy --help");
    assert!(
        help.status.success(),
        "expected --help to exit 0, stderr={}",
        String::from_utf8_lossy(&help.stderr)
    );
    let help_stdout = String::from_utf8_lossy(&help.stdout);
    assert!(
        help_stdout.contains("--force"),
        "expected --help to document --force, got: {help_stdout}"
    );

    let failed = Command::new(bin)
        .env_remove("MABOX_CONTROL_ENDPOINT")
        .env_remove("MABOX_CONTROL_API_TOKEN")
        .env_remove("MABOX_EDGE_PUBLIC_ADDR")
        .env("MABOX_CONTROL_URL", "https://127.0.0.1:8443")
        .output()
        .expect("run mabox-edge-proxy with unsupported env var");
    assert!(
        !failed.status.success(),
        "expected fail-closed non-zero exit for MABOX_CONTROL_URL"
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&failed.stdout),
        String::from_utf8_lossy(&failed.stderr)
    );
    assert!(
        combined.contains("MABOX_CONTROL_URL"),
        "expected diagnostic naming MABOX_CONTROL_URL, got: {combined}"
    );
    assert!(
        combined.contains("--force"),
        "expected diagnostic mentioning --force override, got: {combined}"
    );
}
