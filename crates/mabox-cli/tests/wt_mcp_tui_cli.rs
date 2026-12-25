#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempRepo(PathBuf);

impl TempRepo {
    fn new(prefix: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mabox-cli-e2e-{prefix}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir temp repo");
        git(&dir, &["init", "-b", "main"]);
        fs::write(dir.join("README.md"), "# CLI E2E\n").expect("write readme");
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-m", "initial"]);
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "core.hooksPath=/dev/null",
            "-C",
        ])
        .arg(dir)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn mabox_bin() -> &'static str {
    env!("CARGO_BIN_EXE_mabox")
}

#[test]
fn wt_help_documents_mcp_and_ui_watch_subcommands() {
    let out = Command::new(mabox_bin())
        .args(["wt", "--help"])
        .output()
        .expect("run mabox wt --help");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("mcp"), "help missing mcp: {stdout}");
    assert!(
        stdout.contains("ui | watch"),
        "help missing ui | watch: {stdout}"
    );
}

#[test]
fn wt_mcp_binary_speaks_clean_ndjson_on_stdout() {
    let repo = TempRepo::new("mcp");
    let wt_dir = repo.path().join(".wt-state");

    let mut child = Command::new(mabox_bin())
        .args(["wt", "mcp", "--repo"])
        .arg(repo.path())
        .env("MABOX_WORKTREES_DIR", &wt_dir)
        .env("MABOX_ENDPOINT", "http://127.0.0.1:1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mabox wt mcp");

    {
        let mut stdin = child.stdin.take().expect("stdin");
        stdin
            .write_all(
                concat!(
                    "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
                    "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
                    "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n",
                    "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}\n",
                    "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"wt_ls\",\"arguments\":{}}}\n",
                )
                .as_bytes(),
            )
            .expect("write stdin");
    }

    let out = child.wait_with_output().expect("wait mcp");
    assert!(
        out.status.success(),
        "mabox wt mcp failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        4,
        "expected 4 JSON-RPC replies, got: {stdout:?}"
    );

    let init: Value = serde_json::from_str(lines[0]).expect("parse init");
    assert_eq!(init["id"], 1);
    assert_eq!(init["result"]["serverInfo"]["name"], "mabox-wt");

    let ping: Value = serde_json::from_str(lines[1]).expect("parse ping");
    assert_eq!(ping["id"], 2);
    assert_eq!(ping["result"], serde_json::json!({}));

    let tools: Value = serde_json::from_str(lines[2]).expect("parse tools/list");
    assert_eq!(tools["id"], 3);
    assert_eq!(
        tools["result"]["tools"]
            .as_array()
            .expect("tools array")
            .len(),
        13
    );

    let ls: Value = serde_json::from_str(lines[3]).expect("parse wt_ls");
    assert_eq!(ls["id"], 4);
    assert_eq!(ls["result"]["isError"], false);
    assert_eq!(
        ls["result"]["structuredContent"]["worktrees"],
        serde_json::json!([])
    );
}

#[test]
fn wt_ui_and_watch_once_render_clean_snapshot() {
    let repo = TempRepo::new("tui");
    let wt_dir = repo.path().join(".wt-state");

    for sub in ["ui", "watch"] {
        let out = Command::new(mabox_bin())
            .args([
                "wt",
                sub,
                "--once",
                "--no-color",
                "--width",
                "100",
                "--height",
                "24",
                "--repo",
            ])
            .arg(repo.path())
            .env("MABOX_WORKTREES_DIR", &wt_dir)
            .env("MABOX_ENDPOINT", "http://127.0.0.1:1")
            .output()
            .expect("run mabox wt ui --once");
        assert!(
            out.status.success(),
            "mabox wt {sub} --once failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("mabox wt ui"),
            "missing header in `{sub}`: {stdout}"
        );
        assert!(
            stdout.contains("[WORKTREES *]"),
            "missing table header in `{sub}`: {stdout}"
        );
        assert!(
            stdout.contains("[DIFF PREVIEW]"),
            "missing diff pane in `{sub}`: {stdout}"
        );
        assert!(
            !stdout.contains("\x1b["),
            "unexpected ANSI escape in --no-color output: {stdout:?}"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn wt_init_cli_supports_preset_no_warmup_dry_run_and_template_tip() {
    let repo = TempRepo::new("init-cli");
    let wt_dir = repo.path().join(".wt-state");
    fs::write(repo.path().join("package.json"), r#"{"name":"demo"}"#).expect("write pkg");
    fs::write(
        repo.path().join("pnpm-lock.yaml"),
        "lockfileVersion: '9.0'\n",
    )
    .expect("write lock");

    // 1. `--dry-run --no-warmup --prepare-base` must preview without writing or calling daemon.
    let dry = Command::new(mabox_bin())
        .args([
            "wt",
            "init",
            "--preset",
            "auto",
            "--no-warmup",
            "--dry-run",
            "--prepare-base",
        ])
        .arg(repo.path())
        .env("MABOX_WORKTREES_DIR", &wt_dir)
        .env("MABOX_NO_AUTO_DEV", "1")
        .env("MABOX_ENDPOINT", "http://127.0.0.1:1")
        .output()
        .expect("run dry-run init");
    assert!(
        dry.status.success(),
        "dry-run init failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_out = String::from_utf8_lossy(&dry.stdout);
    assert!(dry_out.contains("dry-run preview"), "stdout={dry_out}");
    assert!(!dry_out.contains("base_warmup_cmd"), "stdout={dry_out}");
    assert!(
        !repo.path().join(".mabox/workspace.toml").exists(),
        "dry-run must not write workspace.toml"
    );

    // 1b. `--json --dry-run --prepare-base` must NEVER invoke `refresh_base`
    //     (so JSON output stays flat `InitResult` with no `"base"` wrapper,
    //     even on Linux ext4 where `refresh_base` falls back to `OverlayFs`).
    let dry_json = Command::new(mabox_bin())
        .args([
            "wt",
            "init",
            "--json",
            "--preset",
            "auto",
            "--no-warmup",
            "--dry-run",
            "--prepare-base",
        ])
        .arg(repo.path())
        .env("MABOX_WORKTREES_DIR", &wt_dir)
        .env("MABOX_NO_AUTO_DEV", "1")
        .env("MABOX_ENDPOINT", "http://127.0.0.1:1")
        .output()
        .expect("run dry-run json init");
    assert!(
        dry_json.status.success(),
        "dry-run json init failed: {}",
        String::from_utf8_lossy(&dry_json.stderr)
    );
    let dry_val: Value =
        serde_json::from_slice(&dry_json.stdout).expect("parse dry-run json output");
    assert_eq!(dry_val["written"], false);
    assert!(
        dry_val.get("base").is_none(),
        "--dry-run --prepare-base must not populate base result: {dry_val}"
    );
    assert!(
        !wt_dir.exists(),
        "--dry-run --prepare-base must not touch worktrees_root"
    );

    // 2. Real init with preset prints template build tip when `--template` is unset.
    let real = Command::new(mabox_bin())
        .args(["wt", "init", "--preset", "node"])
        .arg(repo.path())
        .env("MABOX_WORKTREES_DIR", &wt_dir)
        .env("MABOX_NO_AUTO_DEV", "1")
        .env("MABOX_ENDPOINT", "http://127.0.0.1:1")
        .output()
        .expect("run real init");
    assert!(
        real.status.success(),
        "real init failed: {}",
        String::from_utf8_lossy(&real.stderr)
    );
    let real_out = String::from_utf8_lossy(&real.stdout);
    assert!(
        real_out.contains("tip: for full node toolchain"),
        "stdout={real_out}"
    );
    assert!(repo.path().join(".mabox/workspace.toml").is_file());

    // 3. Explicit `--template` suppresses the template build tip.
    let with_tpl = Command::new(mabox_bin())
        .args(["wt", "init", "--preset", "node", "--template", "custom-tpl"])
        .arg(repo.path())
        .env("MABOX_WORKTREES_DIR", &wt_dir)
        .env("MABOX_NO_AUTO_DEV", "1")
        .env("MABOX_ENDPOINT", "http://127.0.0.1:1")
        .output()
        .expect("run init with template");
    assert!(with_tpl.status.success());
    let tpl_out = String::from_utf8_lossy(&with_tpl.stdout);
    assert!(
        !tpl_out.contains("tip: for full"),
        "explicit --template must suppress tip: {tpl_out}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn wt_mcp_init_tool_forwards_all_options() {
    let repo = TempRepo::new("mcp-init");
    let wt_dir = repo.path().join(".wt-state");
    fs::write(repo.path().join("package.json"), r#"{"name":"demo"}"#).expect("write pkg");

    let req1 = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "wt_init",
            "arguments": {
                "preset": "node",
                "template": "custom-node",
                "test_cmd": "pnpm test",
                "storage_backend": "overlayfs",
                "vcpu": 6,
                "memory_mib": 8192,
                "base_exclude": ["**/coverage"],
                "base_warmup_cmd": "pnpm install --offline",
                "extra_hide": ["*.secret"],
                "allow_hosts": ["npm.internal.example"],
                "dry_run": true
            }
        }
    });
    let req2 = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "wt_init",
            "arguments": {
                "preset": "node",
                "no_warmup": true,
                "dry_run": false
            }
        }
    });

    let mut child = Command::new(mabox_bin())
        .args(["wt", "mcp", "--repo"])
        .arg(repo.path())
        .env("MABOX_WORKTREES_DIR", &wt_dir)
        .env("MABOX_ENDPOINT", "http://127.0.0.1:1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mabox wt mcp");
    {
        let mut stdin = child.stdin.take().expect("stdin");
        let payload = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"initialize\",\"params\":{{}}}}\n{req1}\n{req2}\n"
        );
        stdin.write_all(payload.as_bytes()).expect("write stdin");
    }

    let out = child.wait_with_output().expect("wait mcp");
    assert!(
        out.status.success(),
        "mcp failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    let lines: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse jsonrpc"))
        .collect();
    assert_eq!(lines.len(), 3);

    let r1 = &lines[1]["result"]["structuredContent"];
    assert_eq!(r1["written"], false);
    assert_eq!(r1["resolved_preset"]["preset"], "node");
    assert_eq!(r1["config"]["template"], "custom-node");
    assert_eq!(r1["config"]["test_cmd"], "pnpm test");
    assert_eq!(r1["config"]["runtime"]["storage_backend"], "overlay-fs");
    assert_eq!(r1["config"]["runtime"]["vcpu"], 6);
    assert_eq!(r1["config"]["runtime"]["memory_mib"], 8192);
    assert_eq!(
        r1["config"]["runtime"]["base_warmup_cmd"],
        "pnpm install --offline"
    );
    assert!(
        r1["config"]["runtime"]["base_exclude"]
            .as_array()
            .expect("base_exclude")
            .iter()
            .any(|v| v == "**/coverage")
    );
    assert!(
        r1["config"]["shadow"]["hide"]
            .as_array()
            .expect("shadow.hide")
            .iter()
            .any(|v| v == "*.secret")
    );
    assert!(
        r1["config"]["network"]["allow_hosts"]
            .as_array()
            .expect("allow_hosts")
            .iter()
            .any(|v| v == "npm.internal.example")
    );

    let r2 = &lines[2]["result"]["structuredContent"];
    assert_eq!(r2["written"], true);
    assert!(r2["config"]["runtime"]["base_warmup_cmd"].is_null());
    assert!(repo.path().join(".mabox/workspace.toml").is_file());
}

#[test]
fn doctor_cli_reports_gvisor_and_crun_in_text_and_json() {
    let json_out = Command::new(mabox_bin())
        .args(["doctor", "--json"])
        .output()
        .expect("run mabox doctor --json");
    assert!(
        json_out.status.success(),
        "doctor --json failed: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let parsed: Value =
        serde_json::from_slice(&json_out.stdout).expect("doctor --json must emit valid JSON");
    assert!(parsed.get("gvisor").is_some(), "missing gvisor in {parsed}");
    assert!(parsed.get("crun").is_some(), "missing crun in {parsed}");
    assert!(
        parsed
            .get("host_kernel")
            .and_then(|k| k.get("supports_ublk_zero_copy"))
            .and_then(Value::as_bool)
            .is_some(),
        "missing host_kernel.supports_ublk_zero_copy in {parsed}"
    );

    let text_out = Command::new(mabox_bin())
        .arg("doctor")
        .output()
        .expect("run mabox doctor");
    assert!(
        text_out.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&text_out.stderr)
    );
    let text = String::from_utf8(text_out.stdout).expect("utf8 doctor output");
    assert!(
        text.contains("gVisor (runsc):"),
        "doctor output missing gVisor line: {text}"
    );
    assert!(
        text.contains("Daemonless crun:"),
        "doctor output missing crun line: {text}"
    );

    let help_out = Command::new(mabox_bin())
        .arg("--help")
        .output()
        .expect("run mabox --help");
    assert!(help_out.status.success(), "--help failed");
    let help = String::from_utf8(help_out.stdout).expect("utf8 help");
    assert!(
        help.contains("mabox") && help.contains("doctor"),
        "help output missing expected usage text: {help}"
    );

    let ver_out = Command::new(mabox_bin())
        .arg("--version")
        .output()
        .expect("run mabox --version");
    assert!(ver_out.status.success(), "--version failed");
    let ver = String::from_utf8(ver_out.stdout).expect("utf8 version");
    assert!(
        ver.starts_with("mabox "),
        "unexpected --version output: {ver}"
    );

    for args in [vec!["--json", "version"], vec!["version", "--json"]] {
        let out = Command::new(mabox_bin())
            .args(&args)
            .output()
            .expect("run mabox version json");
        assert!(out.status.success(), "mabox {args:?} failed");
        let parsed: Value =
            serde_json::from_slice(&out.stdout).expect("version json output must be valid JSON");
        assert_eq!(parsed["name"], "mabox");
        assert!(parsed["version"].as_str().is_some_and(|s| !s.is_empty()));
    }
}
