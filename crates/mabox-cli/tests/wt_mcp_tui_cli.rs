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
        11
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
