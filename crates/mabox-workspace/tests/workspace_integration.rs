#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use mabox_workspace::{
    BoxFuture, CreateSandboxRequest, DEFAULT_HIDE_PATHS, DEFAULT_MAX_PATCH_BYTES, DiffOptions,
    EngineSettings, ExecOutput, ExecRequest, ForkOptions, ForkSandboxRequest, InitOptions,
    MergeStatus, PublishMode, PublishOptions, SandboxInfo, SecretSpec, StorageBackend,
    TemplateInfo, WorkspaceConfig, WorkspaceControlClient, WorkspaceEngine, WorkspaceError,
    WorktreeRegistry, WorktreeState, discover_repo_root, export_incremental_bundle,
    freeze_cow_directory_with_excludes, has_ext4_superblock, parse_workspace_toml,
    render_workspace_toml, validate_patch,
};
use serde_json::Value;

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mabox-ws-test-{prefix}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args([
            "-c",
            "user.name=Test User",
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
        "git {args:?} failed in {}: {}",
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_sample_repo(dir: &Path) -> String {
    git(dir, &["init", "-b", "main"]);
    fs::create_dir_all(dir.join("src")).expect("mkdir src");
    fs::write(dir.join(".gitignore"), "node_modules/\ntarget/\n").expect("write gitignore");
    fs::write(dir.join("README.md"), "# Sample\n").expect("write readme");
    fs::write(
        dir.join("src/lib.rs"),
        "pub fn answer() -> u32 {\n    42\n}\n",
    )
    .expect("write lib");
    git(dir, &["add", "."]);
    git(dir, &["commit", "-m", "initial commit"]);
    git(dir, &["rev-parse", "HEAD"])
}

#[derive(Clone)]
struct MockSandboxState {
    info: SandboxInfo,
    repo_dir: PathBuf,
    checkpoints: HashMap<String, PathBuf>,
}

/// Real-Git-backed in-process mock `WorkspaceControlClient`.
///
/// Materializes each sandbox's `/repo` in an isolated temp directory (cloning
/// the shadow mount source) and executes real shell/git commands inside it.
struct LocalGitMockClient {
    root: PathBuf,
    sandboxes: Mutex<HashMap<String, MockSandboxState>>,
    create_count: AtomicU64,
    create_specs: Mutex<Vec<(String, u8, u32)>>,
    fork_calls: Mutex<Vec<(String, String, String)>>,
    restore_calls: Mutex<Vec<(String, String)>>,
}

impl LocalGitMockClient {
    fn new(root: PathBuf) -> Self {
        fs::create_dir_all(&root).expect("create mock root");
        Self {
            root,
            sandboxes: Mutex::new(HashMap::new()),
            create_count: AtomicU64::new(0),
            create_specs: Mutex::new(Vec::new()),
            fork_calls: Mutex::new(Vec::new()),
            restore_calls: Mutex::new(Vec::new()),
        }
    }

    fn created_sandboxes(&self) -> u64 {
        self.create_count.load(Ordering::Relaxed)
    }

    fn recorded_create_specs(&self) -> Vec<(String, u8, u32)> {
        self.create_specs.lock().expect("lock").clone()
    }
}

fn copy_dir_all(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("mkdir dst");
    for entry in fs::read_dir(src).expect("read_dir") {
        let entry = entry.expect("entry");
        let ty = entry.file_type().expect("file_type");
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &dst_path);
        } else if ty.is_file() {
            fs::copy(entry.path(), dst_path).expect("copy file");
        }
    }
}

fn map_guest_path(sandbox_root: &Path, repo_dir: &Path, guest_path: &str) -> PathBuf {
    if let Some(rel) = guest_path.strip_prefix("/repo/") {
        repo_dir.join(rel)
    } else if guest_path == "/repo" {
        repo_dir.to_path_buf()
    } else if let Some(rel) = guest_path.strip_prefix("/tmp/") {
        sandbox_root.join("tmp").join(rel)
    } else {
        sandbox_root.join(guest_path.trim_start_matches('/'))
    }
}

impl WorkspaceControlClient for LocalGitMockClient {
    fn healthz(&self) -> BoxFuture<'_, bool> {
        Box::pin(async { Ok(true) })
    }

    fn list_sandboxes<'a>(&'a self, tenant: &'a str) -> BoxFuture<'a, Vec<SandboxInfo>> {
        Box::pin(async move {
            let guard = self.sandboxes.lock().expect("lock");
            Ok(guard
                .values()
                .filter(|s| s.info.tenant == tenant)
                .map(|s| s.info.clone())
                .collect())
        })
    }

    fn get_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
    ) -> BoxFuture<'a, Option<SandboxInfo>> {
        Box::pin(async move {
            let guard = self.sandboxes.lock().expect("lock");
            Ok(guard
                .get(sandbox_id)
                .filter(|s| s.info.tenant == tenant)
                .map(|s| s.info.clone()))
        })
    }

    fn create_and_start_sandbox(
        &self,
        request: CreateSandboxRequest,
    ) -> BoxFuture<'_, SandboxInfo> {
        Box::pin(async move {
            self.create_count.fetch_add(1, Ordering::Relaxed);
            self.create_specs.lock().expect("lock").push((
                request.sandbox_id.clone(),
                request.vcpu_count,
                request.memory_mib,
            ));
            let sb_root = self.root.join(&request.sandbox_id);
            let repo_dir = sb_root.join("repo");
            fs::create_dir_all(sb_root.join("tmp")).expect("mkdir tmp");
            if let Some(mount) = request.mounts.first() {
                copy_dir_all(Path::new(&mount.source), &repo_dir);
            } else {
                fs::create_dir_all(&repo_dir).expect("mkdir repo");
            }
            let info = SandboxInfo {
                tenant: request.tenant,
                sandbox: request.sandbox_id.clone(),
                observed: "Running".to_owned(),
                revision: 2,
                assigned_node: Some("mock-node".to_owned()),
                checkpoint_id: None,
            };
            self.sandboxes.lock().expect("lock").insert(
                request.sandbox_id,
                MockSandboxState {
                    info: info.clone(),
                    repo_dir,
                    checkpoints: HashMap::new(),
                },
            );
            Ok(info)
        })
    }

    fn exec(&self, request: ExecRequest) -> BoxFuture<'_, ExecOutput> {
        Box::pin(async move {
            let (sb_root, repo_dir) = {
                let guard = self.sandboxes.lock().expect("lock");
                let sb = guard.get(&request.sandbox_id).ok_or_else(|| {
                    WorkspaceError::ControlPlane(format!(
                        "sandbox {} not found",
                        request.sandbox_id
                    ))
                })?;
                (self.root.join(&request.sandbox_id), sb.repo_dir.clone())
            };

            let cwd = request.cwd.as_deref().map_or_else(
                || repo_dir.clone(),
                |c| map_guest_path(&sb_root, &repo_dir, c),
            );

            // Translate `/tmp/mabox-...` references in inline scripts to this sandbox's private tmp dir.
            let tmp_dir = sb_root.join("tmp");
            let program = request.command[0].clone();
            let mut args: Vec<String> = request.command[1..]
                .iter()
                .map(|arg| {
                    arg.replace("/tmp/mabox-", &format!("{}/mabox-", tmp_dir.display()))
                        .replace("/repo/", &format!("{}/", repo_dir.display()))
                })
                .collect();
            if program == "rm" {
                args = args
                    .into_iter()
                    .map(|a| {
                        if a.starts_with("/repo/") || a.starts_with("/tmp/") {
                            map_guest_path(&sb_root, &repo_dir, &a)
                                .to_string_lossy()
                                .into_owned()
                        } else {
                            a
                        }
                    })
                    .collect();
            }

            let out = Command::new(&program)
                .args(&args)
                .current_dir(&cwd)
                .envs(&request.env)
                .output()
                .map_err(WorkspaceError::Io)?;
            Ok(ExecOutput {
                exit_code: out.status.code().unwrap_or(-1),
                stdout: out.stdout,
                stderr: out.stderr,
            })
        })
    }

    fn pause_sandbox<'a>(
        &'a self,
        _tenant: &'a str,
        sandbox_id: &'a str,
        checkpoint_id: &'a str,
    ) -> BoxFuture<'a, SandboxInfo> {
        Box::pin(async move {
            let mut guard = self.sandboxes.lock().expect("lock");
            let sb = guard.get_mut(sandbox_id).ok_or_else(|| {
                WorkspaceError::ControlPlane(format!("sandbox {sandbox_id} not found"))
            })?;
            let cp_dir = self
                .root
                .join("checkpoints")
                .join(format!("{sandbox_id}-{checkpoint_id}"));
            let _ = fs::remove_dir_all(&cp_dir);
            copy_dir_all(&sb.repo_dir, &cp_dir);
            sb.checkpoints.insert(checkpoint_id.to_owned(), cp_dir);
            "Paused".clone_into(&mut sb.info.observed);
            sb.info.revision += 1;
            sb.info.checkpoint_id = Some(checkpoint_id.to_owned());
            Ok(sb.info.clone())
        })
    }

    fn resume_sandbox<'a>(
        &'a self,
        _tenant: &'a str,
        sandbox_id: &'a str,
    ) -> BoxFuture<'a, SandboxInfo> {
        Box::pin(async move {
            let mut guard = self.sandboxes.lock().expect("lock");
            let sb = guard.get_mut(sandbox_id).ok_or_else(|| {
                WorkspaceError::ControlPlane(format!("sandbox {sandbox_id} not found"))
            })?;
            "Running".clone_into(&mut sb.info.observed);
            sb.info.revision += 1;
            Ok(sb.info.clone())
        })
    }

    fn fork_sandbox(&self, request: ForkSandboxRequest) -> BoxFuture<'_, SandboxInfo> {
        Box::pin(async move {
            self.fork_calls.lock().expect("lock").push((
                request.source_sandbox.clone(),
                request.child_sandbox.clone(),
                request.checkpoint_id.clone(),
            ));
            let mut guard = self.sandboxes.lock().expect("lock");
            let src_dir = {
                let parent = guard.get(&request.source_sandbox).ok_or_else(|| {
                    WorkspaceError::ControlPlane(format!(
                        "parent {} not found",
                        request.source_sandbox
                    ))
                })?;
                parent
                    .checkpoints
                    .get(&request.checkpoint_id)
                    .cloned()
                    .unwrap_or_else(|| parent.repo_dir.clone())
            };
            let child_root = self.root.join(&request.child_sandbox);
            let child_repo = child_root.join("repo");
            fs::create_dir_all(child_root.join("tmp")).expect("mkdir tmp");
            copy_dir_all(&src_dir, &child_repo);
            let info = SandboxInfo {
                tenant: request.tenant,
                sandbox: request.child_sandbox.clone(),
                observed: "Running".to_owned(),
                revision: 2,
                assigned_node: Some("mock-node".to_owned()),
                checkpoint_id: Some(request.checkpoint_id),
            };
            guard.insert(
                request.child_sandbox,
                MockSandboxState {
                    info: info.clone(),
                    repo_dir: child_repo,
                    checkpoints: HashMap::new(),
                },
            );
            Ok(info)
        })
    }

    fn restore_sandbox<'a>(
        &'a self,
        _tenant: &'a str,
        sandbox_id: &'a str,
        checkpoint_id: &'a str,
    ) -> BoxFuture<'a, SandboxInfo> {
        Box::pin(async move {
            self.restore_calls
                .lock()
                .expect("lock")
                .push((sandbox_id.to_owned(), checkpoint_id.to_owned()));
            let mut guard = self.sandboxes.lock().expect("lock");
            let sb = guard.get_mut(sandbox_id).ok_or_else(|| {
                WorkspaceError::ControlPlane(format!("sandbox {sandbox_id} not found"))
            })?;
            if let Some(cp_dir) = sb.checkpoints.get(checkpoint_id).cloned() {
                let _ = fs::remove_dir_all(&sb.repo_dir);
                copy_dir_all(&cp_dir, &sb.repo_dir);
            }
            "Running".clone_into(&mut sb.info.observed);
            sb.info.revision += 1;
            Ok(sb.info.clone())
        })
    }

    fn destroy_sandbox<'a>(&'a self, _tenant: &'a str, sandbox_id: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let mut guard = self.sandboxes.lock().expect("lock");
            if let Some(sb) = guard.get_mut(sandbox_id) {
                "Stopped".clone_into(&mut sb.info.observed);
            }
            Ok(())
        })
    }

    fn write_guest_file<'a>(
        &'a self,
        _tenant: &'a str,
        sandbox_id: &'a str,
        guest_path: &'a str,
        bytes: &'a [u8],
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let (sb_root, repo_dir) = {
                let guard = self.sandboxes.lock().expect("lock");
                let sb = guard.get(sandbox_id).ok_or_else(|| {
                    WorkspaceError::ControlPlane(format!("sandbox {sandbox_id} not found"))
                })?;
                (self.root.join(sandbox_id), sb.repo_dir.clone())
            };
            let host_target = map_guest_path(&sb_root, &repo_dir, guest_path);
            if let Some(parent) = host_target.parent() {
                fs::create_dir_all(parent).map_err(WorkspaceError::Io)?;
            }
            fs::write(host_target, bytes).map_err(WorkspaceError::Io)?;
            Ok(())
        })
    }

    fn read_guest_file<'a>(
        &'a self,
        _tenant: &'a str,
        sandbox_id: &'a str,
        guest_path: &'a str,
    ) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let (sb_root, repo_dir) = {
                let guard = self.sandboxes.lock().expect("lock");
                let sb = guard.get(sandbox_id).ok_or_else(|| {
                    WorkspaceError::ControlPlane(format!("sandbox {sandbox_id} not found"))
                })?;
                (self.root.join(sandbox_id), sb.repo_dir.clone())
            };
            let host_target = map_guest_path(&sb_root, &repo_dir, guest_path);
            fs::read(host_target).map_err(WorkspaceError::Io)
        })
    }

    fn get_template<'a>(
        &'a self,
        _tenant: &'a str,
        _template_id: &'a str,
    ) -> BoxFuture<'a, Option<TemplateInfo>> {
        Box::pin(async { Ok(None) })
    }

    fn rebuild_template<'a>(
        &'a self,
        _tenant: &'a str,
        template_id: &'a str,
        spec: Value,
    ) -> BoxFuture<'a, TemplateInfo> {
        Box::pin(async move {
            Ok(TemplateInfo {
                template_id: template_id.to_owned(),
                version: 2,
                status: "ready".to_owned(),
                has_start_cmd: false,
                spec,
            })
        })
    }
}

#[test]
fn config_toml_round_trip_and_validation() {
    let mut cfg = WorkspaceConfig {
        template: Some("rust-dev".to_owned()),
        test_cmd: Some("cargo test --quiet".to_owned()),
        default_base: "origin/main".to_owned(),
        publish_branch_prefix: "mabox/".to_owned(),
        ..WorkspaceConfig::default()
    };
    cfg.runtime.idle_evict_secs = 90;
    cfg.network.allow_hosts = vec!["api.github.com".to_owned(), "crates.io".to_owned()];
    cfg.secrets.insert(
        "GITHUB_TOKEN".to_owned(),
        SecretSpec {
            secret_ref: "env://GITHUB_TOKEN".to_owned(),
            hosts: vec!["api.github.com".to_owned()],
            placeholder: None,
        },
    );

    let rendered = render_workspace_toml(&cfg);
    let parsed = parse_workspace_toml(&rendered).expect("parse rendered workspace.toml");
    assert_eq!(parsed, cfg);

    assert!(parse_workspace_toml("version = 99\n").is_err());
    assert!(parse_workspace_toml("workdir = \"relative/path\"\n").is_err());
    assert!(parse_workspace_toml("unknown_key = \"x\"\n").is_err());
}

#[test]
fn patch_validator_rejects_all_malicious_vectors() {
    let hides: Vec<String> = DEFAULT_HIDE_PATHS.iter().map(|s| (*s).to_owned()).collect();

    // 1. `.git/hooks/pre-commit` & case-insensitive `.GIT/config`
    let git_hook_patch = b"diff --git a/.git/hooks/pre-commit b/.git/hooks/pre-commit\nnew file mode 100755\n--- /dev/null\n+++ b/.git/hooks/pre-commit\n@@ -0,0 +1 @@\n+#!/bin/sh\n";
    assert!(matches!(
        validate_patch(git_hook_patch, &hides, DEFAULT_MAX_PATCH_BYTES),
        Err(WorkspaceError::UnsafePatch(_))
    ));

    let upper_git_patch = b"diff --git a/.GIT/config b/.GIT/config\n--- a/.GIT/config\n+++ b/.GIT/config\n@@ -1 +1 @@\n-a\n+b\n";
    assert!(matches!(
        validate_patch(upper_git_patch, &hides, DEFAULT_MAX_PATCH_BYTES),
        Err(WorkspaceError::UnsafePatch(_))
    ));

    // 2. Hidden `.env`, `.env.local`, and `*.pem`
    let env_patch = b"diff --git a/.env.local b/.env.local\nnew file mode 100644\n--- /dev/null\n+++ b/.env.local\n@@ -0,0 +1 @@\n+SECRET=1\n";
    assert!(matches!(
        validate_patch(env_patch, &hides, DEFAULT_MAX_PATCH_BYTES),
        Err(WorkspaceError::UnsafePatch(_))
    ));

    let pem_patch = b"diff --git a/certs/dev.pem b/certs/dev.pem\nnew file mode 100644\n--- /dev/null\n+++ b/certs/dev.pem\n@@ -0,0 +1 @@\n+KEY\n";
    assert!(matches!(
        validate_patch(pem_patch, &hides, DEFAULT_MAX_PATCH_BYTES),
        Err(WorkspaceError::UnsafePatch(_))
    ));

    // 3. Traversal, absolute path, Windows drive prefix
    let traversal = b"diff --git a/../escape.txt b/../escape.txt\n--- /dev/null\n+++ b/../escape.txt\n@@ -0,0 +1 @@\n+x\n";
    assert!(matches!(
        validate_patch(traversal, &hides, DEFAULT_MAX_PATCH_BYTES),
        Err(WorkspaceError::UnsafePatch(_))
    ));

    let win_drive = b"diff --git a/C:/evil.txt b/C:/evil.txt\n--- /dev/null\n+++ b/C:/evil.txt\n@@ -0,0 +1 @@\n+x\n";
    assert!(matches!(
        validate_patch(win_drive, &hides, DEFAULT_MAX_PATCH_BYTES),
        Err(WorkspaceError::UnsafePatch(_))
    ));

    // 4. Escaping symlink (both new file mode 120000 and modified index ... 120000)
    let escaping_new_link = b"diff --git a/src/link b/src/link\nnew file mode 120000\n--- /dev/null\n+++ b/src/link\n@@ -0,0 +1 @@\n+../../etc/passwd\n";
    assert!(matches!(
        validate_patch(escaping_new_link, &hides, DEFAULT_MAX_PATCH_BYTES),
        Err(WorkspaceError::UnsafePatch(_))
    ));

    let escaping_mod_link = b"diff --git a/src/link b/src/link\nindex 1111111..2222222 120000\n--- a/src/link\n+++ b/src/link\n@@ -1 +1 @@\n-lib.rs\n+/etc/shadow\n";
    assert!(matches!(
        validate_patch(escaping_mod_link, &hides, DEFAULT_MAX_PATCH_BYTES),
        Err(WorkspaceError::UnsafePatch(_))
    ));

    // 5. Safe relative symlink stays accepted
    let safe_link = b"diff --git a/src/sub/link b/src/sub/link\nnew file mode 120000\n--- /dev/null\n+++ b/src/sub/link\n@@ -0,0 +1 @@\n+../lib.rs\n";
    let summary = validate_patch(safe_link, &hides, DEFAULT_MAX_PATCH_BYTES)
        .expect("safe relative symlink inside repo must pass");
    assert_eq!(summary.files_changed, 1);

    // 6. Oversized patch rejected
    assert!(matches!(
        validate_patch(safe_link, &hides, 10),
        Err(WorkspaceError::UnsafePatch(_))
    ));
}

#[tokio::test]
async fn deferred_staging_case_sensitive_then_transparent_materialization() {
    let tmp = TempDir::new("deferred");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).expect("mkdir repo");
    let _head = init_sample_repo(&repo);
    fs::write(repo.join(".env"), "API_KEY=super-secret\n").expect("write .env");

    let wt_root = tmp.path().join("worktrees");
    let mock = LocalGitMockClient::new(tmp.path().join("mock-vms"));
    let engine = WorkspaceEngine::new(
        mock,
        EngineSettings {
            repo_root: repo.clone(),
            endpoint: "http://127.0.0.1:8080".to_owned(),
            tenant: "default".to_owned(),
            worktrees_root: wt_root,
            mabox_bin: None,
            auto_dev: false,
        },
    );

    let init = engine
        .init(InitOptions {
            storage_backend: Some(StorageBackend::OverlayFs),
            ..InitOptions::default()
        })
        .expect("init");
    assert!(init.config_path.is_file());

    // Fork starts in Staged state with ZERO microVM spawned.
    let forked = engine
        .fork(ForkOptions::new("feat-lazy"))
        .await
        .expect("fork");
    assert_eq!(forked.worktree.state, WorktreeState::Staged);
    assert_eq!(engine.client().created_sandboxes(), 0);

    // Hidden `.env` cannot be read or written even during the pre-VM Staged phase.
    assert!(matches!(
        engine.read_file("feat-lazy", ".env").await,
        Err(WorkspaceError::UnsafePatch(_))
    ));
    assert!(matches!(
        engine.write_file("feat-lazy", ".env", b"hack").await,
        Err(WorkspaceError::UnsafePatch(_))
    ));

    // Case-sensitive staging: `src/Foo.ts` and `src/foo.ts` stay distinct even on macOS APFS!
    engine
        .write_file("feat-lazy", "src/Foo.ts", b"export const UPPER = 1;\n")
        .await
        .expect("write Foo.ts");
    engine
        .write_file("feat-lazy", "src/foo.ts", b"export const lower = 2;\n")
        .await
        .expect("write foo.ts");
    assert_eq!(engine.client().created_sandboxes(), 0);
    assert_eq!(
        engine
            .read_file("feat-lazy", "src/Foo.ts")
            .await
            .expect("read Foo"),
        b"export const UPPER = 1;\n"
    );
    assert_eq!(
        engine
            .read_file("feat-lazy", "src/foo.ts")
            .await
            .expect("read foo"),
        b"export const lower = 2;\n"
    );

    // Diff works while still Staged (zero VM).
    let staged_diff = engine
        .diff("feat-lazy", DiffOptions::default())
        .await
        .expect("staged diff");
    assert_eq!(staged_diff.summary.files_changed, 2);
    assert_eq!(engine.client().created_sandboxes(), 0);

    // Stage an additional file and remove the lowercase duplicate before
    // materializing onto the host-FS mock (so case-insensitive APFS test hosts
    // don't collapse `Foo.ts`/`foo.ts` outside a real Linux ext4 guest).
    engine
        .delete_file("feat-lazy", "src/foo.ts")
        .await
        .expect("delete staged foo.ts");
    engine
        .write_file(
            "feat-lazy",
            "src/replayed.ts",
            b"export const REPLAYED = true;\n",
        )
        .await
        .expect("write replayed.ts");

    // First `exec` transparently materializes VM and replays staged writes.
    let out = engine
        .exec(
            "feat-lazy",
            &[
                "/bin/sh".to_owned(),
                "-lc".to_owned(),
                "test -f src/Foo.ts && test -f src/replayed.ts && test ! -f .env && cat src/Foo.ts"
                    .to_owned(),
            ],
            None,
            BTreeMap::new(),
            None,
        )
        .await
        .expect("exec");
    assert_eq!(out.exit_code, 0, "stderr: {}", out.stderr_lossy());
    assert_eq!(engine.client().created_sandboxes(), 1);
    assert!(out.stdout_lossy().contains("UPPER = 1"));
}

#[tokio::test]
async fn fork_from_origin_main_ignores_dirty_host_and_preserves_warm_deps() {
    let tmp = TempDir::new("origin-main");
    let bare = tmp.path().join("origin.git");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&bare).expect("mkdir bare");
    fs::create_dir_all(&repo).expect("mkdir repo");

    git(&bare, &["init", "--bare", "-b", "main"]);
    let origin_sha = init_sample_repo(&repo);
    git(&repo, &["remote", "add", "origin", &bare.to_string_lossy()]);
    git(&repo, &["push", "-u", "origin", "main"]);

    // Make a local commit ahead of origin/main + dirty working tree + warm ignored dep + hidden `.env`.
    fs::write(repo.join("README.md"), "# Local Commit Ahead\n").expect("write ahead");
    git(&repo, &["add", "README.md"]);
    git(&repo, &["commit", "-m", "local ahead"]);
    fs::write(repo.join("README.md"), "# Uncommitted Dirty Host\n").expect("write dirty");
    fs::create_dir_all(repo.join("node_modules/pkg")).expect("mkdir node_modules");
    fs::write(
        repo.join("node_modules/pkg/index.js"),
        "module.exports = 7;\n",
    )
    .expect("write dep");
    fs::write(repo.join(".env"), "TOP_SECRET=123\n").expect("write .env");

    let engine = WorkspaceEngine::new(
        LocalGitMockClient::new(tmp.path().join("mock-vms")),
        EngineSettings {
            repo_root: repo.clone(),
            endpoint: "http://127.0.0.1:8080".to_owned(),
            tenant: "default".to_owned(),
            worktrees_root: tmp.path().join("worktrees"),
            mabox_bin: None,
            auto_dev: false,
        },
    );

    let mut fork_opts = ForkOptions::new("from-origin");
    fork_opts.base = Some("origin/main".to_owned());
    fork_opts.eager = true;
    let res = engine.fork(fork_opts).await.expect("fork from origin/main");
    assert_eq!(res.worktree.base_commit, origin_sha);

    // Inside guest: README is exact origin/main (`# Sample`), warm node_modules exists, `.env` is hidden!
    let check = engine
        .exec(
            "from-origin",
            &[
                "/bin/sh".to_owned(),
                "-lc".to_owned(),
                "cat README.md && cat node_modules/pkg/index.js && test ! -e .env".to_owned(),
            ],
            None,
            BTreeMap::new(),
            None,
        )
        .await
        .expect("exec check");
    assert_eq!(check.exit_code, 0, "stderr: {}", check.stderr_lossy());
    let stdout = check.stdout_lossy();
    assert!(
        stdout.contains("# Sample"),
        "expected origin/main README, got: {stdout}"
    );
    assert!(!stdout.contains("Dirty Host"));
    assert!(stdout.contains("module.exports = 7"));

    // Host working tree remains 100% untouched.
    assert_eq!(
        fs::read_to_string(repo.join("README.md")).expect("read host readme"),
        "# Uncommitted Dirty Host\n"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn publish_branch_on_dirty_host_never_runs_hooks_and_supports_merge_steps_rollback() {
    let tmp = TempDir::new("full-workflow");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).expect("mkdir repo");
    let _head = init_sample_repo(&repo);

    // Plant hostile host Git hooks to prove publish NEVER executes host hooks.
    let hook_sentinel = tmp.path().join("hook-executed");
    let hooks_dir = repo.join(".git/hooks");
    fs::create_dir_all(&hooks_dir).expect("mkdir hooks");
    for hook in ["pre-commit", "post-commit", "applypatch-msg"] {
        let path = hooks_dir.join(hook);
        fs::write(
            &path,
            format!(
                "#!/bin/sh\necho PWNED > {}\nexit 1\n",
                hook_sentinel.display()
            ),
        )
        .expect("write hook");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&path).expect("meta").permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&path, perms).expect("chmod");
        }
    }

    let engine = WorkspaceEngine::new(
        LocalGitMockClient::new(tmp.path().join("mock-vms")),
        EngineSettings {
            repo_root: repo.clone(),
            endpoint: "http://127.0.0.1:8080".to_owned(),
            tenant: "default".to_owned(),
            worktrees_root: tmp.path().join("worktrees"),
            mabox_bin: None,
            auto_dev: false,
        },
    );

    engine
        .init(InitOptions {
            test_cmd: Some("test -f src/api.rs && test -f src/ui.rs".to_owned()),
            ..InitOptions::default()
        })
        .expect("init");

    // Make host working tree dirty AFTER init (simulating user actively editing host).
    fs::write(repo.join("README.md"), "# User Local Draft\n").expect("dirty host");

    // Fork two parallel agents from HEAD (clean base, unaffected by user draft).
    let mut opt_a = ForkOptions::new("feat-api");
    opt_a.base = Some("HEAD".to_owned());
    opt_a.eager = true;
    engine.fork(opt_a).await.expect("fork api");

    let mut opt_b = ForkOptions::new("feat-ui");
    opt_b.base = Some("HEAD".to_owned());
    opt_b.eager = true;
    engine.fork(opt_b).await.expect("fork ui");

    // Agent A writes src/api.rs and records step #1 (+ VM checkpoint) and step #2.
    engine
        .write_file(
            "feat-api",
            "src/api.rs",
            b"pub fn route() -> &'static str { \"/v1\" }\n",
        )
        .await
        .expect("write api");
    let step1 = engine
        .step("feat-api", "add api route", true)
        .await
        .expect("step 1");
    assert!(step1.vm_checkpoint_id.is_some());

    engine
        .write_file("feat-api", "src/bad.rs", b"broken\n")
        .await
        .expect("write bad");
    let _step2 = engine
        .step("feat-api", "oops bad file", false)
        .await
        .expect("step 2");
    assert_eq!(engine.log("feat-api", None).expect("log").len(), 2);

    // Code rollback rewinds to step #1, removing src/bad.rs.
    let rewound = engine
        .rollback("feat-api", None, None)
        .await
        .expect("rollback");
    assert_eq!(rewound, step1.commit_sha);
    let check_gone = engine
        .exec(
            "feat-api",
            &[
                "/bin/sh".to_owned(),
                "-lc".to_owned(),
                "test ! -e src/bad.rs".to_owned(),
            ],
            None,
            BTreeMap::new(),
            None,
        )
        .await
        .expect("check bad gone");
    assert_eq!(check_gone.exit_code, 0);

    // VM-level rollback invokes control-plane restore_sandbox with exact checkpoint ID.
    let cp_id = step1.vm_checkpoint_id.as_deref().expect("vm cp");
    engine
        .rollback("feat-api", None, Some(cp_id))
        .await
        .expect("vm rollback");
    assert_eq!(engine.client().restore_calls.lock().expect("lock").len(), 1);

    // Sub-fork from live feat-api triggers checkpoint + fork_sandbox.
    let mut sub_opt = ForkOptions::new("feat-api-alt");
    sub_opt.from_worktree = Some("feat-api".to_owned());
    let sub = engine.fork(sub_opt).await.expect("sub-fork");
    assert_eq!(sub.worktree.parent_worktree.as_deref(), Some("feat-api"));
    assert_eq!(engine.client().fork_calls.lock().expect("lock").len(), 1);

    // Agent B writes src/ui.rs; merge into feat-api with `--verify` (runs test_cmd!).
    engine
        .write_file(
            "feat-ui",
            "src/ui.rs",
            b"pub fn render() -> &'static str { \"ok\" }\n",
        )
        .await
        .expect("write ui");
    let merged = engine
        .merge("feat-api", "feat-ui", true)
        .await
        .expect("merge");
    assert_eq!(merged.status, MergeStatus::Clean);
    assert_eq!(merged.verify_exit_code, Some(0));

    // Overlapping conflict detection.
    let mut opt_c = ForkOptions::new("feat-conflict");
    opt_c.base = Some("HEAD".to_owned());
    opt_c.eager = true;
    engine.fork(opt_c).await.expect("fork conflict");
    engine
        .write_file(
            "feat-api",
            "src/lib.rs",
            b"pub fn answer() -> u32 {\n    100\n}\n",
        )
        .await
        .expect("edit lib a");
    engine
        .write_file(
            "feat-conflict",
            "src/lib.rs",
            b"pub fn answer() -> u32 {\n    200\n}\n",
        )
        .await
        .expect("edit lib c");
    let conflict = engine
        .merge("feat-api", "feat-conflict", false)
        .await
        .expect("conflict merge");
    assert_eq!(conflict.status, MergeStatus::Conflict);
    assert!(
        conflict.conflicts.iter().any(|p| p == "src/lib.rs"),
        "expected src/lib.rs in conflicts, got: {:?}",
        conflict.conflicts
    );

    // Resolve conflict back cleanly in feat-api before publishing.
    engine
        .write_file(
            "feat-api",
            "src/lib.rs",
            b"pub fn answer() -> u32 {\n    150\n}\n",
        )
        .await
        .expect("resolve lib");

    // Publish feat-api to host branch `feat/combined` while host working tree is DIRTY!
    let published = engine
        .publish(
            "feat-api",
            PublishOptions {
                mode: PublishMode::Branch,
                branch: Some("feat/combined".to_owned()),
                message: Some("combined api + ui".to_owned()),
                verify: true,
                force: false,
                max_patch_bytes: None,
            },
        )
        .await
        .expect("publish branch");
    let branch_res = published.branch.expect("branch publish result");
    assert_eq!(branch_res.branch, "feat/combined");

    // Verify:
    // 1. Host hooks NEVER executed!
    assert!(!hook_sentinel.exists(), "host Git hook must never execute");
    // 2. Host dirty working tree was NEVER touched!
    assert_eq!(
        fs::read_to_string(repo.join("README.md")).expect("host readme"),
        "# User Local Draft\n"
    );
    // 3. New branch contains exact published files!
    assert_eq!(
        git(&repo, &["show", "feat/combined:src/api.rs"]),
        "pub fn route() -> &'static str { \"/v1\" }"
    );
    assert_eq!(
        git(&repo, &["show", "feat/combined:src/ui.rs"]),
        "pub fn render() -> &'static str { \"ok\" }"
    );
    assert!(git(&repo, &["show", "feat/combined:src/lib.rs"]).contains("150"));

    // Re-publishing same branch without --force must fail closed.
    assert!(matches!(
        engine
            .publish(
                "feat-api",
                PublishOptions {
                    mode: PublishMode::Branch,
                    branch: Some("feat/combined".to_owned()),
                    ..PublishOptions::default()
                }
            )
            .await,
        Err(WorkspaceError::BranchExists(_))
    ));

    // Sync newer host commit into warm worktree feat-ui.
    fs::write(repo.join("CHANGELOG.md"), "v1\n").expect("write changelog");
    git(&repo, &["add", "CHANGELOG.md"]);
    git(&repo, &["commit", "-m", "add changelog"]);
    let synced = engine.sync("feat-ui", "HEAD").await.expect("sync");
    assert_eq!(synced.status, MergeStatus::Clean);

    // Removing dirty worktree without force must refuse; force succeeds.
    assert!(matches!(
        engine.remove("feat-ui", false).await,
        Err(WorkspaceError::UnpublishedChanges(_))
    ));
    engine.remove("feat-ui", true).await.expect("force remove");
    let list = engine.list(false).await.expect("list");
    assert!(!list.iter().any(|w| w.name == "feat-ui"));
}

#[test]
fn block_disk_helpers_and_storage_backend_toml_roundtrip() {
    let mut cfg = WorkspaceConfig::default();
    assert_eq!(cfg.runtime.storage_backend, StorageBackend::Auto);
    cfg.runtime.storage_backend = StorageBackend::BlockExt4;
    let rendered = render_workspace_toml(&cfg);
    assert!(rendered.contains("storage_backend = \"block-ext4\""));
    let parsed = parse_workspace_toml(&rendered).expect("parse block-ext4");
    assert_eq!(parsed.runtime.storage_backend, StorageBackend::BlockExt4);

    let tmp = TempDir::new("block-helpers");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).expect("mkdir repo");
    let c1 = init_sample_repo(&repo);

    // Pure-Rust ancestor walk finds repo root from nested directory.
    let nested = repo.join("src");
    assert_eq!(
        discover_repo_root(&nested).expect("discover from nested"),
        fs::canonicalize(&repo).expect("canon repo")
    );

    // Ext4 superblock magic detection (0xEF53 little-endian at offset 1080).
    let fake_disk = tmp.path().join("fake.ext4");
    let mut buf = vec![0u8; 2048];
    fs::write(&fake_disk, &buf).expect("write zeros");
    assert!(!has_ext4_superblock(&fake_disk));
    buf[1024 + 56] = 0x53;
    buf[1024 + 57] = 0xEF;
    fs::write(&fake_disk, &buf).expect("write magic");
    assert!(has_ext4_superblock(&fake_disk));

    // Incremental bundle is empty when target == excluded commit, and non-empty after a new commit.
    let bundle_path = tmp.path().join("delta.bundle");
    assert!(
        !export_incremental_bundle(&repo, "HEAD", &c1, std::slice::from_ref(&c1), &bundle_path)
            .expect("empty bundle check")
    );

    fs::write(repo.join("src/extra.rs"), "pub fn two() -> u32 { 2 }\n").expect("write extra");
    git(&repo, &["add", "src/extra.rs"]);
    git(&repo, &["commit", "-m", "second"]);
    let c2 = git(&repo, &["rev-parse", "HEAD"]);
    assert!(
        export_incremental_bundle(&repo, "HEAD", &c2, &[c1], &bundle_path)
            .expect("incremental bundle")
    );
    assert!(bundle_path.is_file());
    assert!(fs::metadata(&bundle_path).expect("meta").len() > 0);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn runtime_sizing_base_exclude_and_warmup_config_honored_on_lazy_materialize() {
    // 1. TOML round-trip and validation for Rust-friendly `[runtime]` keys.
    let mut cfg = WorkspaceConfig::default();
    cfg.runtime.storage_backend = StorageBackend::OverlayFs;
    cfg.runtime.vcpu = Some(4);
    cfg.runtime.memory_mib = Some(4096);
    cfg.runtime.base_exclude = vec!["target".to_owned(), "web/dist".to_owned()];
    cfg.runtime.base_warmup_cmd = Some("cargo test --no-run".to_owned());
    let rendered = render_workspace_toml(&cfg);
    assert!(rendered.contains("vcpu = 4"));
    assert!(rendered.contains("memory_mib = 4096"));
    assert!(rendered.contains("base_exclude = ["));
    assert!(rendered.contains("\"target\""));
    assert!(rendered.contains("base_warmup_cmd = \"cargo test --no-run\""));
    let parsed = parse_workspace_toml(&rendered).expect("parse extended runtime toml");
    assert_eq!(parsed, cfg);

    assert!(parse_workspace_toml("[runtime]\nvcpu = 0\n").is_err());
    assert!(parse_workspace_toml("[runtime]\nmemory_mib = 64\n").is_err());
    assert!(parse_workspace_toml("[runtime]\nbase_exclude = [\"../escape\"]\n").is_err());
    assert!(parse_workspace_toml("[runtime]\nbase_exclude = [\".git\"]\n").is_err());
    assert!(parse_workspace_toml("[runtime]\nbase_exclude = [\"**/.git\"]\n").is_err());
    assert!(parse_workspace_toml("[runtime]\nbase_exclude = [\"**\"]\n").is_err());
    assert!(parse_workspace_toml("[runtime]\nbase_exclude = [\"*\"]\n").is_err());
    let glob_cfg =
        parse_workspace_toml("[runtime]\nbase_exclude = [\"**/node_modules\", \"apps/*/dist\"]\n")
            .expect("parse glob base_exclude");
    assert_eq!(
        glob_cfg.runtime.base_exclude,
        vec!["**/node_modules".to_owned(), "apps/*/dist".to_owned()]
    );

    // 2. `base_exclude` removes only repo-root-relative paths, preserving nested same-name dirs.
    let tmp = TempDir::new("rust-friendly");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).expect("mkdir repo");
    init_sample_repo(&repo);
    fs::create_dir_all(repo.join("target/debug")).expect("mkdir target");
    fs::write(repo.join("target/debug/host-macos-bin"), "darwin").expect("write target");
    fs::create_dir_all(repo.join("crates/demo/src/target")).expect("mkdir nested target");
    fs::write(
        repo.join("crates/demo/src/target/mod.rs"),
        "pub const OK: bool = true;\n",
    )
    .expect("write nested target");
    git(&repo, &["add", "-f", "crates/demo/src/target/mod.rs"]);
    git(&repo, &["commit", "-m", "add nested target module"]);

    fs::create_dir_all(repo.join("node_modules/esbuild-darwin")).expect("mkdir root nm");
    fs::write(repo.join("node_modules/esbuild-darwin/bin"), "darwin").expect("write root nm");
    fs::create_dir_all(repo.join("packages/web/node_modules/electron")).expect("mkdir nested nm");
    fs::write(
        repo.join("packages/web/node_modules/electron/electron"),
        "darwin-electron",
    )
    .expect("write nested nm");
    fs::create_dir_all(repo.join("apps/desktop/dist")).expect("mkdir desktop dist");
    fs::write(repo.join("apps/desktop/dist/main.js"), "bundle").expect("write desktop dist");
    fs::create_dir_all(repo.join("apps/desktop/src")).expect("mkdir desktop src");
    fs::write(
        repo.join("apps/desktop/src/index.ts"),
        "export const x = 1;\n",
    )
    .expect("write desktop src");
    git(&repo, &["add", "apps/desktop/src/index.ts"]);
    git(&repo, &["commit", "-m", "add ts desktop src"]);

    let frozen = tmp.path().join("frozen-check");
    freeze_cow_directory_with_excludes(
        &repo,
        &frozen,
        &[".env".to_owned()],
        &[
            "target".to_owned(),
            "**/node_modules".to_owned(),
            "apps/*/dist".to_owned(),
        ],
    )
    .expect("freeze with excludes");
    assert!(
        !frozen.join("target").exists(),
        "repo-root target/ must be excluded"
    );
    assert!(
        !frozen.join("node_modules").exists(),
        "repo-root node_modules/ must be excluded by **/node_modules"
    );
    assert!(
        !frozen.join("packages/web/node_modules").exists(),
        "nested packages/web/node_modules/ must be excluded by **/node_modules"
    );
    assert!(
        !frozen.join("apps/desktop/dist").exists(),
        "apps/desktop/dist/ must be excluded by apps/*/dist"
    );
    assert!(
        frozen.join("apps/desktop/src/index.ts").is_file(),
        "apps/desktop/src/index.ts must be preserved"
    );
    assert!(
        frozen.join("crates/demo/src/target/mod.rs").is_file(),
        "nested crates/demo/src/target/mod.rs must be preserved"
    );

    // 3. Lazy materialization honors both `[runtime]` project defaults AND per-worktree overrides.
    let worktrees_root = tmp.path().join("worktrees");
    let mock_root = tmp.path().join("mock");
    let client = LocalGitMockClient::new(mock_root);
    let settings = EngineSettings {
        repo_root: repo.clone(),
        worktrees_root,
        endpoint: "http://127.0.0.1:49999".to_owned(),
        tenant: "default".to_owned(),
        mabox_bin: None,
        auto_dev: false,
    };
    let engine = WorkspaceEngine::new(client, settings);
    engine
        .init(InitOptions {
            storage_backend: Some(StorageBackend::OverlayFs),
            vcpu: Some(4),
            memory_mib: Some(4096),
            base_exclude: vec!["target".to_owned()],
            base_warmup_cmd: Some("echo warm".to_owned()),
            ..InitOptions::default()
        })
        .expect("init rust config");

    // Lazy fork without explicit --vcpu/--memory inherits project `[runtime]` (4 vCPU, 4096 MiB).
    let wt_default = engine
        .fork(ForkOptions::new("wt-default"))
        .await
        .expect("fork default");
    assert_eq!(wt_default.worktree.state, WorktreeState::Staged);
    assert!(
        !wt_default
            .worktree
            .frozen_lowerdir
            .as_ref()
            .expect("frozen dir")
            .join("target")
            .exists(),
        "worktree frozen base must honor runtime.base_exclude"
    );

    // Lazy fork with explicit override persists override across deferred materialization.
    let mut custom_opts = ForkOptions::new("wt-big");
    custom_opts.vcpu_count = Some(6);
    custom_opts.memory_mib = Some(6144);
    engine.fork(custom_opts).await.expect("fork big");

    // Materialize both lazily via `exec`.
    engine
        .exec(
            "wt-default",
            &["true".to_owned()],
            None,
            BTreeMap::new(),
            None,
        )
        .await
        .expect("exec default");
    engine
        .exec("wt-big", &["true".to_owned()], None, BTreeMap::new(), None)
        .await
        .expect("exec big");

    let specs = engine.client().recorded_create_specs();
    assert_eq!(specs.len(), 2);
    assert_eq!((specs[0].1, specs[0].2), (4, 4096));
    assert_eq!((specs[1].1, specs[1].2), (6, 6144));
}

#[derive(Clone)]
struct SharedMockClient(Arc<LocalGitMockClient>);

impl WorkspaceControlClient for SharedMockClient {
    fn healthz(&self) -> BoxFuture<'_, bool> {
        self.0.healthz()
    }

    fn list_sandboxes<'a>(&'a self, tenant: &'a str) -> BoxFuture<'a, Vec<SandboxInfo>> {
        self.0.list_sandboxes(tenant)
    }

    fn get_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
    ) -> BoxFuture<'a, Option<SandboxInfo>> {
        self.0.get_sandbox(tenant, sandbox_id)
    }

    fn create_and_start_sandbox(
        &self,
        request: CreateSandboxRequest,
    ) -> BoxFuture<'_, SandboxInfo> {
        self.0.create_and_start_sandbox(request)
    }

    fn exec(&self, request: ExecRequest) -> BoxFuture<'_, ExecOutput> {
        self.0.exec(request)
    }

    fn pause_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        checkpoint_id: &'a str,
    ) -> BoxFuture<'a, SandboxInfo> {
        self.0.pause_sandbox(tenant, sandbox_id, checkpoint_id)
    }

    fn resume_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
    ) -> BoxFuture<'a, SandboxInfo> {
        self.0.resume_sandbox(tenant, sandbox_id)
    }

    fn fork_sandbox(&self, request: ForkSandboxRequest) -> BoxFuture<'_, SandboxInfo> {
        self.0.fork_sandbox(request)
    }

    fn restore_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        checkpoint_id: &'a str,
    ) -> BoxFuture<'a, SandboxInfo> {
        self.0.restore_sandbox(tenant, sandbox_id, checkpoint_id)
    }

    fn destroy_sandbox<'a>(&'a self, tenant: &'a str, sandbox_id: &'a str) -> BoxFuture<'a, ()> {
        self.0.destroy_sandbox(tenant, sandbox_id)
    }

    fn write_guest_file<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        guest_path: &'a str,
        bytes: &'a [u8],
    ) -> BoxFuture<'a, ()> {
        self.0
            .write_guest_file(tenant, sandbox_id, guest_path, bytes)
    }

    fn read_guest_file<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        guest_path: &'a str,
    ) -> BoxFuture<'a, Vec<u8>> {
        self.0.read_guest_file(tenant, sandbox_id, guest_path)
    }

    fn get_template<'a>(
        &'a self,
        tenant: &'a str,
        template_id: &'a str,
    ) -> BoxFuture<'a, Option<TemplateInfo>> {
        self.0.get_template(tenant, template_id)
    }

    fn rebuild_template<'a>(
        &'a self,
        tenant: &'a str,
        template_id: &'a str,
        spec: Value,
    ) -> BoxFuture<'a, TemplateInfo> {
        self.0.rebuild_template(tenant, template_id, spec)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_forks_distinct_names_preserve_all_registry_entries() {
    let tmp = TempDir::new("concurrent-forks-distinct");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).expect("mkdir repo");
    let _head = init_sample_repo(&repo);

    let worktrees_root = tmp.path().join("worktrees");
    let mock_client = SharedMockClient(Arc::new(LocalGitMockClient::new(tmp.path().join("mock"))));
    let base_settings = EngineSettings {
        repo_root: repo.clone(),
        worktrees_root: worktrees_root.clone(),
        endpoint: "http://127.0.0.1:49999".to_owned(),
        tenant: "default".to_owned(),
        mabox_bin: None,
        auto_dev: false,
    };

    let init_engine = WorkspaceEngine::new(mock_client.clone(), base_settings.clone());
    init_engine
        .init(InitOptions {
            storage_backend: Some(StorageBackend::OverlayFs),
            ..InitOptions::default()
        })
        .expect("init overlayfs config");

    let count = 10usize;
    let barrier = Arc::new(tokio::sync::Barrier::new(count));
    let mut handles = Vec::with_capacity(count);
    for i in 0..count {
        let client = mock_client.clone();
        let settings = base_settings.clone();
        let b = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            let engine = WorkspaceEngine::new(client, settings);
            b.wait().await;
            engine
                .fork(ForkOptions::new(format!("t3-parallel-{i:02}")))
                .await
        }));
    }

    for (i, handle) in handles.into_iter().enumerate() {
        let res = handle
            .await
            .expect("join fork task")
            .unwrap_or_else(|e| panic!("concurrent fork {i} failed: {e}"));
        assert_eq!(res.worktree.name, format!("t3-parallel-{i:02}"));
    }

    let reg = WorktreeRegistry::load(&worktrees_root, &repo, "http://127.0.0.1:49999", "default")
        .expect("load final registry");
    assert_eq!(
        reg.worktrees.len(),
        count,
        "all {count} concurrent forks must survive in state.json (0 lost updates)"
    );
    for i in 0..count {
        let name = format!("t3-parallel-{i:02}");
        let rec = reg
            .worktrees
            .get(&name)
            .unwrap_or_else(|| panic!("missing worktree `{name}` from state.json"));
        let lower = rec
            .frozen_lowerdir
            .as_ref()
            .expect("overlayfs worktree has frozen_lowerdir");
        assert!(lower.join("src/lib.rs").is_file());
    }
    let lock_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(WorktreeRegistry::state_lock_path(&worktrees_root, &repo))
        .expect("open state.lock");
    lock_file
        .try_lock()
        .expect("state.lock OS lock must be released after concurrent forks");
    let _ = lock_file.unlock();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_forks_same_name_race_exactly_one_wins_without_clobbering() {
    let tmp = TempDir::new("concurrent-forks-same-name");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).expect("mkdir repo");
    let _head = init_sample_repo(&repo);

    let worktrees_root = tmp.path().join("worktrees");
    let mock_client = SharedMockClient(Arc::new(LocalGitMockClient::new(tmp.path().join("mock"))));
    let base_settings = EngineSettings {
        repo_root: repo.clone(),
        worktrees_root: worktrees_root.clone(),
        endpoint: "http://127.0.0.1:49999".to_owned(),
        tenant: "default".to_owned(),
        mabox_bin: None,
        auto_dev: false,
    };

    let engine = WorkspaceEngine::new(mock_client.clone(), base_settings.clone());
    engine
        .init(InitOptions {
            storage_backend: Some(StorageBackend::OverlayFs),
            ..InitOptions::default()
        })
        .expect("init config");

    let racers = 8usize;
    let barrier = Arc::new(tokio::sync::Barrier::new(racers));
    let mut handles = Vec::with_capacity(racers);
    for _ in 0..racers {
        let client = mock_client.clone();
        let settings = base_settings.clone();
        let b = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            let eng = WorkspaceEngine::new(client, settings);
            b.wait().await;
            eng.fork(ForkOptions::new("raced-wt")).await
        }));
    }

    let mut winners = 0usize;
    let mut already_exists = 0usize;
    for handle in handles {
        match handle.await.expect("join racer") {
            Ok(_) => winners += 1,
            Err(WorkspaceError::AlreadyExists(_)) => already_exists += 1,
            Err(other) => panic!("unexpected error on same-name fork race: {other}"),
        }
    }

    assert_eq!(winners, 1, "exactly one racer must win");
    assert_eq!(
        already_exists,
        racers - 1,
        "all losing racers must return AlreadyExists cleanly"
    );

    // Winner's frozen lowerdir must remain intact and readable (never clobbered by losers).
    let bytes = engine
        .read_file("raced-wt", "src/lib.rs")
        .await
        .expect("winner worktree must remain readable");
    assert!(String::from_utf8_lossy(&bytes).contains("answer()"));

    // Losing racers must clean up their freshly created bases/ directories so nothing leaks.
    let bases_dir = WorktreeRegistry::project_dir(&worktrees_root, &repo).join("bases");
    let remaining_bases: Vec<_> = fs::read_dir(&bases_dir)
        .expect("read bases dir")
        .filter_map(Result::ok)
        .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
        .collect();
    assert_eq!(
        remaining_bases.len(),
        1,
        "losers must clean up their own frozen bases: {remaining_bases:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn concurrent_fork_rm_and_activity_updates_preserve_sibling_entries() {
    let tmp = TempDir::new("concurrent-mixed-ops");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).expect("mkdir repo");
    let _head = init_sample_repo(&repo);

    let worktrees_root = tmp.path().join("worktrees");
    let mock_client = SharedMockClient(Arc::new(LocalGitMockClient::new(tmp.path().join("mock"))));
    let base_settings = EngineSettings {
        repo_root: repo.clone(),
        worktrees_root: worktrees_root.clone(),
        endpoint: "http://127.0.0.1:49999".to_owned(),
        tenant: "default".to_owned(),
        mabox_bin: None,
        auto_dev: false,
    };

    let setup_engine = WorkspaceEngine::new(mock_client.clone(), base_settings.clone());
    setup_engine
        .init(InitOptions {
            storage_backend: Some(StorageBackend::OverlayFs),
            ..InitOptions::default()
        })
        .expect("init config");

    for seed in ["keep-0", "keep-1", "rm-0", "rm-1", "active-wt"] {
        setup_engine
            .fork(ForkOptions::new(seed))
            .await
            .expect("seed fork");
    }

    // Backdate `active-wt` activity timestamp so `write_file`/`exec` triggers `touch_activity`.
    WorktreeRegistry::update_locked(
        &worktrees_root,
        &repo,
        "http://127.0.0.1:49999",
        "default",
        |reg| {
            let entry = reg.worktrees.get_mut("active-wt").expect("active-wt");
            entry.last_activity_unix_ms = 1;
            Ok(())
        },
    )
    .expect("backdate active-wt");

    // Run 4 forks + 2 removes + 1 active write/exec/step + 1 list concurrently.
    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let mut handles = Vec::new();

    for i in 0..4 {
        let client = mock_client.clone();
        let settings = base_settings.clone();
        let b = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            let eng = WorkspaceEngine::new(client, settings);
            b.wait().await;
            eng.fork(ForkOptions::new(format!("new-{i}")))
                .await
                .map(|_| ())
        }));
    }

    for rm_name in ["rm-0", "rm-1"] {
        let client = mock_client.clone();
        let settings = base_settings.clone();
        let b = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            let eng = WorkspaceEngine::new(client, settings);
            b.wait().await;
            eng.remove(rm_name, true).await
        }));
    }

    {
        let client = mock_client.clone();
        let settings = base_settings.clone();
        let b = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            let eng = WorkspaceEngine::new(client, settings);
            b.wait().await;
            eng.write_file(
                "active-wt",
                "src/added.rs",
                b"pub fn ok() -> bool { true }\n",
            )
            .await?;
            let out = eng
                .exec(
                    "active-wt",
                    &["true".to_owned()],
                    None,
                    BTreeMap::new(),
                    None,
                )
                .await?;
            assert_eq!(out.exit_code, 0);
            let _ = eng.step("active-wt", "concurrent step", false).await?;
            Ok(())
        }));
    }

    {
        let client = mock_client.clone();
        let settings = base_settings.clone();
        let b = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            let eng = WorkspaceEngine::new(client, settings);
            b.wait().await;
            let _ = eng.list(false).await?;
            Ok(())
        }));
    }

    for handle in handles {
        handle
            .await
            .expect("join mixed task")
            .expect("mixed concurrent op must succeed");
    }

    let final_reg =
        WorktreeRegistry::load(&worktrees_root, &repo, "http://127.0.0.1:49999", "default")
            .expect("load final registry");
    for gone in ["rm-0", "rm-1"] {
        assert!(
            !final_reg.worktrees.contains_key(gone),
            "`{gone}` must be removed"
        );
    }
    for expected in [
        "keep-0",
        "keep-1",
        "active-wt",
        "new-0",
        "new-1",
        "new-2",
        "new-3",
    ] {
        assert!(
            final_reg.worktrees.contains_key(expected),
            "sibling worktree `{expected}` must survive concurrent mutations"
        );
    }
    let active = final_reg
        .worktrees
        .get("active-wt")
        .expect("active-wt present");
    assert_eq!(active.state, WorktreeState::Running);
    assert!(active.last_activity_unix_ms > 1);
    assert_eq!(active.steps.len(), 1);
    let lock_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(WorktreeRegistry::state_lock_path(&worktrees_root, &repo))
        .expect("open state.lock");
    lock_file
        .try_lock()
        .expect("state.lock OS lock must be released after concurrent mutations");
    let _ = lock_file.unlock();
}
