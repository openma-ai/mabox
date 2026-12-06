//! Real local minimally-deployed E2E reproductions for `mabox-node` bugs:
//! - Bug #1 (`vz.rs`): `MacosVmSlotCoordinator` concurrent eviction over a real `ctl.sock` UDS
//!   under waiter contention must transfer the evicted slot atomically without slot stealing.
//! - Bug #22 (`vz.rs`): Full LIVE DATA-PLANE quarantine escape reproduction!
//!   Boots a real `NodeAgent<AppleVzRuntime>` with a real mock `vz-helper` executable script
//!   (handling `ctl.sock` + `vsock` guest agent, failing `pause`), sends live HTTP traffic through
//!   `AppleVzRuntime`'s auto-spawned `EgressProxyServer` Unix domain socket to a real local target
//!   `TcpListener`, calls `agent.fence_egress(&id)` (exact `worker.rs` Phase-0 quarantine), verifies
//!   real traffic is blocked (`503 egress_fenced`), calls `agent.pause(&id)` (fails on mock helper),
//!   and verifies live HTTP traffic through `EgressProxyServer` STAYS blocked (`503`, NOT `200 OK`!).
//! - Bug #36 (`gvisor.rs`): Boots a real `NodeAgent<GVisorRuntime>` with a real mock `runsc`
//!   executable + real `LayerStore` + real `UploadQueue` (`upload_pending = true`) + real OS
//!   `EISDIR` on `metadata.json`, calls `agent.snapshot` -> `Err(EISDIR)`, and checks
//!   `agent.runtime_mut().take_last_checkpoint_upload_pending(&id)` (exact `worker.rs:3757` path).

#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_control::{NetworkAction, NetworkPolicy, SandboxPolicy};
use mabox_core::{SandboxId, SandboxSpec};
use mabox_node::{
    AppleVzRuntime, AppleVzRuntimeConfig, CheckpointRef, GUEST_EGRESS_PROXY_PORT, GVisorRuntime,
    GVisorRuntimeConfig, MacosVmSlotCoordinator, NodeAgent,
};
use mabox_storage::{
    ArtifactBackend, BlobRef, CheckpointManifest, Digest, LayerStore, LayerStoreConfig,
    StorageError,
};

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos()
        % 1_000_000;
    // Keep path short so Unix domain sockets stay well below macOS 104-byte SUN_LEN.
    let dir = PathBuf::from("/tmp").join(format!("{prefix}-{}-{uniq}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Real local deployed E2E for Bug #1:
/// Real Unix domain socket `ctl.sock` with 40ms `save` latency + concurrent `evictor` and `waiter`
/// threads racing on a 1-slot `MacosVmSlotCoordinator`.
#[test]
fn e2e_bug01_macos_slot_coordinator_concurrent_uds_eviction_prevents_slot_steal() {
    let dir = unique_temp_dir("mabox-e2e-bug01");
    let ctl_sock = dir.join("victim.ctl.sock");
    let listener = UnixListener::bind(&ctl_sock).expect("bind mock vz ctl UDS");

    // Mock vz-helper control socket introducing realistic 40ms save/stop latency so a contending
    // waiter thread actively queues on the coordinator condvar during eviction I/O.
    let ctl_thread = thread::spawn(move || {
        for incoming in listener.incoming().take(3) {
            let Ok(mut stream) = incoming else { break };
            let mut reader = BufReader::new(stream.try_clone().expect("clone ctl stream"));
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            if line.contains("\"save\"") {
                thread::sleep(Duration::from_millis(40));
            }
            let _ = stream.write_all(b"{\"ok\":true}\n");
            let _ = stream.flush();
            if line.contains("\"stop\"") {
                break;
            }
        }
    });

    let coord =
        Arc::new(MacosVmSlotCoordinator::new(1).with_slot_wait_timeout(Duration::from_millis(250)));
    let victim = SandboxId::new("e2e-mac-victim").expect("victim id");
    let evictor = SandboxId::new("e2e-mac-evictor").expect("evictor id");
    let waiter = SandboxId::new("e2e-mac-waiter").expect("waiter id");

    assert_eq!(coord.reserve_slot(&victim).expect("reserve victim"), None);
    coord.commit_slot(
        &victim,
        ctl_sock.clone(),
        dir.join("victim.vmstate.vz"),
        Arc::new(AtomicBool::new(false)),
        false,
    );

    let c_ev = Arc::clone(&coord);
    let id_ev = evictor.clone();
    let evictor_thread = thread::spawn(move || c_ev.reserve_slot(&id_ev));

    // Give evictor time to enter the 40ms UDS `save` call, then launch contending waiter.
    thread::sleep(Duration::from_millis(10));
    let c_wait = Arc::clone(&coord);
    let id_wait = waiter.clone();
    let waiter_thread = thread::spawn(move || c_wait.reserve_slot(&id_wait));

    let evictor_res = evictor_thread.join().expect("join evictor");
    let waiter_res = waiter_thread.join().expect("join waiter");
    let _ = ctl_thread.join();
    let _ = fs::remove_dir_all(&dir);

    assert_eq!(
        evictor_res
            .expect("Bug #1: evictor must NOT fail/lose its evicted slot to contending waiter"),
        Some(victim),
        "Bug #1: evictor must atomically claim the slot freed by evicting victim"
    );
    assert!(
        waiter_res.is_err(),
        "Bug #1: contending waiter must NOT steal evictor's freed slot, got: {waiter_res:?}"
    );
}

#[allow(clippy::too_many_lines)]
fn write_mock_vz_helper_failing_pause(dir: &Path) -> PathBuf {
    let script = dir.join("mock-vz-helper");
    let body = r#"#!/usr/bin/env python3
import json, os, socket, struct, sys, threading

cfg_path = None
for i, arg in enumerate(sys.argv[1:]):
    if arg == "--config" and i + 2 < len(sys.argv):
        cfg_path = sys.argv[i + 2]
with open(cfg_path, "r") as f:
    cfg = json.load(f)

ctl_path = cfg["ctl_socket_path"]
vsock_path = cfg["vsock_socket_path"]
for p in (ctl_path, vsock_path):
    if os.path.exists(p):
        os.unlink(p)

stop_event = threading.Event()

def serve_vsock():
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(vsock_path)
    srv.listen(16)
    srv.settimeout(0.2)
    while not stop_event.is_set():
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        threading.Thread(target=handle_vsock_conn, args=(conn,), daemon=True).start()
    srv.close()

def recv_exact(conn, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)

def handle_vsock_conn(conn):
    try:
        # Read "CONNECT <port>\n"
        line = bytearray()
        while not line.endswith(b"\n"):
            b = conn.recv(1)
            if not b:
                return
            line.extend(b)
        conn.sendall(b"OK 5200\n")
        while not stop_event.is_set():
            hdr = recv_exact(conn, 4)
            if not hdr:
                return
            (length,) = struct.unpack(">I", hdr)
            raw = recv_exact(conn, length)
            if not raw:
                return
            frame = json.loads(raw.decode("utf-8"))
            req_id = frame.get("request_id", 0)
            payload = frame.get("payload", {})
            kind = payload.get("kind", "")
            if kind == "stat_path":
                reply_payload = {
                    "kind": "path_stat",
                    "exists": True,
                    "is_dir": True,
                    "is_file": False,
                    "size_bytes": 0,
                    "mode": 16877,
                }
            elif kind == "write_file":
                reply_payload = {
                    "kind": "file_written",
                    "bytes": len(payload.get("data", [])),
                }
            elif kind == "status":
                reply_payload = {"kind": "status_ok", "message": "ok"}
            else:
                reply_payload = {"kind": "exec_result", "exit_code": 0, "stdout": "", "stderr": ""}
            resp = json.dumps({"version": 1, "request_id": req_id, "payload": reply_payload}).encode("utf-8")
            conn.sendall(struct.pack(">I", len(resp)) + resp)
    except OSError:
        pass
    finally:
        conn.close()

t_vsock = threading.Thread(target=serve_vsock, daemon=True)
t_vsock.start()

ctl_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
ctl_srv.bind(ctl_path)
ctl_srv.listen(16)
ctl_srv.settimeout(0.2)
while not stop_event.is_set():
    try:
        conn, _ = ctl_srv.accept()
    except socket.timeout:
        continue
    except OSError:
        break
    try:
        data = conn.recv(4096).decode("utf-8").strip()
        cmd = json.loads(data).get("cmd", "") if data else ""
        if cmd == "pause":
            conn.sendall(b'{"ok":false,"error":"simulated vz pause failure"}\n')
        elif cmd == "stop":
            conn.sendall(b'{"ok":true}\n')
            stop_event.set()
        else:
            conn.sendall(b'{"ok":true}\n')
    finally:
        conn.close()
ctl_srv.close()
"#;
    fs::write(&script, body).expect("write mock-vz-helper");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod +x");
    script
}

fn find_proxy_uds_socket(work_dir: &Path) -> PathBuf {
    fn scan(dir: &Path, suffix: &str) -> Option<PathBuf> {
        let entries = fs::read_dir(dir).ok()?;
        for entry in entries.flatten() {
            let p = entry.path();
            if p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(suffix))
            {
                return Some(p);
            }
            if p.is_dir()
                && let Some(found) = scan(&p, suffix)
            {
                return Some(found);
            }
        }
        None
    }
    let suffix = format!("_{GUEST_EGRESS_PROXY_PORT}");
    scan(work_dir, &suffix).unwrap_or_else(|| {
        // AppleVzRuntime puts sockets in `/tmp/mabox-vz-*` when work_dir path is long; read vm-config.json!
        let sandboxes_dir = work_dir.join("sandboxes");
        for entry in fs::read_dir(&sandboxes_dir)
            .expect("read sandboxes dir")
            .flatten()
        {
            let cfg_file = entry.path().join("vm-config.json");
            if cfg_file.is_file() {
                let raw = fs::read_to_string(&cfg_file).expect("read vm-config.json");
                let v: serde_json::Value =
                    serde_json::from_str(&raw).expect("parse vm-config.json");
                if let Some(vsock) = v
                    .get("vsock_socket_path")
                    .and_then(serde_json::Value::as_str)
                {
                    return PathBuf::from(format!("{vsock}_{GUEST_EGRESS_PROXY_PORT}"));
                }
            }
        }
        panic!("could not locate AppleVzRuntime egress proxy UDS");
    })
}

fn send_http_over_proxy_uds(proxy_uds: &Path, target_port: u16) -> String {
    let mut stream = UnixStream::connect(proxy_uds).expect("connect sandbox EgressProxyServer UDS");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    let req = format!(
        "GET http://allowed.test:{target_port}/probe HTTP/1.1\r\nHost: allowed.test:{target_port}\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .expect("write HTTP to proxy UDS");
    stream.flush().expect("flush");
    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    String::from_utf8_lossy(&resp).into_owned()
}

/// Real local deployed LIVE DATA-PLANE E2E for Bug #22:
/// Boots a real `NodeAgent<AppleVzRuntime>` with a mock `vz-helper` script (failing `pause`),
/// sends REAL HTTP requests through the sandbox's auto-spawned `EgressProxyServer` Unix domain
/// socket to a REAL target `TcpListener`, fences egress (`agent.fence_egress`), triggers a failed
/// `agent.pause`, and proves live outbound traffic stays fenced (`503 egress_fenced`) instead of
/// escaping back to `200 OK`!
#[test]
fn e2e_bug22_apple_vz_node_agent_failed_pause_preserves_live_egress_proxy_quarantine() {
    let dir = unique_temp_dir("mabox-e2e-bug22");
    let kernel = dir.join("vmlinux");
    let rootfs = dir.join("rootfs.ext4");
    fs::write(&kernel, b"mock-kernel").expect("write kernel");
    fs::write(&rootfs, vec![0_u8; 4096]).expect("write rootfs");
    let mock_helper = write_mock_vz_helper_failing_pause(&dir);

    // Real outbound target HTTP server on loopback.
    let target_listener = TcpListener::bind("127.0.0.1:0").expect("bind target HTTP");
    let target_port = target_listener.local_addr().expect("target addr").port();
    let target_stop = Arc::new(AtomicBool::new(false));
    let target_stop_bg = Arc::clone(&target_stop);
    target_listener
        .set_nonblocking(true)
        .expect("nonblocking target");
    let target_thread = thread::spawn(move || {
        while !target_stop_bg.load(Ordering::Acquire) {
            match target_listener.accept() {
                Ok((mut sock, _)) => {
                    let _ = sock.set_nonblocking(false);
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0_u8; 1024];
                    let _ = sock.read(&mut buf);
                    let _ = sock.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let mut cfg = AppleVzRuntimeConfig::new(dir.join("work"), &kernel, &rootfs);
    cfg.helper_bin = Some(mock_helper);
    cfg.golden_snapshots = false;
    cfg.startup_timeout = Duration::from_secs(10);
    let mut dns_overrides = BTreeMap::new();
    dns_overrides.insert("allowed.test".to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    cfg.proxy_dns_overrides = dns_overrides;

    let mut agent = NodeAgent::new(AppleVzRuntime::new(cfg));
    let id = SandboxId::new("e2e-vz-bug22").expect("sandbox id");
    let spec = SandboxSpec {
        image_ref: "local/e2e:latest".to_owned(),
        vcpu_count: 1,
        memory_mib: 256,
        hard_ttl: None,
        lease_ttl: None,
        renewal_window: Duration::from_secs(60),
    };
    let policy = SandboxPolicy {
        network: NetworkPolicy {
            default_egress: NetworkAction::Deny,
            allowed_hosts: vec!["allowed.test".to_owned()],
            allow_private_ips: true,
            ..NetworkPolicy::default()
        },
        ..SandboxPolicy::default()
    };

    agent
        .create_at_with_policy(&id, &spec, &policy, 1_000)
        .expect("create sandbox on real NodeAgent<AppleVzRuntime>");

    let proxy_uds = find_proxy_uds_socket(&dir.join("work"));

    // Step 1: Running sandbox sends real HTTP traffic through live EgressProxyServer -> 200 OK.
    let resp_running = send_http_over_proxy_uds(&proxy_uds, target_port);
    assert!(
        resp_running.starts_with("HTTP/1.1 200 OK"),
        "running sandbox must reach allowed target via real EgressProxyServer, got: {resp_running}"
    );

    // Step 2: Phase-0 quarantine (`worker.rs` calls `agent.fence_egress`) -> 503 egress_fenced.
    agent.fence_egress(&id).expect("fence_egress");
    let resp_fenced = send_http_over_proxy_uds(&proxy_uds, target_port);
    assert!(
        resp_fenced.starts_with("HTTP/1.1 503") && resp_fenced.contains("egress_fenced"),
        "quarantined sandbox must be blocked by live EgressProxyServer, got: {resp_fenced}"
    );

    // Step 3: `agent.pause` fails because mock vz-helper rejects `{"cmd":"pause"}`.
    let pause_res = agent.pause(&id, CheckpointRef::new("cp-bug22"));
    assert!(
        pause_res.is_err(),
        "pause must fail against mock vz-helper returning pause error"
    );

    // Step 4: CRITICAL LIVE DATA-PLANE CHECK!
    // On pre-fix 4b745fa7, failed pause unconditionally calls `handle.unfence()`,
    // so this live HTTP request ESCAPES quarantine and returns `HTTP/1.1 200 OK`!
    let resp_after_failed_pause = send_http_over_proxy_uds(&proxy_uds, target_port);

    let _ = agent.destroy(&id);
    target_stop.store(true, Ordering::Release);
    let _ = target_thread.join();
    let _ = fs::remove_dir_all(&dir);

    assert!(
        resp_after_failed_pause.starts_with("HTTP/1.1 503")
            && resp_after_failed_pause.contains("egress_fenced"),
        "Bug #22 LIVE DATA-PLANE QUARANTINE ESCAPE: failed pause lifted Phase-0 fence on live EgressProxyServer! Got: {resp_after_failed_pause}"
    );
}

#[derive(Debug)]
struct SlowBlockingBackend {
    release: Arc<AtomicBool>,
}

impl ArtifactBackend for SlowBlockingBackend {
    fn publish_blob(&self, digest: &Digest, source: &Path) -> Result<BlobRef, StorageError> {
        while !self.release.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(10));
        }
        let bytes = fs::metadata(source).map_or(0, |m| m.len());
        Ok(BlobRef {
            digest: digest.clone(),
            bytes,
        })
    }

    fn fetch_blob(&self, _digest: &Digest, _destination: &Path) -> Result<BlobRef, StorageError> {
        Err(StorageError::Backend("slow mock".to_owned()))
    }

    fn publish_manifest(&self, _manifest: &CheckpointManifest) -> Result<(), StorageError> {
        Ok(())
    }

    fn fetch_manifest(
        &self,
        _sandbox_id: &str,
        _checkpoint_id: &str,
    ) -> Result<CheckpointManifest, StorageError> {
        Err(StorageError::Backend("slow mock".to_owned()))
    }

    fn remove_manifest(&self, _sandbox_id: &str, _checkpoint_id: &str) -> Result<(), StorageError> {
        Ok(())
    }

    fn remove_blob(&self, _digest: &Digest) -> Result<(), StorageError> {
        Ok(())
    }

    fn list_blobs(&self) -> Result<Vec<BlobRef>, StorageError> {
        Ok(Vec::new())
    }

    fn list_manifests(&self) -> Result<Vec<CheckpointManifest>, StorageError> {
        Ok(Vec::new())
    }
}

fn write_mock_runsc(dir: &Path) -> PathBuf {
    let script = dir.join("mock-runsc");
    let body = r#"#!/bin/sh
cmd=""
img_dir=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --root|--platform|--network|--debug-log|--bundle|--pid-file)
      shift 2
      ;;
    --image-path)
      img_dir="$2"
      shift 2
      ;;
    --*)
      shift
      ;;
    create|start|run|state|pause|resume|checkpoint|restore|delete|kill|exec)
      cmd="$1"
      shift
      break
      ;;
    *)
      shift
      ;;
  esac
done
case "$cmd" in
  checkpoint)
    if [ -n "$img_dir" ]; then
      mkdir -p "$img_dir"
      printf 'mock-runsc-checkpoint-pages' > "$img_dir/pages.img"
    fi
    exit 0
    ;;
  state)
    printf '{"status":"running","pid":12345}\n'
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
"#;
    fs::write(&script, body).expect("write mock-runsc");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod +x");
    script
}

/// Real local deployed E2E for Bug #36:
/// Boots a real `NodeAgent<GVisorRuntime>` with a real mock `runsc` binary + real `LayerStore`
/// backed by an active async upload queue (`pending_count > 0`), injects a real OS `EISDIR` on
/// `metadata.json`, calls `agent.pause` (which runs `snapshot` -> fails with `EISDIR`), and
/// inspects `agent.runtime_mut().take_last_checkpoint_upload_pending(&id)` (exact `worker.rs:3757`
/// call site).
#[test]
fn e2e_bug36_gvisor_node_agent_failed_snapshot_eisdir_does_not_poison_upload_pending() {
    let dir = unique_temp_dir("mabox-e2e-bug36");
    let mock_runsc = write_mock_runsc(&dir);
    let rootfs_src = dir.join("base-rootfs");
    fs::create_dir_all(&rootfs_src).expect("mkdir rootfs");
    fs::write(rootfs_src.join("hello.txt"), b"hello-gvisor").expect("write rootfs file");

    let release_upload = Arc::new(AtomicBool::new(false));
    let remote = Arc::new(SlowBlockingBackend {
        release: Arc::clone(&release_upload),
    });
    let storage =
        LayerStore::with_backend(dir.join("storage"), LayerStoreConfig::default(), remote);

    let state_dir = dir.join("state");
    let mut cfg = GVisorRuntimeConfig::new(mock_runsc, dir.join("bundles"), &state_dir);
    cfg.use_overlayfs = false;
    cfg.storage = Some(storage);
    cfg.default_rootfs_dir = Some(rootfs_src.clone());

    let mut agent = NodeAgent::new(GVisorRuntime::new(cfg));
    let id = SandboxId::new("e2e-gv-bug36").expect("sandbox id");
    let spec = SandboxSpec {
        image_ref: rootfs_src.display().to_string(),
        vcpu_count: 1,
        memory_mib: 256,
        hard_ttl: None,
        lease_ttl: None,
        renewal_window: Duration::from_secs(60),
    };
    agent
        .create_at_with_policy(&id, &spec, &SandboxPolicy::default(), 1_000)
        .expect("create sandbox on real NodeAgent<GVisorRuntime>");

    // Pre-create `<state_dir>/checkpoints/<id>/cp-eisdir/metadata.json` as a DIRECTORY so `fs::write` fails
    // with real OS `EISDIR` right after async CAS upload has been queued (`upload_pending == true`).
    let meta_as_dir = state_dir
        .join("checkpoints")
        .join(id.as_str())
        .join("cp-eisdir")
        .join("metadata.json");
    fs::create_dir_all(&meta_as_dir).expect("create metadata.json directory to trigger EISDIR");

    let pause_res = agent.pause(&id, CheckpointRef::new("cp-eisdir"));
    assert!(
        pause_res.is_err(),
        "snapshot must fail with EISDIR when metadata.json is a directory"
    );

    // Exact worker.rs:3757 call site!
    let leaked_upload_pending = agent.runtime_mut().take_last_checkpoint_upload_pending(&id);

    release_upload.store(true, Ordering::Release);
    let _ = agent.destroy(&id);
    let _ = fs::remove_dir_all(&dir);

    assert!(
        !leaked_upload_pending,
        "Bug #36: failed GVisor snapshot (EISDIR on metadata.json) poisoned last_checkpoint_upload_pending=true!"
    );
}
