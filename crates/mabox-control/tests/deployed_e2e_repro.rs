//! Real local minimally-deployed E2E reproduction for `mabox-control` Bug #31:
//! Boots a real `ControlServer::open_local_sqlite` against a real SQLite `.db` file on disk,
//! injects a corrupted `version = 0` row into `schema_migrations`, and restarts
//! `ControlServer::open_local_sqlite` to prove it fails closed instead of silently booting.

use std::time::{SystemTime, UNIX_EPOCH};

use mabox_control::http_server::ControlServer;

#[test]
fn e2e_bug31_control_server_open_local_sqlite_fails_closed_on_corrupted_migration_ledger() {
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("mabox-e2e-bug31-{}-{uniq}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let db_path = dir.join("control.sqlite");

    // 1. Clean initial boot of real ControlServer on real SQLite database file.
    let server = ControlServer::open_local_sqlite(&db_path).expect("initial ControlServer boot");
    drop(server);

    // 2. Corrupt `mabox_schema_migrations` directly on disk with an invalid `version = 0` row.
    {
        let conn = rusqlite::Connection::open(&db_path).expect("open sqlite db");
        conn.execute(
            "INSERT INTO mabox_schema_migrations (version, name, checksum, phase, applied_unix_ms, release_id) VALUES (0, 'corrupted_v0', 'deadbeef', 'expand', 0, 'test')",
            [],
        )
        .expect("inject version=0 row");
    }

    // 3. Restart real ControlServer against the corrupted SQLite database.
    let reboot = ControlServer::open_local_sqlite(&db_path);
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        reboot.is_err(),
        "Bug #31: real ControlServer::open_local_sqlite silently booted with corrupted version=0 row in schema_migrations!"
    );
}

struct KillOnDrop(std::process::Child);
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn e2e_issue223_non_cloud_control_server_enforces_control_api_token_fail_closed() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::process::{Command, Stdio};
    use std::time::Duration;

    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("mabox-e2e-issue223-{}-{uniq}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("mkdir");

    let probe = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = probe.local_addr().expect("local addr");
    drop(probe);

    let child = Command::new(env!("CARGO_BIN_EXE_mabox-control-server"))
        .env("MABOX_PROFILE", "local")
        .env("MABOX_CONTROL_ADDR", addr.to_string())
        .env("MABOX_CONTROL_STATE", dir.join("control-state.json"))
        .env("MABOX_SQLITE_PATH", dir.join("control.db"))
        .env("MABOX_DATABASE_SCHEMA", "sqlite")
        .env("MABOX_CONTROL_API_TOKEN", "e2e-issue-223-secret")
        .env_remove("MABOX_REQUIRE_AUTH")
        .env_remove("MABOX_REQUIRE_DATABASE")
        .env_remove("MABOX_DATABASE_DSN")
        .env_remove("MABOX_CLOUD_ONLY")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn mabox-control-server");
    let guard = KillOnDrop(child);

    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut connected = false;
    while std::time::Instant::now() < deadline {
        if TcpStream::connect(addr).is_ok() {
            connected = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(connected, "mabox-control-server failed to listen on {addr}");

    // 1. Unauthenticated request in MABOX_PROFILE=local MUST return 401 Unauthorized.
    {
        let mut s = TcpStream::connect(addr).expect("connect unauth");
        s.write_all(b"GET /v1/sandboxes HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .expect("write");
        let mut buf = String::new();
        s.read_to_string(&mut buf).expect("read");
        assert!(
            buf.starts_with("HTTP/1.1 401 "),
            "expected 401 Unauthorized for unauthenticated local-profile request with MABOX_CONTROL_API_TOKEN set, got: {buf}"
        );
    }

    // 2. Valid Bearer token MUST return 200 OK.
    {
        let mut s = TcpStream::connect(addr).expect("connect authed");
        s.write_all(
            b"GET /v1/sandboxes HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer e2e-issue-223-secret\r\nConnection: close\r\n\r\n",
        )
        .expect("write");
        let mut buf = String::new();
        s.read_to_string(&mut buf).expect("read");
        assert!(
            buf.starts_with("HTTP/1.1 200 "),
            "expected 200 OK for valid bearer token, got: {buf}"
        );
    }

    drop(guard);
    let _ = std::fs::remove_dir_all(&dir);
}
