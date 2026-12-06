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
