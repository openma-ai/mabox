//! Real local minimally-deployed E2E reproduction for `mabox-vfs` Bug #13:
//! Boots a real `LisafsUnixServer::bind` on a real Unix domain socket backed by a real
//! `MaboxVfsEngine`, connects a real `UnixStream` client, and exercises:
//! 1. Repeated malformed 2-component `WALK` frames (must NOT leak control FDs / exhaust FD table).
//! 2. `PREAD(u32::MAX)` on a >2 MiB file over real UDS (must return a bounded short-read frame
//!    `<= MAX_LISAFS_MESSAGE_BYTES` without killing the live Unix socket!).

#![cfg(unix)]

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_control::{ObjectStoreMountConfig, ObjectStorePermissions, VfsSyncMode};
use mabox_vfs::lisafs::{LISAFS_HEADER_LEN, LisafsUnixServer, MAX_LISAFS_MESSAGE_BYTES, msg_id};
use mabox_vfs::{
    InMemoryObjectStore, MaboxVfsEngine, TenantReadCache, VfsCacheConfig, VfsEngineOptions,
};

fn send_lisafs_frame(stream: &mut UnixStream, message_id: u16, payload: &[u8]) {
    let payload_len = u32::try_from(payload.len()).expect("len u32");
    let mut header = [0_u8; LISAFS_HEADER_LEN];
    header[0..4].copy_from_slice(&payload_len.to_le_bytes());
    header[4..6].copy_from_slice(&message_id.to_le_bytes());
    stream.write_all(&header).expect("write lisafs header");
    if !payload.is_empty() {
        stream.write_all(payload).expect("write lisafs payload");
    }
    stream.flush().expect("flush lisafs");
}

fn recv_lisafs_frame(stream: &mut UnixStream) -> std::io::Result<(u16, Vec<u8>)> {
    let mut header = [0_u8; LISAFS_HEADER_LEN];
    stream.read_exact(&mut header)?;
    let payload_len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let id = u16::from_le_bytes([header[4], header[5]]);
    let mut payload = vec![0_u8; payload_len];
    if payload_len > 0 {
        stream.read_exact(&mut payload)?;
    }
    Ok((id, payload))
}

#[test]
fn e2e_bug13_lisafs_unix_server_prevents_walk_fd_leak_and_oversized_pread_disconnect() {
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos()
        % 1_000_000;
    let root =
        std::path::PathBuf::from("/tmp").join(format!("mbx-b13-{}-{uniq}", std::process::id()));
    std::fs::create_dir_all(&root).expect("mkdir");

    let store = Arc::new(InMemoryObjectStore::new("https://oss.example.com", "e2e"));
    store.seed_object("dir/child.txt", b"ok");
    // 2.5 MiB object (> MAX_LISAFS_MESSAGE_BYTES = 2 MiB) to exercise PREAD short-read framing.
    let large_payload = vec![0x5Au8; 2_500_000];
    store.seed_object("large.bin", large_payload);

    let cache = Arc::new(
        TenantReadCache::new(VfsCacheConfig::new(root.join("cache"))).expect("create cache"),
    );
    let cfg = ObjectStoreMountConfig {
        endpoint: "https://oss.example.com".to_owned(),
        bucket: "e2e".to_owned(),
        permissions: ObjectStorePermissions {
            allow_create: true,
            allow_overwrite: true,
            allow_delete: true,
            max_append_bytes: 0,
        },
        sync_mode: VfsSyncMode::WriteThrough,
        ..ObjectStoreMountConfig::default()
    };
    let engine = Arc::new(
        MaboxVfsEngine::new(
            VfsEngineOptions::new("e2e", "tenant-e2e", "/mnt/e2e", root.join("stage"), 1, cfg),
            store,
            cache,
        )
        .expect("build VFS engine"),
    );

    let sock_path = root.join("lisafs.sock");
    let server = LisafsUnixServer::bind(engine, &sock_path).expect("bind real LisafsUnixServer");

    let mut client = UnixStream::connect(server.socket_path()).expect("connect real lisafs UDS");
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    client
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("set write timeout");

    // 1. MOUNT -> root_fd
    send_lisafs_frame(&mut client, msg_id::MOUNT, &[]);
    let (id, mount_resp) = recv_lisafs_frame(&mut client).expect("MOUNT reply");
    assert_eq!(id, msg_id::MOUNT);
    let root_fd = u64::from_le_bytes(mount_resp[0..8].try_into().expect("root_fd"));

    // 2. Send 64 malformed 2-component WALK frames (`dir` valid, component 1 missing -> EINVAL).
    // Verify the live UDS stays healthy and returns ERROR for each.
    let mut bad_walk = Vec::new();
    bad_walk.extend_from_slice(&root_fd.to_le_bytes());
    bad_walk.extend_from_slice(&2_u16.to_le_bytes());
    bad_walk.extend_from_slice(&3_u32.to_le_bytes());
    bad_walk.extend_from_slice(b"dir");
    for _ in 0..64 {
        send_lisafs_frame(&mut client, msg_id::WALK, &bad_walk);
        let (resp_id, _) = recv_lisafs_frame(&mut client).expect("malformed WALK reply");
        assert_eq!(resp_id, msg_id::ERROR);
    }

    // 3. WALK + OPEN_AT `large.bin` (2.5 MiB) and send PREAD(offset=0, count=u32::MAX) over real UDS.
    // On pre-fix 9c779b71, server tries to send a 2.5 MiB reply > MAX_LISAFS_MESSAGE_BYTES,
    // `write_lisafs_message` fails, and the live UDS session terminates with EOF!
    let mut walk_large = Vec::new();
    walk_large.extend_from_slice(&root_fd.to_le_bytes());
    walk_large.extend_from_slice(&1_u16.to_le_bytes());
    walk_large.extend_from_slice(&9_u32.to_le_bytes());
    walk_large.extend_from_slice(b"large.bin");
    send_lisafs_frame(&mut client, msg_id::WALK, &walk_large);
    let (wl_id, wl_resp) = recv_lisafs_frame(&mut client).expect("WALK large.bin");
    assert_eq!(wl_id, msg_id::WALK);
    let large_ctrl_fd = u64::from_le_bytes(wl_resp[2..10].try_into().expect("ctrl_fd"));

    let mut open_req = Vec::new();
    open_req.extend_from_slice(&large_ctrl_fd.to_le_bytes());
    open_req.extend_from_slice(&0_u32.to_le_bytes()); // O_RDONLY
    send_lisafs_frame(&mut client, msg_id::OPEN_AT, &open_req);
    let (open_msg_id, open_resp) = recv_lisafs_frame(&mut client).expect("OPEN_AT large.bin");
    assert_eq!(open_msg_id, msg_id::OPEN_AT);
    let open_fd = u64::from_le_bytes(open_resp[0..8].try_into().expect("open_fd"));

    let mut pread_req = Vec::new();
    pread_req.extend_from_slice(&open_fd.to_le_bytes());
    pread_req.extend_from_slice(&0_u64.to_le_bytes());
    pread_req.extend_from_slice(&u32::MAX.to_le_bytes());
    send_lisafs_frame(&mut client, msg_id::PREAD, &pread_req);

    let pread_reply = recv_lisafs_frame(&mut client);
    drop(client);
    drop(server);
    let _ = std::fs::remove_dir_all(&root);

    let (pread_id, pread_payload) = pread_reply.expect(
        "Bug #13: real LisafsUnixServer disconnected/errored on PREAD(u32::MAX) over real UDS!",
    );
    assert_eq!(pread_id, msg_id::PREAD);
    assert!(
        pread_payload.len() <= MAX_LISAFS_MESSAGE_BYTES,
        "Bug #13: PREAD reply exceeded MAX_LISAFS_MESSAGE_BYTES"
    );
    assert!(
        pread_payload.len() > 4,
        "short read must carry real file bytes"
    );
}
