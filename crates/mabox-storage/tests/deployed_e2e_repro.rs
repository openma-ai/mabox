//! Real local minimally-deployed E2E reproduction for `mabox-storage` Bug #5:
//! Boots a real local TCP peer server returning a smuggled HTTP response containing BOTH
//! `Content-Length: 5` and `Transfer-Encoding: chunked`, and drives `PeerFallbackBackend::fetch_blob`
//! over real TCP loopback.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

use mabox_storage::{
    ArtifactBackend, Digest, PeerClientConfig, PeerFallbackBackend, PeerHintDirectory,
};

#[test]
fn e2e_bug05_peer_fallback_tcp_rejects_conflicting_cl_and_te() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock peer TCP listener");
    let addr = listener.local_addr().expect("peer addr");

    let server_handle = thread::spawn(move || {
        if let Ok((mut sock, _)) = listener.accept() {
            let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
            let mut req_buf = [0_u8; 2048];
            let _ = sock.read(&mut req_buf);
            // RFC 9112 §6.3 smuggling payload: simultaneous Content-Length + Transfer-Encoding.
            let smuggled = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
            let _ = sock.write_all(smuggled.as_bytes());
            let _ = sock.flush();
        }
    });

    let digest = Digest::from_bytes(b"hello");
    let hints = PeerHintDirectory::new(16);
    hints.register_blob_peers(&digest, &[format!("http://{addr}")]);

    let backend = PeerFallbackBackend::new(None, hints, PeerClientConfig::default());
    let tmp_dir = std::env::temp_dir().join(format!(
        "mabox-e2e-bug05-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).expect("mkdir");
    let dest = tmp_dir.join("blob.bin");

    let result = backend.fetch_blob(&digest, &dest);

    let _ = server_handle.join();
    let _ = std::fs::remove_dir_all(&tmp_dir);

    assert!(
        result.is_err(),
        "Bug #5: real PeerFallbackBackend over TCP accepted conflicting Content-Length + Transfer-Encoding response: {result:?}"
    );
}
