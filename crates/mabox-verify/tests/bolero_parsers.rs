//! Slot 3: Unified `Bolero` Harnesses (`proptest` + `libFuzzer` + `Kani`)
//! covering every untrusted boundary parser and security guard in `mabox`:
//!
//! 1. `mabox-protocol`: framed RPC, PTY, and VFS-vsock binary wire decoders (`INV-S11`)
//! 2. `mabox-proxy`: IPv4/IPv6 SSRF classifier, egress host policy, preview & agent token verifiers (`INV-SEC4`, `INV-SEC5`)
//! 3. `mabox-oci`: OCI image reference & base64 decoders (`INV-S11`)
//! 4. `mabox-vfs`: eStargz footer & OCI sub-path normalization + S3 region/style resolution (`INV-S11`)
//! 5. `mabox-storage`: CAS ref, Digest, dormant segment path normalization, peer URL sanitizer (`INV-S11`)
//! 6. `mabox-workspace`: untrusted guest Git patch & symlink validator (`INV-S11`, `INV-SEC6`)
//! 7. `mabox-core::fsm`: arbitrary event sequences across pure state machines (`INV-S1..S8`)
//!
//! Runs automatically in seeded property-test mode under `cargo test --locked`,
//! with coverage-guided `libFuzzer` via `cargo bolero test --engine libfuzzer`,
//! and symbolically via `cargo kani`.

use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use mabox_control::{ObjectStoreMountConfig, VfsSyncMode};
use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::guest_vfs::{GuestVfsBridgeEvent, GuestVfsBridgeFsm, GuestVfsBridgeState};
use mabox_core::fsm::policy::{CheckpointDagEvent, CheckpointDagFsm, CheckpointDagState};
use mabox_core::fsm::tunnel::{TunnelReplicaEvent, TunnelReplicaFsm, TunnelReplicaState};
use mabox_oci::{ErofsImageReader, OciImageRef, base64_decode, base64_encode};
use mabox_protocol::{
    MAX_VFS_VSOCK_FRAME_BYTES, read_frame_opt, read_pty_frame_opt, read_vfs_vsock_frame_opt,
};
use mabox_proxy::edge_proxy::{decode_http_chunked_body, parse_transfer_encoding_chunked};
use mabox_proxy::preview_token::{
    PREVIEW_SCOPE, PreviewTokenClaims, sign_preview_token, verify_agent_token, verify_preview_token,
};
use mabox_proxy::{EgressProxyPolicy, is_blocked_ip};
use mabox_storage::dormant::normalize_dormant_segments;
use mabox_storage::peer::{
    decode_peer_chunked_body_bytes, normalize_peer_url, parse_peer_http_response_head_bytes,
};
use mabox_storage::{Digest, parse_cas_ref};
use mabox_vfs::backend::InMemoryObjectStore;
use mabox_vfs::fuse_abi::FuseSession;
use mabox_vfs::lisafs::{
    LisafsSession, MAX_LISAFS_MESSAGE_BYTES, read_lisafs_message_opt, write_lisafs_message,
};
use mabox_vfs::oci_backend::{normalize_oci_sub_path, parse_estargz_footer};
use mabox_vfs::s3_backend::{infer_region_from_host, resolve_use_path_style};
use mabox_vfs::{MaboxVfsEngine, TenantReadCache, VfsCacheConfig, VfsEngineOptions};
use mabox_workspace::patch::{
    validate_patch, validate_repo_relative_path, validate_symlink_target,
};

#[test]
fn bolero_protocol_wire_decoders_never_panic_on_arbitrary_bytes() {
    bolero::check!().for_each(|bytes: &[u8]| {
        let mut c1 = Cursor::new(bytes);
        let _ = read_frame_opt(&mut c1);

        let mut c2 = Cursor::new(bytes);
        let _ = read_pty_frame_opt(&mut c2);

        let mut c3 = Cursor::new(bytes);
        let _ = read_vfs_vsock_frame_opt(&mut c3);
    });
}

#[test]
#[allow(clippy::too_many_lines)]
fn bolero_proxy_ssrf_and_token_parsers_fail_closed() {
    bolero::check!().for_each(|bytes: &[u8]| {
        // 1. Arbitrary IPv4 & IPv6 SSRF checks must never panic and must block metadata/loopback.
        if bytes.len() >= 4 {
            let v4 = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
            let blocked = is_blocked_ip(IpAddr::V4(v4));
            if v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified() {
                assert!(blocked, "SSRF must block private/loopback/link-local {v4}");
            }
            // IPv4-mapped IPv6 MUST preserve the exact IPv4 block verdict.
            let mapped = v4.to_ipv6_mapped();
            assert_eq!(
                is_blocked_ip(IpAddr::V6(mapped)),
                blocked,
                "IPv4-mapped IPv6 {mapped} diverged from IPv4 {v4}"
            );
        }
        if bytes.len() >= 16 {
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&bytes[..16]);
            let v6 = Ipv6Addr::from(octets);
            let blocked = is_blocked_ip(IpAddr::V6(v6));
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                assert!(blocked, "SSRF must block special IPv6 {v6}");
            }
        }

        // 2. Arbitrary strings passed to token verifiers, HTTP framing parsers, and host allowlist must never panic.
        let _ = decode_http_chunked_body(bytes);
        if let Ok(raw) = std::str::from_utf8(bytes) {
            let _ = parse_transfer_encoding_chunked(raw);
            let _ = verify_preview_token(
                "unit-secret-key",
                raw,
                "sb-1",
                8080,
                Some("default"),
                1_700_000_000,
            );
            let _ = verify_agent_token(
                "unit-secret-key",
                raw,
                "sb-1",
                Some("default"),
                1_700_000_000,
            );

            let deny_all = EgressProxyPolicy::default();
            assert!(
                !deny_all.is_host_allowed(raw),
                "default-deny policy must never allow arbitrary host {raw:?}"
            );
        }
    });

    // Positive sanity: valid signed preview token verifies cleanly and rejects tampering.
    let claims_in = PreviewTokenClaims {
        tenant: "tenant-a".to_owned(),
        sandbox: "sb-1".to_owned(),
        port: 8080,
        pool: "default".to_owned(),
        scope: PREVIEW_SCOPE.to_owned(),
        exp_unix_s: 1_700_000_100,
    };
    let tok = sign_preview_token("unit-secret-key", &claims_in).expect("sign preview token");
    let claims = verify_preview_token(
        "unit-secret-key",
        &tok,
        "sb-1",
        8080,
        Some("default"),
        1_700_000_000,
    )
    .expect("valid token must verify");
    assert_eq!(claims.sandbox, "sb-1");
    assert_eq!(claims.port, 8080);
    assert!(
        verify_preview_token(
            "wrong-secret",
            &tok,
            "sb-1",
            8080,
            Some("default"),
            1_700_000_000
        )
        .is_err()
    );
    // Preview token MUST NOT verify as an agent token (`INV-S8`).
    assert!(
        verify_agent_token(
            "unit-secret-key",
            &tok,
            "sb-1",
            Some("default"),
            1_700_000_000
        )
        .is_err()
    );

    // Explicit HTTP smuggling & overflow regression corpus (Bugs #1 & #2).
    assert!(decode_http_chunked_body(b"ffffffffffffffff\r\n").is_err());
    assert!(decode_http_chunked_body(b"4\r\nabcdZZ0\r\n\r\n").is_err());
    assert!(decode_http_chunked_body(b"4\r\nabcd\r\n").is_err());
    assert_eq!(
        decode_http_chunked_body(b"4\r\nabcd\r\n0\r\n\r\n").expect("valid chunked"),
        b"abcd"
    );
    assert_eq!(parse_transfer_encoding_chunked("chunked"), Ok(true));
    assert_eq!(parse_transfer_encoding_chunked(" CHUNKED "), Ok(true));
    assert!(parse_transfer_encoding_chunked("notchunked").is_err());
    assert!(parse_transfer_encoding_chunked("chunked, gzip").is_err());
    assert!(parse_transfer_encoding_chunked("gzip").is_err());
}

#[test]
fn bolero_oci_and_vfs_and_storage_parsers_never_panic_or_allow_traversal() {
    bolero::check!().for_each(|bytes: &[u8]| {
        // 1. eStargz footer & peer HTTP response/chunked parsers must never panic on arbitrary bytes.
        let _ = parse_estargz_footer(bytes);
        let _ = parse_peer_http_response_head_bytes(bytes);
        let _ = decode_peer_chunked_body_bytes(bytes, Some(64 * 1024));

        // 2. Base64 encode/decode round-trip & untrusted input safety.
        let encoded = base64_encode(bytes);
        assert_eq!(
            base64_decode(&encoded).expect("valid roundtrip").as_slice(),
            bytes
        );

        if let Ok(raw) = std::str::from_utf8(bytes) {
            let _ = base64_decode(raw);
            let _ = OciImageRef::parse(raw);
            let _ = Digest::parse(raw);
            let _ = parse_cas_ref(raw);

            // Normalized OCI sub-path must never contain `..` or leading `/`.
            if let Ok(norm) = normalize_oci_sub_path(Some(raw)) {
                assert!(!norm.starts_with('/'));
                assert!(!norm.split('/').any(|seg| seg == ".."));
            }

            // Dormant segment normalizer must never produce `..`, `.`, empty, or NUL segments.
            if let Ok(segs) = normalize_dormant_segments(raw) {
                for seg in &segs {
                    assert_ne!(seg, "");
                    assert_ne!(seg, ".");
                    assert_ne!(seg, "..");
                    assert!(!seg.contains('\0'));
                    assert!(!seg.contains('/'));
                }
            }

            // Peer URL normalizer must never accept non-http(s) schemes or whitespace smuggling.
            if let Some(url) = normalize_peer_url(raw) {
                assert!(url.starts_with("http://") || url.starts_with("https://"));
                assert!(!url.chars().any(char::is_whitespace));
            }

            // S3 region/path-style resolvers must never panic.
            let _ = infer_region_from_host(raw);
            let _ = resolve_use_path_style(mabox_control::ObjectStoreAddressingStyle::Auto, raw);
        }
    });

    // Explicit peer HTTP smuggling & framing regression corpus (Bug #5).
    assert!(
        parse_peer_http_response_head_bytes(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\n"
        )
        .is_err()
    );
    assert!(
        parse_peer_http_response_head_bytes(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n"
        )
        .is_err()
    );
    assert!(
        parse_peer_http_response_head_bytes(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: notchunked\r\n\r\n"
        )
        .is_err()
    );
    assert_eq!(
        parse_peer_http_response_head_bytes(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n")
            .expect("valid peer head"),
        (200, Some(4), false)
    );
}

#[test]
fn bolero_workspace_patch_validator_blocks_escape_and_never_panics() {
    let hide = vec![".env".to_owned(), "*.pem".to_owned()];
    bolero::check!().for_each(|bytes: &[u8]| {
        let _ = validate_patch(bytes, &hide, 64 * 1024);
        if let Ok(raw) = std::str::from_utf8(bytes) {
            if validate_repo_relative_path(raw, &hide).is_ok() {
                assert!(!raw.starts_with('/'));
                assert!(!raw.contains('\0'));
                assert!(!raw.split('/').any(|seg| seg == ".."));
                assert!(!raw.eq_ignore_ascii_case(".git"));
                assert!(!raw.to_ascii_lowercase().starts_with(".git/"));
            }
            let _ = validate_symlink_target("dir/link", raw);
        }
    });

    // Explicit regression corpus for Bug #11 (diff --git space bypass & octal symlink modes).
    assert!(
        validate_patch(
            b"diff --git a/x b/y b/.env b/x b/y b/.env\nnew file mode 100644\nindex 0000000..e69de29\n",
            &hide,
            64 * 1024,
        )
        .is_err()
    );
    assert!(
        validate_patch(
            b"diff --git a/l b/l\nnew file mode 0120000\n--- /dev/null\n+++ b/l\n@@ -0,0 +1 @@\n+/etc/passwd\n",
            &hide,
            64 * 1024,
        )
        .is_err()
    );
    assert!(
        validate_patch(
            b"diff --git a/l b/l\nnew file mode 120777\n--- /dev/null\n+++ b/l\n@@ -0,0 +1 @@\n+/etc/passwd\n",
            &hide,
            64 * 1024,
        )
        .is_err()
    );
}

#[test]
fn bolero_core_fsm_event_sequences_always_preserve_invariants() {
    bolero::check!().for_each(|ops: &[u8]| {
        // Drive CheckpointDagFsm, TunnelReplicaFsm, and GuestVfsBridgeFsm with
        // arbitrary byte-decoded event streams and assert check_invariants after EVERY step.
        let mut dag = CheckpointDagState::default();
        let mut tunnel = TunnelReplicaState::new(3, 1);
        let mut gv = GuestVfsBridgeState::new(3);

        for &b in ops.iter().take(64) {
            let id = u32::from((b & 0x07) + 1);
            let parent = if (b & 0x08) == 0 || id == 1 {
                None
            } else {
                Some((u32::from(b >> 4) % (id - 1)) + 1)
            };
            let dag_ev = match b % 4 {
                0 => CheckpointDagEvent::AddCheckpoint { id, parent },
                1 => CheckpointDagEvent::Pin { id },
                2 => CheckpointDagEvent::Unpin { id },
                _ => CheckpointDagEvent::GarbageCollect { id },
            };
            if let Ok(out) = CheckpointDagFsm::step(&dag, &dag_ev) {
                dag = out.state;
            }
            CheckpointDagFsm::check_invariants(&dag).expect("INV-S4 violated under fuzz");

            let sid = u32::from((b & 0x03) + 1);
            let tun_ev = match b % 6 {
                0 => TunnelReplicaEvent::BeginOpen {
                    stream_id: sid,
                    guest_port: if (b & 0x10) == 0 { 0 } else { 8080 },
                    is_browser_preview: (b & 0x20) != 0,
                    fence: u64::from((b >> 6) & 1),
                },
                1 => TunnelReplicaEvent::AckOpen { stream_id: sid },
                2 => TunnelReplicaEvent::CancelOpen { stream_id: sid },
                3 => TunnelReplicaEvent::CloseStream { stream_id: sid },
                4 => TunnelReplicaEvent::BeginDrain,
                _ => TunnelReplicaEvent::FinishDrain,
            };
            if let Ok(out) = TunnelReplicaFsm::step(&tunnel, &tun_ev) {
                tunnel = out.state;
            }
            TunnelReplicaFsm::check_invariants(&tunnel).expect("INV-S8 violated under fuzz");

            let gv_ev = match b % 11 {
                0 => GuestVfsBridgeEvent::HostTransportConnected,
                1 => GuestVfsBridgeEvent::HostConnect {
                    generation: u64::from(b & 3),
                    fence_token: u64::from((b >> 2) & 3),
                },
                2 => GuestVfsBridgeEvent::MountAttach {
                    mount_id: u32::from((b & 1) + 1),
                },
                3 => GuestVfsBridgeEvent::BeginFuseRequest,
                4 => GuestVfsBridgeEvent::CompleteFuseRequest,
                5 => GuestVfsBridgeEvent::QuiesceReq {
                    fence_token: u64::from((b >> 2) & 3),
                },
                6 => GuestVfsBridgeEvent::QuiesceDrainDeadlineExpired,
                7 => GuestVfsBridgeEvent::ResumeAfterRestore {
                    generation: u64::from(b & 3),
                    fence_token: u64::from((b >> 2) & 3),
                },
                8 => GuestVfsBridgeEvent::HostDisconnect,
                9 => GuestVfsBridgeEvent::WatchdogExpired {
                    expected_epoch: gv.disconnect_epoch,
                },
                _ => GuestVfsBridgeEvent::MountDetach {
                    mount_id: u32::from((b & 1) + 1),
                },
            };
            if let Ok(out) = GuestVfsBridgeFsm::step(&gv, &gv_ev) {
                gv = out.state;
            }
            GuestVfsBridgeFsm::check_invariants(&gv).expect("INV-S7/L4 violated under fuzz");
        }
    });
}

#[test]
fn bolero_lisafs_and_fuse_abi_decoders_never_panic_or_exceed_wire_limits() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Arc::new(InMemoryObjectStore::new("https://oss.example.com", "fuzz"));
    store.seed_object("dir/file.txt", b"hello");
    store.seed_object("big.bin", vec![0x55_u8; MAX_LISAFS_MESSAGE_BYTES + 4096]);
    let cache = Arc::new(
        TenantReadCache::new(VfsCacheConfig::new(dir.path().join("cache"))).expect("cache"),
    );
    let engine = Arc::new(
        MaboxVfsEngine::new(
            VfsEngineOptions::new(
                "fuzz",
                "tenant-fuzz",
                "/mnt/fuzz",
                dir.path().join("stage"),
                1,
                ObjectStoreMountConfig {
                    endpoint: "https://oss.example.com".to_owned(),
                    bucket: "fuzz".to_owned(),
                    sync_mode: VfsSyncMode::BarrierSync,
                    ..ObjectStoreMountConfig::default()
                },
            ),
            store,
            cache,
        )
        .expect("engine"),
    );
    let sessions = std::panic::AssertUnwindSafe((
        LisafsSession::new(Arc::clone(&engine)),
        FuseSession::new(engine, None),
    ));

    bolero::check!().for_each(|bytes: &[u8]| {
        let (lisafs, fuse) = &*sessions;
        // 1. Raw lisafs wire frame decoder never panics or over-allocates on arbitrary bytes.
        let mut cursor = Cursor::new(bytes);
        let _ = read_lisafs_message_opt(&mut cursor);

        // 2. Arbitrary lisafs dispatch never panics and ALWAYS fits in a valid lisafs wire frame.
        if bytes.len() >= 2 {
            let msg_id = u16::from_le_bytes([bytes[0], bytes[1]]);
            let (resp_id, resp_payload) = lisafs.dispatch(msg_id, &bytes[2..]);
            assert!(
                resp_payload.len() <= MAX_LISAFS_MESSAGE_BYTES,
                "lisafs reply {resp_id} exceeded MAX_LISAFS_MESSAGE_BYTES"
            );
            let mut wire = Vec::new();
            write_lisafs_message(&mut wire, resp_id, &resp_payload)
                .expect("every lisafs dispatch reply must be frameable");
        }

        // 3. Arbitrary Linux FUSE ABI frames never panic and ALWAYS fit inside VFS vsock limit.
        if let Some(reply) = fuse.handle_frame(bytes) {
            assert!(
                reply.len() <= MAX_VFS_VSOCK_FRAME_BYTES as usize,
                "FUSE reply exceeded MAX_VFS_VSOCK_FRAME_BYTES"
            );
        }
    });
}

#[test]
fn bolero_erofs_image_reader_never_panics_on_arbitrary_bytes() {
    bolero::check!().for_each(|bytes: &[u8]| {
        if let Ok(reader) = ErofsImageReader::from_bytes(bytes) {
            let _ = reader.verify_full_tree();
            let _ = reader.lookup_path("/bin/sh");
        }
    });
}
