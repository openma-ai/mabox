//! End-to-end integration tests for per-sandbox upstream proxy chaining
//! (HTTP CONNECT, HTTPS CONNECT with custom CA & mTLS, `SOCKS5h` with RFC 1929
//! auth and ATYP 0x03 remote DNS, fingerprint-preserving passthrough, MITM
//! secret injection, split-horizon `bypass_hosts`, dual-layer SSRF rejection,
//! fence teardown within `FENCE_DRAIN_TIMEOUT`, dynamic hot-reload rotation,
//! and `pause`/`resume` vs `fork` sticky-session isolation).

#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mabox_proxy::{
    AuditCallback, EgressProxyPolicy, EgressProxyServer, EphemeralCa, ProxyAuditEvent,
    ProxyDecision, ProxySecretBinding, UpstreamProxyConfig,
};
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::{X509, X509NameBuilder};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc as tokio_mpsc;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn init_crypto() {
    mabox_proxy::install_default_crypto_provider();
}

async fn read_to_end_string<R: AsyncRead + Unpin>(stream: &mut R) -> String {
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).await.expect("read response");
    String::from_utf8(bytes).expect("utf-8 response")
}

async fn read_http_head_raw<R: AsyncRead + Unpin>(stream: &mut R) -> Option<String> {
    let mut raw = Vec::new();
    let mut byte = [0_u8; 1];
    loop {
        let n = stream.read(&mut byte).await.ok()?;
        if n == 0 {
            return if raw.is_empty() {
                None
            } else {
                Some(String::from_utf8_lossy(&raw).into_owned())
            };
        }
        raw.push(byte[0]);
        if raw.ends_with(b"\r\n\r\n") {
            return Some(String::from_utf8_lossy(&raw).into_owned());
        }
    }
}

fn build_tls_client_with_alpn(ca_pem: &str, alpn: Vec<Vec<u8>>) -> TlsConnector {
    init_crypto();
    let mut roots = RootCertStore::empty();
    for cert in X509::stack_from_pem(ca_pem.as_bytes()).expect("parse CA PEM") {
        let der = CertificateDer::from(cert.to_der().expect("CA DER"));
        roots.add(der).expect("add root");
    }
    let mut cfg =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    TlsConnector::from(Arc::new(cfg))
}

struct GeneratedPki {
    ca_pem: String,
    server_config: Arc<ServerConfig>,
    client_cert_pem: String,
    client_key_pem: String,
}

fn generate_mtls_pki(server_host: &str) -> GeneratedPki {
    init_crypto();
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("ec group");
    let ca_key = PKey::from_ec_key(EcKey::generate(&group).expect("ca key")).expect("pkey");

    let mut ca_name = X509NameBuilder::new().expect("name");
    ca_name.append_entry_by_text("CN", "test-proxy-ca").unwrap();
    let ca_subject = ca_name.build();

    let not_before = Asn1Time::days_from_now(0).unwrap();
    let not_after = Asn1Time::days_from_now(30).unwrap();

    let mut ca_builder = X509::builder().unwrap();
    ca_builder.set_version(2).unwrap();
    ca_builder
        .set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    ca_builder.set_subject_name(&ca_subject).unwrap();
    ca_builder.set_issuer_name(&ca_subject).unwrap();
    ca_builder.set_pubkey(&ca_key).unwrap();
    ca_builder.set_not_before(&not_before).unwrap();
    ca_builder.set_not_after(&not_after).unwrap();
    ca_builder
        .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    ca_builder
        .append_extension(
            KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()
                .unwrap(),
        )
        .unwrap();
    ca_builder.sign(&ca_key, MessageDigest::sha256()).unwrap();
    let ca_cert = ca_builder.build();
    let ca_pem = String::from_utf8(ca_cert.to_pem().unwrap()).unwrap();
    let ca_der = CertificateDer::from(ca_cert.to_der().unwrap());

    // Mint server leaf cert.
    let srv_key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut srv_name = X509NameBuilder::new().unwrap();
    srv_name.append_entry_by_text("CN", server_host).unwrap();
    let srv_subject = srv_name.build();
    let mut srv_builder = X509::builder().unwrap();
    srv_builder.set_version(2).unwrap();
    srv_builder
        .set_serial_number(&BigNum::from_u32(2).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    srv_builder.set_subject_name(&srv_subject).unwrap();
    srv_builder.set_issuer_name(&ca_subject).unwrap();
    srv_builder.set_pubkey(&srv_key).unwrap();
    srv_builder.set_not_before(&not_before).unwrap();
    srv_builder.set_not_after(&not_after).unwrap();
    srv_builder
        .append_extension(ExtendedKeyUsage::new().server_auth().build().unwrap())
        .unwrap();
    let mut san = SubjectAlternativeName::new();
    if server_host.parse::<IpAddr>().is_ok() {
        san.ip(server_host);
    } else {
        san.dns(server_host);
    }
    let san_ext = san
        .build(&srv_builder.x509v3_context(Some(&ca_cert), None))
        .unwrap();
    srv_builder.append_extension(san_ext).unwrap();
    srv_builder.sign(&ca_key, MessageDigest::sha256()).unwrap();
    let srv_cert = srv_builder.build();
    let srv_der = CertificateDer::from(srv_cert.to_der().unwrap());
    let srv_key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        srv_key.private_key_to_pkcs8().unwrap(),
    ));

    // Mint client mTLS cert.
    let cli_key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut cli_name = X509NameBuilder::new().unwrap();
    cli_name
        .append_entry_by_text("CN", "mabox-host-client")
        .unwrap();
    let cli_subject = cli_name.build();
    let mut cli_builder = X509::builder().unwrap();
    cli_builder.set_version(2).unwrap();
    cli_builder
        .set_serial_number(&BigNum::from_u32(3).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    cli_builder.set_subject_name(&cli_subject).unwrap();
    cli_builder.set_issuer_name(&ca_subject).unwrap();
    cli_builder.set_pubkey(&cli_key).unwrap();
    cli_builder.set_not_before(&not_before).unwrap();
    cli_builder.set_not_after(&not_after).unwrap();
    cli_builder
        .append_extension(ExtendedKeyUsage::new().client_auth().build().unwrap())
        .unwrap();
    cli_builder.sign(&ca_key, MessageDigest::sha256()).unwrap();
    let cli_cert = cli_builder.build();
    let client_cert_pem = String::from_utf8(cli_cert.to_pem().unwrap()).unwrap();
    let client_key_pem = String::from_utf8(cli_key.private_key_to_pem_pkcs8().unwrap()).unwrap();

    let mut client_roots = RootCertStore::empty();
    client_roots.add(ca_der.clone()).unwrap();
    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(client_roots),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .build()
    .unwrap();

    let mut server_cfg =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![srv_der, ca_der], srv_key_der)
            .unwrap();
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    GeneratedPki {
        ca_pem,
        server_config: Arc::new(server_cfg),
        client_cert_pem,
        client_key_pem,
    }
}

#[derive(Debug, Clone)]
struct CapturedUpstreamProxyEvent {
    method: String,
    target: String,
    proxy_auth: Option<String>,
    sticky_header: Option<String>,
    socks5_user: Option<String>,
    socks5_pass: Option<String>,
    socks5_atyp: Option<u8>,
}

/// Spawns a mock HTTP or HTTPS forward proxy (`CONNECT` + absolute-URI plain HTTP)
/// that forwards all accepted tunnels/requests to `target_backend_addr` regardless
/// of the logical destination hostname.
async fn spawn_mock_http_forward_proxy(
    tls_server_cfg: Option<Arc<ServerConfig>>,
    target_backend_addr: SocketAddr,
    expected_proxy_auth: Option<String>,
) -> (
    u16,
    Arc<AtomicU64>,
    tokio_mpsc::UnboundedReceiver<CapturedUpstreamProxyEvent>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fwd proxy");
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicU64::new(0));
    let hits_clone = Arc::clone(&hits);
    let (tx, rx) = tokio_mpsc::unbounded_channel();

    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let tls_cfg = tls_server_cfg.clone();
            let ev_tx = tx.clone();
            let expected_auth = expected_proxy_auth.clone();
            let hits_inner = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                if let Some(cfg) = tls_cfg {
                    let acceptor = TlsAcceptor::from(cfg);
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    handle_mock_http_proxy_stream(
                        tls,
                        target_backend_addr,
                        expected_auth.as_deref(),
                        hits_inner,
                        ev_tx,
                    )
                    .await;
                } else {
                    handle_mock_http_proxy_stream(
                        tcp,
                        target_backend_addr,
                        expected_auth.as_deref(),
                        hits_inner,
                        ev_tx,
                    )
                    .await;
                }
            });
        }
    });

    (port, hits, rx, task)
}

async fn handle_mock_http_proxy_stream<S>(
    mut stream: S,
    backend_addr: SocketAddr,
    expected_auth: Option<&str>,
    hits: Arc<AtomicU64>,
    tx: tokio_mpsc::UnboundedSender<CapturedUpstreamProxyEvent>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(raw_head) = read_http_head_raw(&mut stream).await else {
        return;
    };
    hits.fetch_add(1, Ordering::SeqCst);

    let mut lines = raw_head.split("\r\n");
    let req_line = lines.next().unwrap_or_default();
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let target = parts.next().unwrap_or_default().to_owned();

    let mut proxy_auth = None;
    let mut sticky_header = None;
    let mut host_hdr = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k_trim = k.trim();
            let v_trim = v.trim();
            if k_trim.eq_ignore_ascii_case("proxy-authorization") {
                proxy_auth = Some(v_trim.to_owned());
            } else if k_trim.eq_ignore_ascii_case("x-sticky-session") {
                sticky_header = Some(v_trim.to_owned());
            } else if k_trim.eq_ignore_ascii_case("host") {
                host_hdr = Some(v_trim.to_owned());
            }
        }
    }

    let _ = tx.send(CapturedUpstreamProxyEvent {
        method: method.clone(),
        target: target.clone(),
        proxy_auth: proxy_auth.clone(),
        sticky_header,
        socks5_user: None,
        socks5_pass: None,
        socks5_atyp: None,
    });

    if let Some(expected) = expected_auth
        && proxy_auth.as_deref() != Some(expected)
    {
        let _ = stream
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        let _ = stream.flush().await;
        return;
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let Ok(mut backend) = TcpStream::connect(backend_addr).await else {
            let _ = stream
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
            return;
        };
        let _ = stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await;
        let _ = stream.flush().await;
        let _ = tokio::io::copy_bidirectional(&mut stream, &mut backend).await;
    } else {
        // Plain HTTP absolute-URI request -> rewrite to origin-form and forward to backend.
        let origin_path = target
            .strip_prefix("http://")
            .and_then(|rest| rest.find('/').map(|idx| &rest[idx..]))
            .unwrap_or("/");
        let Ok(mut backend) = TcpStream::connect(backend_addr).await else {
            let _ = stream
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
            return;
        };
        let host_line = host_hdr.unwrap_or_else(|| "origin.test".to_owned());
        let forward = format!(
            "{method} {origin_path} HTTP/1.1\r\nHost: {host_line}\r\nConnection: close\r\n\r\n"
        );
        let _ = backend.write_all(forward.as_bytes()).await;
        let _ = backend.flush().await;
        let _ = tokio::io::copy(&mut backend, &mut stream).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
    }
}

/// Spawns a real RFC 1928 + RFC 1929 SOCKS5 mock proxy server that validates
/// auth and captures the exact ATYP + destination hostname before tunneling
/// to `target_backend_addr`.
async fn spawn_mock_socks5_proxy(
    target_backend_addr: SocketAddr,
    expected_auth: Option<(String, String)>,
) -> (
    u16,
    Arc<AtomicU64>,
    tokio_mpsc::UnboundedReceiver<CapturedUpstreamProxyEvent>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind socks5 proxy");
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicU64::new(0));
    let hits_clone = Arc::clone(&hits);
    let (tx, rx) = tokio_mpsc::unbounded_channel();

    let task = tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let expected = expected_auth.clone();
            let ev_tx = tx.clone();
            let hits_inner = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let mut hdr = [0_u8; 2];
                if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0_u8; usize::from(hdr[1])];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                hits_inner.fetch_add(1, Ordering::SeqCst);

                let (socks5_user, socks5_pass) = if let Some((exp_u, exp_p)) = expected {
                    if !methods.contains(&0x02) {
                        let _ = client.write_all(&[0x05, 0xFF]).await;
                        return;
                    }
                    let _ = client.write_all(&[0x05, 0x02]).await;
                    let mut auth_hdr = [0_u8; 2];
                    if client.read_exact(&mut auth_hdr).await.is_err() || auth_hdr[0] != 0x01 {
                        return;
                    }
                    let mut user_bytes = vec![0_u8; usize::from(auth_hdr[1])];
                    if client.read_exact(&mut user_bytes).await.is_err() {
                        return;
                    }
                    let mut plen = [0_u8; 1];
                    if client.read_exact(&mut plen).await.is_err() {
                        return;
                    }
                    let mut pass_bytes = vec![0_u8; usize::from(plen[0])];
                    if client.read_exact(&mut pass_bytes).await.is_err() {
                        return;
                    }
                    let user = String::from_utf8_lossy(&user_bytes).into_owned();
                    let pass = String::from_utf8_lossy(&pass_bytes).into_owned();
                    if user != exp_u || pass != exp_p {
                        let _ = client.write_all(&[0x01, 0x01]).await;
                        let _ = ev_tx.send(CapturedUpstreamProxyEvent {
                            method: "SOCKS5_AUTH_FAIL".to_owned(),
                            target: String::new(),
                            proxy_auth: None,
                            sticky_header: None,
                            socks5_user: Some(user),
                            socks5_pass: Some(pass),
                            socks5_atyp: None,
                        });
                        return;
                    }
                    let _ = client.write_all(&[0x01, 0x00]).await;
                    (Some(user), Some(pass))
                } else {
                    if !methods.contains(&0x00) {
                        let _ = client.write_all(&[0x05, 0xFF]).await;
                        return;
                    }
                    let _ = client.write_all(&[0x05, 0x00]).await;
                    (None, None)
                };

                let mut req = [0_u8; 4];
                if client.read_exact(&mut req).await.is_err() || req[0] != 0x05 || req[1] != 0x01 {
                    return;
                }
                let atyp = req[3];
                let dest_host = match atyp {
                    0x01 => {
                        let mut ip = [0_u8; 4];
                        if client.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                        Ipv4Addr::from(ip).to_string()
                    }
                    0x03 => {
                        let mut dlen = [0_u8; 1];
                        if client.read_exact(&mut dlen).await.is_err() {
                            return;
                        }
                        let mut domain = vec![0_u8; usize::from(dlen[0])];
                        if client.read_exact(&mut domain).await.is_err() {
                            return;
                        }
                        String::from_utf8_lossy(&domain).into_owned()
                    }
                    0x04 => {
                        let mut ip = [0_u8; 16];
                        if client.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                        std::net::Ipv6Addr::from(ip).to_string()
                    }
                    _ => return,
                };
                let mut port_bytes = [0_u8; 2];
                if client.read_exact(&mut port_bytes).await.is_err() {
                    return;
                }
                let dest_port = u16::from_be_bytes(port_bytes);

                let _ = ev_tx.send(CapturedUpstreamProxyEvent {
                    method: "SOCKS5_CONNECT".to_owned(),
                    target: format!("{dest_host}:{dest_port}"),
                    proxy_auth: None,
                    sticky_header: None,
                    socks5_user,
                    socks5_pass,
                    socks5_atyp: Some(atyp),
                });

                let Ok(mut backend) = TcpStream::connect(target_backend_addr).await else {
                    let _ = client
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return;
                };
                let _ = client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await;
                let _ = client.flush().await;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut backend).await;
            });
        }
    });

    (port, hits, rx, task)
}

#[derive(Debug, Clone)]
struct CapturedTlsOriginRequest {
    sni: String,
    alpn_protocols: Vec<String>,
    auth_header: String,
    target_line: String,
}

/// Spawns a mock TLS origin server that records SNI, raw `ClientHello` ALPN list,
/// and the decrypted inner HTTP request line + Authorization header.
async fn spawn_mock_tls_origin(
    origin_ca: Arc<EphemeralCa>,
) -> (
    SocketAddr,
    Arc<AtomicU64>,
    tokio_mpsc::UnboundedReceiver<CapturedTlsOriginRequest>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tls origin");
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicU64::new(0));
    let hits_clone = Arc::clone(&hits);
    let (tx, rx) = tokio_mpsc::unbounded_channel();

    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let ca = Arc::clone(&origin_ca);
            let ev_tx = tx.clone();
            let hits_inner = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let acceptor =
                    tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp);
                let Ok(start) = acceptor.await else {
                    return;
                };
                let hello = start.client_hello();
                let sni = hello.server_name().unwrap_or("localhost").to_owned();
                let alpn_protocols: Vec<String> = hello.alpn().map_or_default(|iter| {
                    iter.map(|proto| String::from_utf8_lossy(proto).into_owned())
                        .collect()
                });
                let Ok(cfg) = ca.server_config_for_host(&sni) else {
                    return;
                };
                let Ok(mut tls) = start.into_stream(cfg).await else {
                    return;
                };
                hits_inner.fetch_add(1, Ordering::SeqCst);
                let Some(head) = read_http_head_raw(&mut tls).await else {
                    return;
                };
                let target_line = head.lines().next().unwrap_or_default().to_owned();
                let auth_header = head
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("authorization")
                            .then(|| v.trim().to_owned())
                    })
                    .unwrap_or_default();
                let _ = ev_tx.send(CapturedTlsOriginRequest {
                    sni: sni.clone(),
                    alpn_protocols,
                    auth_header,
                    target_line,
                });
                let body = format!("tls-origin:{sni}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.flush().await;
                let _ = tls.shutdown().await;
            });
        }
    });

    (addr, hits, rx, task)
}

async fn spawn_mock_plain_http_origin(
    tag: &'static str,
) -> (
    SocketAddr,
    Arc<AtomicU64>,
    tokio_mpsc::UnboundedReceiver<String>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind plain origin");
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicU64::new(0));
    let hits_clone = Arc::clone(&hits);
    let (tx, rx) = tokio_mpsc::unbounded_channel();

    let task = tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                break;
            };
            let ev_tx = tx.clone();
            let hits_inner = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                if let Some(head) = read_http_head_raw(&mut tcp).await {
                    hits_inner.fetch_add(1, Ordering::SeqCst);
                    let _ = ev_tx.send(head);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{tag}",
                        tag.len()
                    );
                    let _ = tcp.write_all(resp.as_bytes()).await;
                    let _ = tcp.flush().await;
                    let _ = tcp.shutdown().await;
                }
            });
        }
    });

    (addr, hits, rx, task)
}

async fn connect_and_https_get(
    proxy_addr: SocketAddr,
    host: &str,
    port: u16,
    tls_connector: &TlsConnector,
    inner_req: &str,
) -> String {
    let mut conn = TcpStream::connect(proxy_addr).await.expect("connect proxy");
    let connect_req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
    conn.write_all(connect_req.as_bytes())
        .await
        .expect("write CONNECT");
    let connect_resp = read_http_head_raw(&mut conn).await.expect("CONNECT resp");
    assert!(
        connect_resp.starts_with("HTTP/1.1 200"),
        "expected 200 CONNECT, got {connect_resp}"
    );
    let sni = ServerName::try_from(host.to_owned()).expect("valid SNI");
    let mut tls = tls_connector
        .connect(sni, conn)
        .await
        .expect("TLS over tunnel");
    tls.write_all(inner_req.as_bytes())
        .await
        .expect("write req");
    tls.flush().await.expect("flush req");
    read_to_end_string(&mut tls).await
}

#[tokio::test]
async fn http_connect_and_plain_http_chaining_injects_host_auth_strips_guest_headers_and_redacts_audit()
 {
    init_crypto();
    let origin_ca = Arc::new(EphemeralCa::generate().expect("origin CA"));
    let (tls_origin_addr, _tls_hits, mut tls_rx, tls_task) =
        spawn_mock_tls_origin(Arc::clone(&origin_ca)).await;
    let (plain_origin_addr, _plain_hits, mut plain_rx, plain_task) =
        spawn_mock_plain_http_origin("plain-via-http-proxy").await;

    // Expected Basic base64("acct-sb-browser-1-sess-sb-browser-1:ULTRA_SECRET_PROXY_PASS")
    let expected_basic =
        "Basic YWNjdC1zYi1icm93c2VyLTEtc2Vzcy1zYi1icm93c2VyLTE6VUxUUkFfU0VDUkVUX1BST1hZX1BBU1M=";

    let (http_fwd_tls_port, _f1_hits, mut fwd_tls_rx, f1_task) =
        spawn_mock_http_forward_proxy(None, tls_origin_addr, Some(expected_basic.to_owned())).await;
    let (http_fwd_plain_port, _f2_hits, mut fwd_plain_rx, f2_task) =
        spawn_mock_http_forward_proxy(None, plain_origin_addr, Some(expected_basic.to_owned()))
            .await;

    let audit_events: Arc<Mutex<Vec<ProxyAuditEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let audit_clone = Arc::clone(&audit_events);
    let audit: AuditCallback = Arc::new(move |ev| {
        audit_clone.lock().unwrap().push(ev);
    });

    let mut extra_headers = BTreeMap::new();
    extra_headers.insert("X-Sticky-Session".to_owned(), "{session_key}".to_owned());

    let mut dns_overrides = BTreeMap::new();
    dns_overrides.insert(
        "upstream-tls.vendor.test".to_owned(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    );
    dns_overrides.insert(
        "upstream-plain.vendor.test".to_owned(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    );

    let policy = EgressProxyPolicy {
        default_allow: true,
        allow_private_ips: false,
        dns_overrides,
        upstream_proxy: Some(UpstreamProxyConfig {
            endpoint: format!("http://upstream-tls.vendor.test:{http_fwd_tls_port}"),
            route_id: Some("res-http-us".to_owned()),
            username: Some("acct-{sandbox_id}-sess-{session_key}".to_owned()),
            password: Some("ULTRA_SECRET_PROXY_PASS".to_owned()),
            extra_headers: extra_headers.clone(),
            sandbox_id: Some("sb-browser-1".to_owned()),
            session_key: None,
            allowed_private_upstreams: vec!["127.0.0.1/32".to_owned()],
            ..UpstreamProxyConfig::default()
        }),
        ..EgressProxyPolicy::default()
    };

    let proxy =
        EgressProxyServer::spawn_tcp(SocketAddr::from(([127, 0, 0, 1], 0)), policy, Some(audit))
            .expect("spawn proxy");
    let proxy_addr = proxy.local_addr().unwrap();

    // 1. Fingerprint-preserving passthrough HTTPS CONNECT with custom ALPN list!
    let custom_alpn = vec![
        b"h2".to_vec(),
        b"mabox-custom-fp-alpn".to_vec(),
        b"http/1.1".to_vec(),
    ];
    let guest_tls = build_tls_client_with_alpn(origin_ca.ca_cert_pem(), custom_alpn);
    let resp = connect_and_https_get(
        proxy_addr,
        "target.public.invalid",
        443,
        &guest_tls,
        "GET /fp-check HTTP/1.1\r\nHost: target.public.invalid\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "got {resp}");
    assert!(resp.ends_with("tls-origin:target.public.invalid"));

    let fwd_ev = fwd_tls_rx.recv().await.expect("fwd CONNECT event");
    assert_eq!(fwd_ev.method, "CONNECT");
    assert_eq!(fwd_ev.target, "target.public.invalid:443");
    assert_eq!(fwd_ev.proxy_auth.as_deref(), Some(expected_basic));
    assert_eq!(fwd_ev.sticky_header.as_deref(), Some("sb-browser-1"));

    // Verify raw ClientHello ALPN passed untouched end-to-end (no MITM downgrade!).
    let origin_ev = tls_rx.recv().await.expect("origin TLS capture");
    assert_eq!(origin_ev.sni, "target.public.invalid");
    assert_eq!(
        origin_ev.alpn_protocols,
        vec!["h2", "mabox-custom-fp-alpn", "http/1.1"]
    );

    // 2. Rotate upstream to plain-HTTP forward proxy & send plain HTTP with forged guest headers.
    proxy
        .update_upstream_proxy(
            Some(UpstreamProxyConfig {
                endpoint: format!("http://upstream-plain.vendor.test:{http_fwd_plain_port}"),
                route_id: Some("res-http-plain".to_owned()),
                username: Some("acct-{sandbox_id}-sess-{session_key}".to_owned()),
                password: Some("ULTRA_SECRET_PROXY_PASS".to_owned()),
                extra_headers,
                sandbox_id: Some("sb-browser-1".to_owned()),
                session_key: None,
                allowed_private_upstreams: vec!["upstream-plain.vendor.test".to_owned()],
                ..UpstreamProxyConfig::default()
            }),
            false,
        )
        .expect("rotate upstream");

    let mut plain_conn = TcpStream::connect(proxy_addr).await.unwrap();
    plain_conn
        .write_all(
            b"GET http://plain.public.invalid:8080/items?q=1 HTTP/1.1\r\n\
              Host: plain.public.invalid:8080\r\n\
              Proxy-Authorization: Basic Zm9yZ2VkOmJhZA==\r\n\
              X-Sticky-Session: forged-guest-value\r\n\r\n",
        )
        .await
        .unwrap();
    let plain_resp = read_to_end_string(&mut plain_conn).await;
    assert!(
        plain_resp.starts_with("HTTP/1.1 200 OK"),
        "got {plain_resp}"
    );
    assert!(plain_resp.ends_with("plain-via-http-proxy"));

    let fwd_plain_ev = fwd_plain_rx.recv().await.expect("fwd plain event");
    assert_eq!(fwd_plain_ev.method, "GET");
    assert_eq!(
        fwd_plain_ev.target,
        "http://plain.public.invalid:8080/items?q=1"
    );
    assert_eq!(fwd_plain_ev.proxy_auth.as_deref(), Some(expected_basic));
    assert_eq!(fwd_plain_ev.sticky_header.as_deref(), Some("sb-browser-1"));
    assert!(
        plain_rx
            .recv()
            .await
            .unwrap()
            .contains("GET /items?q=1 HTTP/1.1")
    );

    // 3. Verify stats & ZERO credentials in any audit JSON!
    let stats = proxy.stats();
    assert_eq!(stats.allowed_tunnel, 1);
    assert_eq!(stats.allowed_http, 1);
    assert_eq!(stats.upstream_chained_requests, 2);
    assert_eq!(stats.upstream_bypassed_requests, 0);

    let events = audit_events.lock().unwrap().clone();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].decision, ProxyDecision::AllowedTunnel);
    assert_eq!(events[1].decision, ProxyDecision::AllowedHttp);
    assert_eq!(events[0].upstream_route_id.as_deref(), Some("res-http-us"));
    assert_eq!(
        events[0].upstream_proxy_host.as_deref(),
        Some(format!("http://upstream-tls.vendor.test:{http_fwd_tls_port}").as_str())
    );
    assert_eq!(
        events[1].upstream_route_id.as_deref(),
        Some("res-http-plain")
    );
    for ev in &events {
        let json = ev.to_json().unwrap();
        assert!(!json.contains("ULTRA_SECRET_PROXY_PASS"));
        assert!(!json.contains("acct-sb-browser-1"));
        assert!(!json.contains("YWNjdC1"));
    }

    f1_task.abort();
    f2_task.abort();
    tls_task.abort();
    plain_task.abort();
}

#[tokio::test]
async fn https_upstream_proxy_enforces_custom_ca_and_mtls_and_supports_mitm_secret_injection() {
    init_crypto();
    let origin_ca = Arc::new(EphemeralCa::generate().expect("origin CA"));
    let (tls_origin_addr, _hits, mut origin_rx, origin_task) =
        spawn_mock_tls_origin(Arc::clone(&origin_ca)).await;

    let proxy_pki = generate_mtls_pki("corp-gw.internal.test");
    let (https_proxy_port, _p_hits, mut fwd_rx, fwd_task) = spawn_mock_http_forward_proxy(
        Some(Arc::clone(&proxy_pki.server_config)),
        tls_origin_addr,
        Some("Bearer CORP_MTLS_TOKEN_777".to_owned()),
    )
    .await;

    let mut dns_overrides = BTreeMap::new();
    dns_overrides.insert(
        "corp-gw.internal.test".to_owned(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    );

    let mut extra_headers = BTreeMap::new();
    extra_headers.insert(
        "Proxy-Authorization".to_owned(),
        "Bearer CORP_MTLS_TOKEN_777".to_owned(),
    );

    // 1. First verify failing closed when custom CA / mTLS cert are absent.
    let policy_missing_ca = EgressProxyPolicy {
        default_allow: true,
        dns_overrides: dns_overrides.clone(),
        upstream_proxy: Some(UpstreamProxyConfig {
            endpoint: format!("https://corp-gw.internal.test:{https_proxy_port}"),
            route_id: Some("corp-https-gw".to_owned()),
            extra_headers: extra_headers.clone(),
            allowed_private_upstreams: vec!["corp-gw.internal.test".to_owned()],
            ..UpstreamProxyConfig::default()
        }),
        ..EgressProxyPolicy::default()
    };
    let proxy_no_ca = EgressProxyServer::spawn_tcp(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        policy_missing_ca,
        None,
    )
    .expect("spawn proxy without ca");
    let mut bad_conn = TcpStream::connect(proxy_no_ca.local_addr().unwrap())
        .await
        .unwrap();
    bad_conn
        .write_all(b"CONNECT api.github.test:443 HTTP/1.1\r\nHost: api.github.test:443\r\n\r\n")
        .await
        .unwrap();
    let bad_resp = read_to_end_string(&mut bad_conn).await;
    assert!(
        bad_resp.starts_with("HTTP/1.1 502 Bad Gateway"),
        "got {bad_resp}"
    );
    assert_eq!(proxy_no_ca.stats().upstream_errors, 1);

    // 2. With custom CA + mTLS client cert/key AND ProxySecretBinding MITM (TLS-inside-TLS!).
    let policy_mtls = EgressProxyPolicy {
        default_allow: false,
        allowed_hosts: vec![
            "api.github.test".to_owned(),
            "other.allowed.test".to_owned(),
        ],
        extra_upstream_ca_pem: Some(origin_ca.ca_cert_pem().to_owned()),
        secrets: vec![
            ProxySecretBinding {
                env_name: "GITHUB_TOKEN".to_owned(),
                placeholder: "mabox_ph_gh_secret".to_owned(),
                allowed_hosts: vec!["api.github.test".to_owned()],
                secret_value: "ghp_REAL_INJECTED_SECRET_888".to_owned(),
            },
            ProxySecretBinding {
                env_name: "OTHER_TOKEN".to_owned(),
                placeholder: "mabox_ph_other_secret".to_owned(),
                allowed_hosts: vec!["other.allowed.test".to_owned()],
                secret_value: "REAL_OTHER_SECRET_111".to_owned(),
            },
        ],
        dns_overrides,
        upstream_proxy: Some(UpstreamProxyConfig {
            endpoint: format!("https://corp-gw.internal.test:{https_proxy_port}"),
            route_id: Some("corp-https-gw".to_owned()),
            extra_headers,
            extra_ca_pem: Some(proxy_pki.ca_pem.clone()),
            client_cert_pem: Some(proxy_pki.client_cert_pem.clone()),
            client_key_pem: Some(proxy_pki.client_key_pem.clone()),
            allowed_private_upstreams: vec!["corp-gw.internal.test".to_owned()],
            ..UpstreamProxyConfig::default()
        }),
        ..EgressProxyPolicy::default()
    };
    let proxy =
        EgressProxyServer::spawn_tcp(SocketAddr::from(([127, 0, 0, 1], 0)), policy_mtls, None)
            .expect("spawn mtls proxy");
    let proxy_addr = proxy.local_addr().unwrap();

    let mitm_tls = build_tls_client_with_alpn(proxy.ca_cert_pem(), vec![b"http/1.1".to_vec()]);
    let resp = connect_and_https_get(
        proxy_addr,
        "api.github.test",
        443,
        &mitm_tls,
        "GET /user HTTP/1.1\r\nHost: api.github.test\r\nAuthorization: Bearer mabox_ph_gh_secret\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "got {resp}");
    assert!(resp.ends_with("tls-origin:api.github.test"));

    let fwd_ev = fwd_rx.recv().await.expect("mtls fwd event");
    assert_eq!(fwd_ev.method, "CONNECT");
    assert_eq!(fwd_ev.target, "api.github.test:443");
    assert_eq!(
        fwd_ev.proxy_auth.as_deref(),
        Some("Bearer CORP_MTLS_TOKEN_777")
    );

    let origin_ev = origin_rx.recv().await.expect("origin event");
    assert_eq!(origin_ev.sni, "api.github.test");
    assert_eq!(origin_ev.target_line, "GET /user HTTP/1.1");
    assert_eq!(origin_ev.auth_header, "Bearer ghp_REAL_INJECTED_SECRET_888");
    assert_eq!(proxy.stats().allowed_mitm, 1);
    assert_eq!(proxy.stats().secrets_injected, 1);
    assert_eq!(proxy.stats().upstream_chained_requests, 1);

    // 3. Cross-host secret placeholder exfiltration MUST be blocked before dialing upstream proxy!
    let exfil_resp = connect_and_https_get(
        proxy_addr,
        "other.allowed.test",
        443,
        &mitm_tls,
        "GET /steal HTTP/1.1\r\nHost: other.allowed.test\r\nAuthorization: Bearer mabox_ph_gh_secret\r\n\r\n",
    )
    .await;
    assert!(
        exfil_resp.starts_with("HTTP/1.1 403 Forbidden")
            && exfil_resp.contains("blocked_cross_host_exfil"),
        "cross-host secret exfil over upstream proxy must be blocked; got {exfil_resp}"
    );
    assert!(
        fwd_rx.try_recv().is_err(),
        "blocked cross-host exfil must NEVER open an upstream proxy tunnel"
    );
    assert_eq!(proxy.stats().cross_host_exfil_attempts, 1);

    fwd_task.abort();
    origin_task.abort();
}

#[tokio::test]
async fn socks5h_proxy_chaining_uses_atyp_domain_rfc1929_auth_for_passthrough_mitm_and_plain_http()
{
    init_crypto();
    let origin_ca = Arc::new(EphemeralCa::generate().expect("origin CA"));
    let (tls_origin_addr, _tls_hits, mut tls_rx, tls_task) =
        spawn_mock_tls_origin(Arc::clone(&origin_ca)).await;
    let (plain_origin_addr, _p_hits, mut plain_rx, plain_task) =
        spawn_mock_plain_http_origin("plain-via-socks5").await;

    let (socks_tls_port, _s1_hits, mut socks_tls_rx, s1_task) = spawn_mock_socks5_proxy(
        tls_origin_addr,
        Some((
            "cust-sticky-sb-socks-1".to_owned(),
            "SOCKS5_SECRET_PW".to_owned(),
        )),
    )
    .await;
    let (socks_plain_port, _s2_hits, mut socks_plain_rx, s2_task) = spawn_mock_socks5_proxy(
        plain_origin_addr,
        Some((
            "cust-sticky-sb-socks-1".to_owned(),
            "SOCKS5_SECRET_PW".to_owned(),
        )),
    )
    .await;

    let policy = EgressProxyPolicy {
        default_allow: false,
        allowed_hosts: vec![
            "remote-only.nonexistent.invalid".to_owned(),
            "secret.remote.invalid".to_owned(),
        ],
        extra_upstream_ca_pem: Some(origin_ca.ca_cert_pem().to_owned()),
        secrets: vec![ProxySecretBinding {
            env_name: "API_KEY".to_owned(),
            placeholder: "mabox_ph_api_key".to_owned(),
            allowed_hosts: vec!["secret.remote.invalid".to_owned()],
            secret_value: "REAL_SOCKS5_API_KEY".to_owned(),
        }],
        upstream_proxy: Some(UpstreamProxyConfig {
            endpoint: format!("socks5h://127.0.0.1:{socks_tls_port}"),
            route_id: Some("socks5-eu-res".to_owned()),
            username: Some("cust-sticky-{session_key}".to_owned()),
            password: Some("SOCKS5_SECRET_PW".to_owned()),
            sandbox_id: Some("sb-socks-1".to_owned()),
            allowed_private_upstreams: vec!["127.0.0.1".to_owned()],
            ..UpstreamProxyConfig::default()
        }),
        ..EgressProxyPolicy::default()
    };

    let proxy = EgressProxyServer::spawn_tcp(SocketAddr::from(([127, 0, 0, 1], 0)), policy, None)
        .expect("spawn socks5 proxy");
    let proxy_addr = proxy.local_addr().unwrap();

    // 1. Passthrough HTTPS via SOCKS5h with custom ALPN & ATYP 0x03 remote domain!
    let custom_tls = build_tls_client_with_alpn(
        origin_ca.ca_cert_pem(),
        vec![
            b"h2".to_vec(),
            b"socks5-alpn-probe".to_vec(),
            b"http/1.1".to_vec(),
        ],
    );
    let resp = connect_and_https_get(
        proxy_addr,
        "remote-only.nonexistent.invalid",
        443,
        &custom_tls,
        "GET /passthrough HTTP/1.1\r\nHost: remote-only.nonexistent.invalid\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "got {resp}");
    let s1 = socks_tls_rx.recv().await.expect("socks5 passthrough event");
    assert_eq!(s1.socks5_atyp, Some(0x03), "must use ATYP 0x03 remote DNS");
    assert_eq!(s1.target, "remote-only.nonexistent.invalid:443");
    assert_eq!(s1.socks5_user.as_deref(), Some("cust-sticky-sb-socks-1"));
    assert_eq!(s1.socks5_pass.as_deref(), Some("SOCKS5_SECRET_PW"));

    let orig1 = tls_rx.recv().await.expect("origin passthrough");
    assert_eq!(
        orig1.alpn_protocols,
        vec!["h2", "socks5-alpn-probe", "http/1.1"]
    );

    // 2. MITM + ProxySecretBinding over SOCKS5h!
    let mitm_tls = build_tls_client_with_alpn(proxy.ca_cert_pem(), vec![b"http/1.1".to_vec()]);
    let resp2 = connect_and_https_get(
        proxy_addr,
        "secret.remote.invalid",
        443,
        &mitm_tls,
        "GET /v1/models HTTP/1.1\r\nHost: secret.remote.invalid\r\nAuthorization: Bearer mabox_ph_api_key\r\n\r\n",
    )
    .await;
    assert!(resp2.starts_with("HTTP/1.1 200 OK"), "got {resp2}");
    let s2 = socks_tls_rx.recv().await.expect("socks5 mitm event");
    assert_eq!(s2.socks5_atyp, Some(0x03));
    assert_eq!(s2.target, "secret.remote.invalid:443");
    let orig2 = tls_rx.recv().await.expect("origin mitm");
    assert_eq!(orig2.auth_header, "Bearer REAL_SOCKS5_API_KEY");

    // 3. Plain HTTP over SOCKS5h!
    proxy
        .update_upstream_proxy(
            Some(UpstreamProxyConfig {
                endpoint: format!("socks5h://127.0.0.1:{socks_plain_port}"),
                route_id: Some("socks5-plain".to_owned()),
                username: Some("cust-sticky-{session_key}".to_owned()),
                password: Some("SOCKS5_SECRET_PW".to_owned()),
                sandbox_id: Some("sb-socks-1".to_owned()),
                allowed_private_upstreams: vec!["127.0.0.1".to_owned()],
                ..UpstreamProxyConfig::default()
            }),
            false,
        )
        .expect("rotate to socks5 plain");

    let mut plain_conn = TcpStream::connect(proxy_addr).await.unwrap();
    plain_conn
        .write_all(
            b"GET http://remote-only.nonexistent.invalid:80/hello HTTP/1.1\r\nHost: remote-only.nonexistent.invalid\r\n\r\n",
        )
        .await
        .unwrap();
    let plain_resp = read_to_end_string(&mut plain_conn).await;
    assert!(
        plain_resp.starts_with("HTTP/1.1 200 OK"),
        "got {plain_resp}"
    );
    assert!(plain_resp.ends_with("plain-via-socks5"));
    let s3 = socks_plain_rx.recv().await.expect("socks5 plain event");
    assert_eq!(s3.socks5_atyp, Some(0x03));
    assert_eq!(s3.target, "remote-only.nonexistent.invalid:80");
    assert!(
        plain_rx
            .recv()
            .await
            .unwrap()
            .contains("GET /hello HTTP/1.1")
    );

    // 4. Wrong SOCKS5 password fails closed with 502 without leaking password.
    proxy
        .update_upstream_proxy(
            Some(UpstreamProxyConfig {
                endpoint: format!("socks5h://127.0.0.1:{socks_plain_port}"),
                username: Some("cust-sticky-{session_key}".to_owned()),
                password: Some("WRONG_PASSWORD_DO_NOT_LEAK".to_owned()),
                sandbox_id: Some("sb-socks-1".to_owned()),
                allowed_private_upstreams: vec!["127.0.0.1".to_owned()],
                ..UpstreamProxyConfig::default()
            }),
            false,
        )
        .expect("rotate bad password");

    let mut bad_conn = TcpStream::connect(proxy_addr).await.unwrap();
    bad_conn
        .write_all(
            b"GET http://remote-only.nonexistent.invalid/fail HTTP/1.1\r\nHost: remote-only.nonexistent.invalid\r\n\r\n",
        )
        .await
        .unwrap();
    let bad_resp = read_to_end_string(&mut bad_conn).await;
    assert!(
        bad_resp.starts_with("HTTP/1.1 502 Bad Gateway"),
        "got {bad_resp}"
    );
    assert!(!bad_resp.contains("WRONG_PASSWORD_DO_NOT_LEAK"));
    assert_eq!(proxy.stats().upstream_errors, 1);

    s1_task.abort();
    s2_task.abort();
    tls_task.abort();
    plain_task.abort();
}

#[tokio::test]
async fn split_horizon_bypass_hosts_and_dual_layer_ssrf_protection() {
    init_crypto();
    let (direct_origin_addr, direct_hits, _direct_rx, direct_task) =
        spawn_mock_plain_http_origin("direct-origin").await;
    let (chained_origin_addr, chained_hits, _chained_rx, chained_task) =
        spawn_mock_plain_http_origin("chained-origin").await;
    let (fwd_port, fwd_hits, _fwd_rx, fwd_task) =
        spawn_mock_http_forward_proxy(None, chained_origin_addr, None).await;

    // Part A: Split-horizon bypass_hosts (matching hosts go direct; non-matching chain).
    let mut dns_overrides = BTreeMap::new();
    dns_overrides.insert(
        "direct.api.test".to_owned(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    );
    dns_overrides.insert("s3.bypass.test".to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST));

    let policy_split = EgressProxyPolicy {
        default_allow: true,
        allow_private_ips: true, // enabled only so localhost mock direct origin is reachable
        dns_overrides,
        upstream_proxy: Some(UpstreamProxyConfig {
            endpoint: format!("http://127.0.0.1:{fwd_port}"),
            route_id: Some("res-pool".to_owned()),
            bypass_hosts: vec!["direct.api.test".to_owned(), "*.bypass.test".to_owned()],
            allowed_private_upstreams: vec!["127.0.0.1".to_owned()],
            ..UpstreamProxyConfig::default()
        }),
        ..EgressProxyPolicy::default()
    };
    let split_proxy =
        EgressProxyServer::spawn_tcp(SocketAddr::from(([127, 0, 0, 1], 0)), policy_split, None)
            .expect("spawn split proxy");
    let split_addr = split_proxy.local_addr().unwrap();

    // 1. Exact bypass host -> direct origin.
    let mut c1 = TcpStream::connect(split_addr).await.unwrap();
    c1.write_all(
        format!(
            "GET http://direct.api.test:{}/a HTTP/1.1\r\nHost: direct.api.test:{}\r\n\r\n",
            direct_origin_addr.port(),
            direct_origin_addr.port()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    assert!(read_to_end_string(&mut c1).await.ends_with("direct-origin"));

    // 2. Wildcard bypass host -> direct origin.
    let mut c2 = TcpStream::connect(split_addr).await.unwrap();
    c2.write_all(
        format!(
            "GET http://s3.bypass.test:{}/b HTTP/1.1\r\nHost: s3.bypass.test:{}\r\n\r\n",
            direct_origin_addr.port(),
            direct_origin_addr.port()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    assert!(read_to_end_string(&mut c2).await.ends_with("direct-origin"));

    // 3. Non-bypass host (including apex `bypass.test`) -> chained via upstream proxy!
    let mut c3 = TcpStream::connect(split_addr).await.unwrap();
    c3.write_all(b"GET http://bypass.test/c HTTP/1.1\r\nHost: bypass.test\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_to_end_string(&mut c3)
            .await
            .ends_with("chained-origin")
    );

    assert_eq!(direct_hits.load(Ordering::SeqCst), 2);
    assert_eq!(fwd_hits.load(Ordering::SeqCst), 1);
    assert_eq!(chained_hits.load(Ordering::SeqCst), 1);
    assert_eq!(split_proxy.stats().upstream_bypassed_requests, 2);
    assert_eq!(split_proxy.stats().upstream_chained_requests, 1);

    // Part B: Layer-1 Target SSRF blocked BEFORE touching upstream proxy (0 hits on upstream!).
    let ssrf_target_policy = EgressProxyPolicy {
        default_allow: true,
        allow_private_ips: false,
        upstream_proxy: Some(UpstreamProxyConfig {
            endpoint: format!("http://127.0.0.1:{fwd_port}"),
            allowed_private_upstreams: vec!["127.0.0.1".to_owned()],
            ..UpstreamProxyConfig::default()
        }),
        ..EgressProxyPolicy::default()
    };
    let ssrf_proxy = EgressProxyServer::spawn_tcp(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        ssrf_target_policy,
        None,
    )
    .expect("spawn ssrf proxy");
    let ssrf_addr = ssrf_proxy.local_addr().unwrap();

    let fwd_hits_before = fwd_hits.load(Ordering::SeqCst);
    for forbidden_target in [
        "169.254.169.254:80",
        "127.0.0.1:80",
        "10.0.0.1:443",
        "192.168.1.5:443",
        "[fc00::1]:443",
        "metadata.google.internal:80",
        "127.1:80",
        "2852039166:80",
        "0x7f000001:80",
    ] {
        let mut s = TcpStream::connect(ssrf_addr).await.unwrap();
        let req =
            format!("CONNECT {forbidden_target} HTTP/1.1\r\nHost: {forbidden_target}\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let resp = read_to_end_string(&mut s).await;
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden") && resp.contains("blocked_ip"),
            "expected SSRF block for {forbidden_target}, got {resp}"
        );
    }
    assert_eq!(
        fwd_hits.load(Ordering::SeqCst),
        fwd_hits_before,
        "ZERO SSRF target requests may ever reach the upstream proxy"
    );

    // Part C: Layer-2 Unapproved private upstream proxy fails closed!
    let unapproved_private_policy = EgressProxyPolicy {
        default_allow: true,
        allow_private_ips: false,
        upstream_proxy: Some(UpstreamProxyConfig {
            endpoint: format!("http://127.0.0.1:{fwd_port}"),
            // Intentionally EMPTY allowed_private_upstreams!
            ..UpstreamProxyConfig::default()
        }),
        ..EgressProxyPolicy::default()
    };
    let private_up_proxy = EgressProxyServer::spawn_tcp(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        unapproved_private_policy,
        None,
    )
    .expect("spawn unapproved private upstream proxy");
    let mut s_priv = TcpStream::connect(private_up_proxy.local_addr().unwrap())
        .await
        .unwrap();
    s_priv
        .write_all(b"CONNECT public.example.invalid:443 HTTP/1.1\r\nHost: public.example.invalid:443\r\n\r\n")
        .await
        .unwrap();
    let resp_priv = read_to_end_string(&mut s_priv).await;
    assert!(
        resp_priv.starts_with("HTTP/1.1 403 Forbidden")
            && resp_priv.contains("blocked_upstream_proxy_ip"),
        "unapproved private upstream MUST fail closed; got {resp_priv}"
    );
    assert_eq!(
        fwd_hits.load(Ordering::SeqCst),
        fwd_hits_before,
        "unapproved private upstream proxy must NEVER be dialed"
    );

    // Link-local metadata upstream proxy MUST remain blocked EVEN IF listed in allowed_private_upstreams!
    let link_local_up_policy = EgressProxyPolicy {
        default_allow: true,
        upstream_proxy: Some(UpstreamProxyConfig {
            endpoint: "http://169.254.169.254:80".to_owned(),
            allowed_private_upstreams: vec![
                "169.254.0.0/16".to_owned(),
                "169.254.169.254".to_owned(),
            ],
            ..UpstreamProxyConfig::default()
        }),
        ..EgressProxyPolicy::default()
    };
    let ll_proxy = EgressProxyServer::spawn_tcp(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        link_local_up_policy,
        None,
    )
    .expect("spawn link-local upstream test proxy");
    let mut s_ll = TcpStream::connect(ll_proxy.local_addr().unwrap())
        .await
        .unwrap();
    s_ll.write_all(
        b"CONNECT public.example.invalid:443 HTTP/1.1\r\nHost: public.example.invalid:443\r\n\r\n",
    )
    .await
    .unwrap();
    let resp_ll = read_to_end_string(&mut s_ll).await;
    assert!(
        resp_ll.starts_with("HTTP/1.1 403 Forbidden")
            && resp_ll.contains("blocked_upstream_proxy_ip"),
        "link-local metadata upstream MUST ALWAYS be blocked; got {resp_ll}"
    );

    fwd_task.abort();
    direct_task.abort();
    chained_task.abort();
}

#[tokio::test]
async fn fence_teardown_and_hot_reload_rotation_with_drain_active_on_chained_tunnels() {
    init_crypto();
    // Spawn a mock origin that holds CONNECT streams open after echoing "HELD\n".
    let hold_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hold_addr = hold_listener.local_addr().unwrap();
    let hold_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = hold_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut b = [0_u8; 5];
                if sock.read_exact(&mut b).await.is_ok() && &b == b"HOLD\n" {
                    let _ = sock.write_all(b"HELD\n").await;
                    let _ = sock.flush().await;
                    let mut drain = [0_u8; 64];
                    while matches!(sock.read(&mut drain).await, Ok(n) if n > 0) {}
                }
            });
        }
    });

    let (primary_port, primary_hits, mut primary_rx, primary_task) =
        spawn_mock_http_forward_proxy(None, hold_addr, None).await;
    let (rotated_port, rotated_hits, mut rotated_rx, rotated_task) =
        spawn_mock_http_forward_proxy(None, hold_addr, None).await;

    let make_cfg = |port: u16, route: &str, session: &str| UpstreamProxyConfig {
        endpoint: format!("http://127.0.0.1:{port}"),
        route_id: Some(route.to_owned()),
        extra_headers: BTreeMap::from([(
            "X-Sticky-Session".to_owned(),
            "{session_key}".to_owned(),
        )]),
        sandbox_id: Some("sb-rot".to_owned()),
        session_key: Some(session.to_owned()),
        allowed_private_upstreams: vec!["127.0.0.1".to_owned()],
        ..UpstreamProxyConfig::default()
    };

    let policy = EgressProxyPolicy {
        default_allow: true,
        upstream_proxy: Some(make_cfg(primary_port, "slot-a", "sess-a")),
        ..EgressProxyPolicy::default()
    };
    let mut proxy =
        EgressProxyServer::spawn_tcp(SocketAddr::from(([127, 0, 0, 1], 0)), policy, None)
            .expect("spawn proxy");
    let proxy_addr = proxy.local_addr().unwrap();

    // 1. Open active chained tunnel via slot-a.
    let mut tunnel1 = TcpStream::connect(proxy_addr).await.unwrap();
    tunnel1
        .write_all(
            b"CONNECT hold.public.invalid:443 HTTP/1.1\r\nHost: hold.public.invalid:443\r\n\r\n",
        )
        .await
        .unwrap();
    assert!(
        read_http_head_raw(&mut tunnel1)
            .await
            .unwrap()
            .starts_with("HTTP/1.1 200")
    );
    tunnel1.write_all(b"HOLD\n").await.unwrap();
    let mut ack = [0_u8; 5];
    tunnel1.read_exact(&mut ack).await.unwrap();
    assert_eq!(&ack, b"HELD\n");
    assert_eq!(proxy.stats().active_connections, 1);
    assert_eq!(
        primary_rx.recv().await.unwrap().sticky_header.as_deref(),
        Some("sess-a")
    );

    // 2. Fence egress -> chained tunnel MUST close immediately within FENCE_DRAIN_TIMEOUT!
    let fence_start = Instant::now();
    proxy.fence();
    let fence_elapsed = fence_start.elapsed();
    assert!(
        fence_elapsed < Duration::from_secs(1),
        "fence took too long: {fence_elapsed:?}"
    );
    assert_eq!(proxy.stats().active_connections, 0);
    let mut eof = [0_u8; 8];
    let closed = timeout(Duration::from_secs(1), tunnel1.read(&mut eof))
        .await
        .expect("tunnel must close promptly on fence");
    assert!(matches!(closed, Ok(0) | Err(_)));

    // Fenced new request returns 503 egress_fenced with 0 upstream hits.
    let a_hits_before = primary_hits.load(Ordering::SeqCst);
    let mut fenced_cli = TcpStream::connect(proxy_addr).await.unwrap();
    fenced_cli
        .write_all(
            b"CONNECT hold.public.invalid:443 HTTP/1.1\r\nHost: hold.public.invalid:443\r\n\r\n",
        )
        .await
        .unwrap();
    let fenced_resp = read_to_end_string(&mut fenced_cli).await;
    assert!(
        fenced_resp.starts_with("HTTP/1.1 503 Service Unavailable")
            && fenced_resp.contains("egress_fenced")
    );
    assert_eq!(primary_hits.load(Ordering::SeqCst), a_hits_before);

    // 3. Unfence (pause/resume) -> STILL uses sess-a!
    proxy.unfence();
    let mut tunnel2 = TcpStream::connect(proxy_addr).await.unwrap();
    tunnel2
        .write_all(
            b"CONNECT hold.public.invalid:443 HTTP/1.1\r\nHost: hold.public.invalid:443\r\n\r\n",
        )
        .await
        .unwrap();
    assert!(
        read_http_head_raw(&mut tunnel2)
            .await
            .unwrap()
            .starts_with("HTTP/1.1 200")
    );
    tunnel2.write_all(b"HOLD\n").await.unwrap();
    tunnel2.read_exact(&mut ack).await.unwrap();
    assert_eq!(
        primary_rx.recv().await.unwrap().sticky_header.as_deref(),
        Some("sess-a")
    );

    // 4. Hot-reload rotation to slot-b WITH drain_active=true -> tunnel2 severed, proxy NOT fenced,
    //    new tunnel3 immediately routes through slot-b with sess-b!
    proxy
        .update_upstream_proxy(Some(make_cfg(rotated_port, "slot-b", "sess-b")), true)
        .expect("hot reload with drain");
    assert!(!proxy.is_fenced());
    let closed2 = timeout(Duration::from_secs(1), tunnel2.read(&mut eof))
        .await
        .expect("old-generation tunnel must close on drain_active rotation");
    assert!(matches!(closed2, Ok(0) | Err(_)));

    let mut tunnel3 = TcpStream::connect(proxy_addr).await.unwrap();
    tunnel3
        .write_all(
            b"CONNECT hold.public.invalid:443 HTTP/1.1\r\nHost: hold.public.invalid:443\r\n\r\n",
        )
        .await
        .unwrap();
    assert!(
        read_http_head_raw(&mut tunnel3)
            .await
            .unwrap()
            .starts_with("HTTP/1.1 200")
    );
    assert_eq!(rotated_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        rotated_rx.recv().await.unwrap().sticky_header.as_deref(),
        Some("sess-b")
    );

    proxy.shutdown();
    primary_task.abort();
    rotated_task.abort();
    hold_task.abort();
}

#[tokio::test]
async fn fork_proxies_assign_distinct_sticky_sessions_without_guest_reconfiguration() {
    init_crypto();
    let (origin_addr, _o_hits, _o_rx, origin_task) =
        spawn_mock_plain_http_origin("sticky-ok").await;
    let (fwd_port, _f_hits, mut fwd_rx, fwd_task) =
        spawn_mock_http_forward_proxy(None, origin_addr, None).await;

    let spawn_for_sandbox = |sandbox_id: &str, session_key: Option<&str>| {
        let policy = EgressProxyPolicy {
            default_allow: true,
            upstream_proxy: Some(UpstreamProxyConfig {
                endpoint: format!("http://127.0.0.1:{fwd_port}"),
                route_id: Some("sticky-pool".to_owned()),
                extra_headers: BTreeMap::from([(
                    "X-Sticky-Session".to_owned(),
                    "{session_key}".to_owned(),
                )]),
                sandbox_id: Some(sandbox_id.to_owned()),
                session_key: session_key.map(str::to_owned),
                allowed_private_upstreams: vec!["127.0.0.1".to_owned()],
                ..UpstreamProxyConfig::default()
            }),
            ..EgressProxyPolicy::default()
        };
        EgressProxyServer::spawn_tcp(SocketAddr::from(([127, 0, 0, 1], 0)), policy, None)
            .expect("spawn sandbox proxy")
    };

    let parent = spawn_for_sandbox("sb-parent", Some("sticky-parent-fixed"));
    let child1 = spawn_for_sandbox("sb-child-1", Some("sb-child-1-g2-abcd1234"));
    let child2 = spawn_for_sandbox("sb-child-2", Some("sb-child-2-g2-ef567890"));

    // Identical guest HTTP request sent to parent, paused+resumed parent, child1, and child2.
    let send_guest_req = |addr: SocketAddr| async move {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET http://browser.example.invalid/ip HTTP/1.1\r\nHost: browser.example.invalid\r\n\r\n")
            .await
            .unwrap();
        let resp = read_to_end_string(&mut s).await;
        assert!(resp.ends_with("sticky-ok"));
    };

    // Parent before pause
    send_guest_req(parent.local_addr().unwrap()).await;
    let s_parent_before = fwd_rx.recv().await.unwrap().sticky_header.unwrap();

    // Parent pause/resume preserves sticky session key
    parent.fence();
    parent.unfence();
    send_guest_req(parent.local_addr().unwrap()).await;
    let s_parent_after = fwd_rx.recv().await.unwrap().sticky_header.unwrap();
    assert_eq!(s_parent_before, "sticky-parent-fixed");
    assert_eq!(s_parent_after, "sticky-parent-fixed");

    // Forked children get distinct sticky sessions with ZERO guest changes!
    send_guest_req(child1.local_addr().unwrap()).await;
    let s_child1 = fwd_rx.recv().await.unwrap().sticky_header.unwrap();
    send_guest_req(child2.local_addr().unwrap()).await;
    let s_child2 = fwd_rx.recv().await.unwrap().sticky_header.unwrap();

    assert_ne!(s_child1, s_parent_before);
    assert_ne!(s_child2, s_parent_before);
    assert_ne!(s_child1, s_child2);

    fwd_task.abort();
    origin_task.abort();
}
