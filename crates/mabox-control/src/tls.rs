//! Native `rustls` TLS and mutual-TLS (mTLS) configuration, certificate
//! loading, and peer client certificate identity extraction for
//! `mabox-control-server`, `mabox-node-agent`, and `mabox` CLI.

use std::collections::HashMap;
use std::env;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::SystemTime;

use openssl::nid::Nid;
use openssl::x509::X509;
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

/// Installs the workspace `ring` crypto provider for `rustls` idempotently.
pub fn install_rustls_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Verified client certificate identity extracted from an mTLS peer handshake.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PeerTlsIdentity {
    pub common_name: Option<String>,
    pub dns_sans: Vec<String>,
}

impl PeerTlsIdentity {
    /// Returns whether this verified client certificate identifies `node_id`
    /// via its Subject Common Name (`<node_id>` or `node:<node_id>`) or a DNS SAN.
    #[must_use]
    pub fn matches_node_id(&self, node_id: &str) -> bool {
        let prefixed = format!("node:{node_id}");
        self.common_name
            .as_deref()
            .is_some_and(|cn| cn == node_id || cn == prefixed)
            || self
                .dns_sans
                .iter()
                .any(|san| san == node_id || san == &prefixed)
    }

    /// Returns the best human-readable subject identifier for audit logs.
    #[must_use]
    pub fn subject_label(&self) -> String {
        self.common_name
            .clone()
            .or_else(|| self.dns_sans.first().cloned())
            .unwrap_or_else(|| "mtls-client".to_owned())
    }
}

/// Server-side TLS / mTLS certificate configuration (`MABOX_TLS_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TlsServerOptions {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    /// Optional PEM CA bundle for client certificate verification (mTLS).
    pub client_ca_file: Option<PathBuf>,
    /// When `true` alongside `client_ca_file`, allows clients without a client
    /// certificate (e.g. mixed bearer API clients + mTLS workers on one port).
    /// When `false` (default), enforces strict mTLS on every TLS connection.
    pub allow_unauthenticated_clients: bool,
}

impl TlsServerOptions {
    /// Loads server TLS/mTLS configuration from `MABOX_TLS_*` environment variables.
    ///
    /// Returns `Ok(None)` when neither `MABOX_TLS_CERT_FILE` nor
    /// `MABOX_TLS_KEY_FILE` is configured. Fails closed if only one is set.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error when partial TLS variables are configured.
    pub fn from_env() -> Result<Option<Self>, String> {
        let cert = env_path("MABOX_TLS_CERT_FILE");
        let key = env_path("MABOX_TLS_KEY_FILE");
        let client_ca = env_path("MABOX_TLS_CLIENT_CA_FILE");
        let allow_optional = env::var("MABOX_TLS_ALLOW_OPTIONAL_CLIENT_CERT").is_ok_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        });
        match (cert, key) {
            (None, None) => {
                if client_ca.is_some() {
                    return Err(
                        "MABOX_TLS_CLIENT_CA_FILE requires MABOX_TLS_CERT_FILE and MABOX_TLS_KEY_FILE"
                            .to_owned(),
                    );
                }
                Ok(None)
            }
            (Some(cert_file), Some(key_file)) => Ok(Some(Self {
                cert_file,
                key_file,
                client_ca_file: client_ca,
                allow_unauthenticated_clients: allow_optional,
            })),
            _ => Err(
                "both MABOX_TLS_CERT_FILE and MABOX_TLS_KEY_FILE must be set together".to_owned(),
            ),
        }
    }
}

/// Client-side TLS / mTLS configuration (`MABOX_TLS_CA_FILE`,
/// `MABOX_TLS_CLIENT_CERT_FILE`, `MABOX_TLS_CLIENT_KEY_FILE`).
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
pub struct TlsClientOptions {
    pub ca_file: Option<PathBuf>,
    pub client_cert_file: Option<PathBuf>,
    pub client_key_file: Option<PathBuf>,
}

/// Metadata fingerprint of a PEM file used to invalidate cached `ClientConfig`
/// instances and pooled TLS sessions automatically when certificates rotate on disk.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct FileFingerprint {
    len: u64,
    modified: Option<SystemTime>,
}

/// Cache key identifying an exact [`TlsClientOptions`] configuration plus the
/// current on-disk fingerprints of any configured PEM files.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct TlsClientCacheKey {
    options: TlsClientOptions,
    ca: Option<FileFingerprint>,
    client_cert: Option<FileFingerprint>,
    client_key: Option<FileFingerprint>,
}

const MAX_CACHED_CLIENT_CONFIGS: usize = 64;

static DEFAULT_CLIENT_CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
static CLIENT_CONFIG_CACHE: OnceLock<RwLock<HashMap<TlsClientCacheKey, Arc<ClientConfig>>>> =
    OnceLock::new();

fn stat_file_fingerprint(path: &Path) -> Result<FileFingerprint, String> {
    let meta = std::fs::metadata(path)
        .map_err(|err| format!("failed to stat PEM file {}: {err}", path.display()))?;
    Ok(FileFingerprint {
        len: meta.len(),
        modified: meta.modified().ok(),
    })
}

pub(crate) fn tls_client_cache_key(opts: &TlsClientOptions) -> Result<TlsClientCacheKey, String> {
    if opts.client_cert_file.is_some() ^ opts.client_key_file.is_some() {
        return Err(
            "client_cert_file and client_key_file must both be specified for mTLS".to_owned(),
        );
    }
    let ca = opts
        .ca_file
        .as_deref()
        .map(stat_file_fingerprint)
        .transpose()?;
    let client_cert = opts
        .client_cert_file
        .as_deref()
        .map(stat_file_fingerprint)
        .transpose()?;
    let client_key = opts
        .client_key_file
        .as_deref()
        .map(stat_file_fingerprint)
        .transpose()?;
    Ok(TlsClientCacheKey {
        options: opts.clone(),
        ca,
        client_cert,
        client_key,
    })
}

impl TlsClientOptions {
    /// Loads client TLS/mTLS options from `MABOX_TLS_*` environment variables.
    ///
    /// # Errors
    ///
    /// Returns an error when only one of `MABOX_TLS_CLIENT_CERT_FILE` or
    /// `MABOX_TLS_CLIENT_KEY_FILE` is configured.
    pub fn from_env() -> Result<Self, String> {
        let ca_file = env_path("MABOX_TLS_CA_FILE");
        let client_cert_file = env_path("MABOX_TLS_CLIENT_CERT_FILE");
        let client_key_file = env_path("MABOX_TLS_CLIENT_KEY_FILE");
        if client_cert_file.is_some() ^ client_key_file.is_some() {
            return Err(
                "both MABOX_TLS_CLIENT_CERT_FILE and MABOX_TLS_CLIENT_KEY_FILE must be set together"
                    .to_owned(),
            );
        }
        Ok(Self {
            ca_file,
            client_cert_file,
            client_key_file,
        })
    }
}

fn env_path(name: &str) -> Option<PathBuf> {
    env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn load_pem_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let iter = CertificateDer::pem_file_iter(path).map_err(|err| {
        format!(
            "failed to read PEM certificate file {}: {err}",
            path.display()
        )
    })?;
    let mut certs = Vec::new();
    for item in iter {
        certs.push(item.map_err(|err| {
            format!("invalid PEM certificate entry in {}: {err}", path.display())
        })?);
    }
    if certs.is_empty() {
        return Err(format!(
            "PEM certificate file {} contains no certificates",
            path.display()
        ));
    }
    Ok(certs)
}

fn load_pem_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    PrivateKeyDer::from_pem_file(path)
        .map_err(|err| format!("failed to load PEM private key {}: {err}", path.display()))
}

/// Builds a native `rustls` [`ServerConfig`] supporting TLS 1.2/1.3 and
/// optional strict or mixed mTLS client verification.
///
/// # Errors
///
/// Returns an error if certificate/key/CA files cannot be loaded or validated.
pub fn build_rustls_server_config(opts: &TlsServerOptions) -> Result<Arc<ServerConfig>, String> {
    install_rustls_crypto_provider();
    let certs = load_pem_certs(&opts.cert_file)?;
    let key = load_pem_private_key(&opts.key_file)?;

    let mut cfg = if let Some(client_ca_path) = &opts.client_ca_file {
        let mut client_roots = RootCertStore::empty();
        for ca_cert in load_pem_certs(client_ca_path)? {
            client_roots.add(ca_cert).map_err(|err| {
                format!(
                    "failed to add client CA certificate from {}: {err}",
                    client_ca_path.display()
                )
            })?;
        }
        let mut verifier_builder = WebPkiClientVerifier::builder(Arc::new(client_roots));
        if opts.allow_unauthenticated_clients {
            verifier_builder = verifier_builder.allow_unauthenticated();
        }
        let verifier = verifier_builder
            .build()
            .map_err(|err| format!("failed to build mTLS client verifier: {err}"))?;
        ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|err| format!("failed to configure mTLS server identity: {err}"))?
    } else {
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|err| format!("failed to configure TLS server identity: {err}"))?
    };

    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Builds (or returns a cached) native `rustls` [`ClientConfig`] honoring
/// custom CA bundles and optional mTLS client certificate + private key
/// authentication.
///
/// File-backed configurations are automatically invalidated if the underlying
/// PEM file size or modification timestamp changes on disk.
///
/// # Errors
///
/// Returns an error if CA or client cert/key files cannot be read or parsed.
pub fn build_rustls_client_config(opts: &TlsClientOptions) -> Result<Arc<ClientConfig>, String> {
    if opts.ca_file.is_none() && opts.client_cert_file.is_none() && opts.client_key_file.is_none() {
        if let Some(cached) = DEFAULT_CLIENT_CONFIG.get() {
            return Ok(Arc::clone(cached));
        }
        let built = build_rustls_client_config_uncached(opts)?;
        let _ = DEFAULT_CLIENT_CONFIG.set(Arc::clone(&built));
        return Ok(built);
    }

    let key = tls_client_cache_key(opts)?;
    let cache = CLIENT_CONFIG_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    if let Ok(guard) = cache.read()
        && let Some(existing) = guard.get(&key)
    {
        return Ok(Arc::clone(existing));
    }

    let built = build_rustls_client_config_uncached(opts)?;
    if let Ok(mut guard) = cache.write() {
        if guard.len() >= MAX_CACHED_CLIENT_CONFIGS {
            guard.clear();
        }
        guard.insert(key, Arc::clone(&built));
    }
    Ok(built)
}

fn build_rustls_client_config_uncached(
    opts: &TlsClientOptions,
) -> Result<Arc<ClientConfig>, String> {
    install_rustls_crypto_provider();
    let mut roots = RootCertStore::empty();
    if let Some(ca_path) = &opts.ca_file {
        for ca_cert in load_pem_certs(ca_path)? {
            roots.add(ca_cert).map_err(|err| {
                format!(
                    "failed to add CA certificate from {}: {err}",
                    ca_path.display()
                )
            })?;
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    let builder = ClientConfig::builder().with_root_certificates(roots);
    let mut cfg = match (&opts.client_cert_file, &opts.client_key_file) {
        (Some(cert_path), Some(key_path)) => {
            let certs = load_pem_certs(cert_path)?;
            let key = load_pem_private_key(key_path)?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|err| format!("failed to configure mTLS client identity: {err}"))?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => {
            return Err(
                "client_cert_file and client_key_file must both be specified for mTLS".to_owned(),
            );
        }
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Extracts the Subject Common Name (CN) and DNS SANs from the leaf peer
/// certificate presented during a verified `rustls` mTLS handshake.
#[must_use]
pub fn extract_peer_identity(peer_certs: Option<&[CertificateDer<'_>]>) -> Option<PeerTlsIdentity> {
    let leaf = peer_certs?.first()?;
    let x509 = X509::from_der(leaf.as_ref()).ok()?;
    let common_name = x509
        .subject_name()
        .entries_by_nid(Nid::COMMONNAME)
        .next()
        .and_then(|entry| std::str::from_utf8(entry.data().as_slice()).ok())
        .map(ToOwned::to_owned);
    let dns_sans = x509.subject_alt_names().map_or_default(|sans| {
        sans.into_iter()
            .filter_map(|san| san.dnsname().map(ToOwned::to_owned))
            .collect()
    });
    Some(PeerTlsIdentity {
        common_name,
        dns_sans,
    })
}

#[cfg(test)]
pub(crate) mod test_pki {
    use std::fs;
    use std::path::{Path, PathBuf};

    use openssl::asn1::Asn1Time;
    use openssl::bn::BigNum;
    use openssl::hash::MessageDigest;
    use openssl::pkey::{PKey, Private};
    use openssl::rsa::Rsa;
    use openssl::x509::extension::{
        BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
    };
    use openssl::x509::{X509, X509Builder, X509NameBuilder};

    #[allow(clippy::struct_field_names)]
    pub struct EphemeralPki {
        pub ca_cert_path: PathBuf,
        pub server_cert_path: PathBuf,
        pub server_key_path: PathBuf,
        pub client_cert_path: PathBuf,
        pub client_key_path: PathBuf,
        pub rogue_client_cert_path: PathBuf,
        pub rogue_client_key_path: PathBuf,
    }

    fn gen_key() -> PKey<Private> {
        let rsa = Rsa::generate(2048).expect("rsa key");
        PKey::from_rsa(rsa).expect("pkey")
    }

    fn not_before_skew_safe() -> Asn1Time {
        // Backdate `notBefore` by 1 hour so OpenSSL <-> rustls second-boundary
        // clock rounding on Windows never rejects freshly minted test certs as
        // `NotValidYet` (1 second in the future).
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_secs();
        let backdated = i64::try_from(now_secs.saturating_sub(3600)).expect("unix timestamp");
        Asn1Time::from_unix(backdated).expect("nb")
    }

    fn build_ca(cn: &str) -> (X509, PKey<Private>) {
        let key = gen_key();
        let mut name = X509NameBuilder::new().expect("name");
        name.append_entry_by_text("CN", cn).expect("cn");
        let name = name.build();
        let mut builder = X509Builder::new().expect("x509");
        builder.set_version(2).expect("v3");
        let serial = BigNum::from_u32(1)
            .expect("bn")
            .to_asn1_integer()
            .expect("sn");
        builder.set_serial_number(&serial).expect("sn");
        builder.set_subject_name(&name).expect("subj");
        builder.set_issuer_name(&name).expect("iss");
        builder.set_pubkey(&key).expect("pub");
        builder.set_not_before(&not_before_skew_safe()).expect("nb");
        builder
            .set_not_after(&Asn1Time::days_from_now(30).expect("na"))
            .expect("na");
        builder
            .append_extension(BasicConstraints::new().critical().ca().build().expect("bc"))
            .expect("bc");
        builder
            .append_extension(
                KeyUsage::new()
                    .critical()
                    .key_cert_sign()
                    .crl_sign()
                    .build()
                    .expect("ku"),
            )
            .expect("ku");
        builder.sign(&key, MessageDigest::sha256()).expect("sign");
        (builder.build(), key)
    }

    fn build_leaf(
        cn: &str,
        is_server: bool,
        serial_num: u32,
        ca_cert: &X509,
        ca_key: &PKey<Private>,
    ) -> (X509, PKey<Private>) {
        let key = gen_key();
        let mut name = X509NameBuilder::new().expect("name");
        name.append_entry_by_text("CN", cn).expect("cn");
        let name = name.build();
        let mut builder = X509Builder::new().expect("x509");
        builder.set_version(2).expect("v3");
        let serial = BigNum::from_u32(serial_num)
            .expect("bn")
            .to_asn1_integer()
            .expect("sn");
        builder.set_serial_number(&serial).expect("sn");
        builder.set_subject_name(&name).expect("subj");
        builder
            .set_issuer_name(ca_cert.subject_name())
            .expect("iss");
        builder.set_pubkey(&key).expect("pub");
        builder.set_not_before(&not_before_skew_safe()).expect("nb");
        builder
            .set_not_after(&Asn1Time::days_from_now(30).expect("na"))
            .expect("na");
        let mut ku = KeyUsage::new();
        ku.critical().digital_signature().key_encipherment();
        builder
            .append_extension(ku.build().expect("ku"))
            .expect("ku");
        let mut eku = ExtendedKeyUsage::new();
        if is_server {
            eku.server_auth();
        } else {
            eku.client_auth();
        }
        builder
            .append_extension(eku.build().expect("eku"))
            .expect("eku");
        if is_server {
            let san = SubjectAlternativeName::new()
                .dns("localhost")
                .ip("127.0.0.1")
                .build(&builder.x509v3_context(Some(ca_cert), None))
                .expect("san");
            builder.append_extension(san).expect("san");
        } else {
            let san = SubjectAlternativeName::new()
                .dns(cn)
                .build(&builder.x509v3_context(Some(ca_cert), None))
                .expect("san");
            builder.append_extension(san).expect("san");
        }
        builder.sign(ca_key, MessageDigest::sha256()).expect("sign");
        (builder.build(), key)
    }

    pub fn generate(dir: &Path, client_cn: &str) -> EphemeralPki {
        fs::create_dir_all(dir).expect("create pki dir");
        let (ca_cert, ca_key) = build_ca("mabox-test-ca");
        let (srv_cert, srv_key) = build_leaf("localhost", true, 2, &ca_cert, &ca_key);
        let (cli_cert, cli_key) = build_leaf(client_cn, false, 3, &ca_cert, &ca_key);
        let (rogue_ca, rogue_ca_key) = build_ca("rogue-ca");
        let (rogue_cert, rogue_key) =
            build_leaf("rogue-worker", false, 4, &rogue_ca, &rogue_ca_key);

        let ca_cert_path = dir.join("ca.pem");
        let server_cert_path = dir.join("server.pem");
        let server_key_path = dir.join("server.key");
        let client_cert_path = dir.join("client.pem");
        let client_key_path = dir.join("client.key");
        let rogue_client_cert_path = dir.join("rogue.pem");
        let rogue_client_key_path = dir.join("rogue.key");

        fs::write(&ca_cert_path, ca_cert.to_pem().expect("ca pem")).expect("write ca");
        fs::write(&server_cert_path, srv_cert.to_pem().expect("srv pem")).expect("write srv");
        fs::write(
            &server_key_path,
            srv_key.private_key_to_pem_pkcs8().expect("srv key"),
        )
        .expect("write srv key");
        fs::write(&client_cert_path, cli_cert.to_pem().expect("cli pem")).expect("write cli");
        fs::write(
            &client_key_path,
            cli_key.private_key_to_pem_pkcs8().expect("cli key"),
        )
        .expect("write cli key");
        fs::write(&rogue_client_cert_path, rogue_cert.to_pem().expect("rogue"))
            .expect("write rogue");
        fs::write(
            &rogue_client_key_path,
            rogue_key.private_key_to_pem_pkcs8().expect("rogue key"),
        )
        .expect("write rogue key");

        EphemeralPki {
            ca_cert_path,
            server_cert_path,
            server_key_path,
            client_cert_path,
            client_key_path,
            rogue_client_cert_path,
            rogue_client_key_path,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use rustls_pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use super::*;

    #[tokio::test]
    async fn rustls_mtls_handshake_verifies_client_identity_and_rejects_rogue_cert() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = env::temp_dir().join(format!("mabox-mtls-test-{}-{stamp}", std::process::id()));
        let pki = test_pki::generate(&dir, "worker-mtls-1");

        let srv_cfg = build_rustls_server_config(&TlsServerOptions {
            cert_file: pki.server_cert_path.clone(),
            key_file: pki.server_key_path.clone(),
            client_ca_file: Some(pki.ca_cert_path.clone()),
            allow_unauthenticated_clients: false,
        })
        .expect("mtls server config");
        let acceptor = TlsAcceptor::from(srv_cfg);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        // 1. Valid CA-signed client cert succeeds and extracts PeerTlsIdentity.
        let acc1 = acceptor.clone();
        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept 1");
            let mut tls = acc1.accept(tcp).await.expect("mtls accept 1");
            let peer = extract_peer_identity(tls.get_ref().1.peer_certificates());
            tls.write_all(b"ok").await.expect("write");
            let _ = tls.shutdown().await;

            // 2. Rogue client cert must fail TLS handshake!
            let (tcp2, _) = listener.accept().await.expect("accept 2");
            let rogue_res = acc1.accept(tcp2).await;
            (peer, rogue_res.is_err())
        });

        let valid_cli_cfg = build_rustls_client_config(&TlsClientOptions {
            ca_file: Some(pki.ca_cert_path.clone()),
            client_cert_file: Some(pki.client_cert_path.clone()),
            client_key_file: Some(pki.client_key_path.clone()),
        })
        .expect("valid client cfg");
        let tcp = TcpStream::connect(addr).await.expect("connect");
        let mut tls_cli = TlsConnector::from(valid_cli_cfg)
            .connect(ServerName::try_from("localhost").expect("sni"), tcp)
            .await
            .expect("mtls client connect");
        let mut buf = [0_u8; 2];
        tls_cli.read_exact(&mut buf).await.expect("read ok");
        assert_eq!(&buf, b"ok");

        // Connect with rogue cert -> must be rejected by server verifier.
        let rogue_cli_cfg = build_rustls_client_config(&TlsClientOptions {
            ca_file: Some(pki.ca_cert_path.clone()),
            client_cert_file: Some(pki.rogue_client_cert_path.clone()),
            client_key_file: Some(pki.rogue_client_key_path.clone()),
        })
        .expect("rogue client cfg");
        let tcp2 = TcpStream::connect(addr).await.expect("connect 2");
        let _ = TlsConnector::from(rogue_cli_cfg)
            .connect(ServerName::try_from("localhost").expect("sni"), tcp2)
            .await;

        let (peer, rogue_rejected) = server_task.await.expect("join");
        let peer = peer.expect("peer identity extracted");
        assert_eq!(peer.common_name.as_deref(), Some("worker-mtls-1"));
        assert!(peer.matches_node_id("worker-mtls-1"));
        assert!(!peer.matches_node_id("other-worker"));
        assert!(rogue_rejected, "rogue client cert must be rejected by mTLS");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn client_config_cache_reuses_arc_and_invalidates_on_file_rotation() {
        // Default webpki_roots config hits the lock-free OnceLock fast path.
        let def1 = build_rustls_client_config(&TlsClientOptions::default()).expect("default 1");
        let def2 = build_rustls_client_config(&TlsClientOptions::default()).expect("default 2");
        assert!(Arc::ptr_eq(&def1, &def2));

        let dir = std::env::temp_dir().join(format!(
            "mabox-tls-cache-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("epoch")
                .as_nanos()
        ));
        let pki = test_pki::generate(&dir, "worker-cache-1");
        let opts = TlsClientOptions {
            ca_file: Some(pki.ca_cert_path.clone()),
            client_cert_file: Some(pki.client_cert_path.clone()),
            client_key_file: Some(pki.client_key_path.clone()),
        };

        let first = build_rustls_client_config(&opts).expect("first build");
        let second = build_rustls_client_config(&opts).expect("cached build");
        assert!(
            Arc::ptr_eq(&first, &second),
            "unchanged PEM files must reuse cached ClientConfig Arc"
        );

        // Rotate CA bundle by appending a trailing newline (changes file length).
        let mut ca_bytes = std::fs::read(&pki.ca_cert_path).expect("read ca");
        ca_bytes.push(b'\n');
        std::fs::write(&pki.ca_cert_path, &ca_bytes).expect("rewrite ca");

        let rotated = build_rustls_client_config(&opts).expect("rebuilt after rotation");
        assert!(
            !Arc::ptr_eq(&first, &rotated),
            "rotated PEM file must invalidate cached ClientConfig"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
