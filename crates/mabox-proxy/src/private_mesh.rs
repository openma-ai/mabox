//! Host-side split-horizon internal DNS (`*.internal`), same-host zero-hop
//! East-West L4 fast path, and authenticated TLS/mTLS + HMAC cross-host
//! encrypted mesh transport (Issue #87, Fly 6PN-style).
//!
//! # Security & Snapshot Portability Invariants
//!
//! 1. **Constant guest IP preservation (`ADR-013`)**: guest interfaces NEVER
//!    change IP or MAC across `pause`/`resume`/`fork`. All private mesh IP
//!    allocation, `*.internal` DNS resolution, L4 policy evaluation, and
//!    same-host / cross-host routing happen exclusively on the host side.
//! 2. **Single source of truth (`INV-SEC1`, `INV-SEC4`, `INV-SEC7`)**: every
//!    DNS query and every same-host / cross-host L4 flow delegates to the pure
//!    Sans-I/O FVDD kernel in `mabox_core::fsm::mesh`.
//! 3. **Cryptographic cross-host verification**: cross-host streams run over
//!    `rustls` TLS/mTLS and carry an HMAC-SHA256-authenticated
//!    [`MeshFlowEnvelope`] containing `(tenant_id, network_id, dst_sandbox_id,
//!    target_generation)` which the receiving node verifies in constant time
//!    against its local ground-truth endpoint registry before injecting any
//!    packet into the destination sandbox.
//! 4. **Immediate fence & teardown**: pausing, fencing, or destroying a sandbox
//!    severs all active same-host and cross-host TCP/UDP flows within
//!    `FENCE_DRAIN_TIMEOUT` (250 ms).

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_core::fsm::checkpoint::{InFlightFetchEvent, InFlightFetchFsm, InFlightFetchPhase};
use mabox_core::fsm::mesh::{
    MeshDenyReason, MeshDnsDecision, MeshDnsQueryContext, MeshFlowDecision, MeshFlowRequest,
    PureMeshDefaultPolicy, PureMeshEndpointPhase, PureMeshIp, PureMeshL4Rule, PureMeshProtocol,
    evaluate_mesh_dns_query, evaluate_mesh_flow, is_mesh_blocked_host_or_metadata_ip,
};
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::memcmp;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use openssl::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
    SubjectKeyIdentifier,
};
use openssl::x509::{X509, X509NameBuilder};
use papaya::HashMap as ConcurrentHashMap;
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Notify, watch};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::FENCE_DRAIN_TIMEOUT;
use crate::ingress_tunnel::{SandboxIngressTarget, connect_local_ingress_target};

/// Wire version for [`MeshFlowEnvelope`].
pub const MESH_ENVELOPE_VERSION: u16 = 1;
/// Internal DNS zone suffix served exclusively by [`SplitHorizonDnsServer`].
pub const INTERNAL_DNS_SUFFIX: &str = "internal";
/// Default DNS TTL (seconds) for internal mesh records.
pub const DEFAULT_INTERNAL_DNS_TTL_SECS: u32 = 5;
/// Maximum allowed wire size for one [`MeshFlowEnvelope`] or [`MeshFlowAck`].
const MAX_ENVELOPE_BYTES: usize = 16 * 1024;
/// Maximum UDP payload size relayed across a single datagram frame.
const MAX_UDP_DATAGRAM_BYTES: usize = 65_507;
/// Default connect / handshake timeout for cross-host encrypted mesh tunnels.
const DEFAULT_MESH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default timeout for coalesced auto-wake on a `Paused` internal target.
const DEFAULT_MESH_AUTO_WAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// Default timeout for upstream non-`.internal` DNS forwarding.
const DEFAULT_UPSTREAM_DNS_TIMEOUT: Duration = Duration::from_secs(3);

/// Errors returned by host-side private mesh DNS, routing, and encrypted transport.
#[derive(Debug)]
pub enum MeshError {
    Denied(MeshDenyReason),
    NotFound(String),
    AuthFailed(String),
    Tls(String),
    Io(io::Error),
    AutoWakeFailed(String),
    Protocol(String),
}

impl fmt::Display for MeshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Denied(reason) => write!(f, "private mesh access denied: {reason:?}"),
            Self::NotFound(msg) => write!(f, "private mesh target not found: {msg}"),
            Self::AuthFailed(msg) => write!(f, "private mesh authentication failed: {msg}"),
            Self::Tls(msg) => write!(f, "private mesh TLS error: {msg}"),
            Self::Io(err) => write!(f, "private mesh I/O error: {err}"),
            Self::AutoWakeFailed(msg) => write!(f, "private mesh auto-wake failed: {msg}"),
            Self::Protocol(msg) => write!(f, "private mesh protocol error: {msg}"),
        }
    }
}

impl std::error::Error for MeshError {}

impl From<io::Error> for MeshError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Converts a standard `IpAddr` to [`PureMeshIp`] for pure FVDD core delegation.
#[must_use]
pub const fn ip_to_pure(ip: IpAddr) -> PureMeshIp {
    match ip {
        IpAddr::V4(v4) => PureMeshIp::V4(v4.octets()),
        IpAddr::V6(v6) => PureMeshIp::V6(v6.octets()),
    }
}

fn parse_cidr_pure(cidr: &str) -> Option<(PureMeshIp, u8)> {
    let (addr_str, prefix_str) = cidr.trim().split_once('/')?;
    let addr: IpAddr = addr_str.parse().ok()?;
    let prefix: u8 = prefix_str.parse().ok()?;
    match addr {
        IpAddr::V4(v4) if prefix <= 32 => Some((PureMeshIp::V4(v4.octets()), prefix)),
        IpAddr::V6(v6) if prefix <= 128 => Some((PureMeshIp::V6(v6.octets()), prefix)),
        _ => None,
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn hmac_sha256_hex(secret: &[u8], payload: &[u8]) -> Result<String, MeshError> {
    let key = PKey::hmac(secret).map_err(|e| MeshError::AuthFailed(e.to_string()))?;
    let mut signer = Signer::new(MessageDigest::sha256(), &key)
        .map_err(|e| MeshError::AuthFailed(e.to_string()))?;
    signer
        .update(payload)
        .map_err(|e| MeshError::AuthFailed(e.to_string()))?;
    let sig = signer
        .sign_to_vec()
        .map_err(|e| MeshError::AuthFailed(e.to_string()))?;
    let mut hex = String::with_capacity(sig.len() * 2);
    for b in sig {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

fn constant_time_hex_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && memcmp::eq(a.as_bytes(), b.as_bytes())
}

// ---------------------------------------------------------------------------
// Cluster mTLS PKI helper (reuses existing workspace `openssl` + `rustls`)
// ---------------------------------------------------------------------------

/// Self-contained cluster CA + per-node mTLS certificate bundle for encrypted
/// cross-host mesh transport (production clusters may supply external PEMs via
/// `rustls::ServerConfig` / `rustls::ClientConfig` directly).
#[derive(Clone)]
pub struct MeshNodeTlsIdentity {
    pub server_config: Arc<ServerConfig>,
    pub client_config: Arc<ClientConfig>,
    pub tls_server_name: String,
}

/// Generates a cryptographically random 32-byte cluster HMAC secret for
/// authenticating cross-host [`MeshFlowEnvelope`] headers.
///
/// # Errors
///
/// Returns [`MeshError::Tls`] if the OS CSPRNG fails.
pub fn generate_mesh_cluster_secret() -> Result<Vec<u8>, MeshError> {
    let mut secret = vec![0_u8; 32];
    openssl::rand::rand_bytes(&mut secret).map_err(|e| MeshError::Tls(e.to_string()))?;
    Ok(secret)
}

/// Generates an ephemeral mTLS Root CA and signed node identities for local
/// clusters and multi-node integration tests.
///
/// # Errors
///
/// Returns [`MeshError::Tls`] if OpenSSL key/certificate generation or `rustls`
/// config construction fails.
#[allow(clippy::too_many_lines)]
pub fn generate_mesh_cluster_mtls(
    node_dns_names: &[&str],
) -> Result<Vec<MeshNodeTlsIdentity>, MeshError> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)
        .map_err(|e| MeshError::Tls(e.to_string()))?;
    let ca_ec = EcKey::generate(&group).map_err(|e| MeshError::Tls(e.to_string()))?;
    let ca_pkey = PKey::from_ec_key(ca_ec).map_err(|e| MeshError::Tls(e.to_string()))?;

    let mut ca_name = X509NameBuilder::new().map_err(|e| MeshError::Tls(e.to_string()))?;
    ca_name
        .append_entry_by_nid(Nid::COMMONNAME, "mabox-mesh-ca")
        .map_err(|e| MeshError::Tls(e.to_string()))?;
    let ca_name = ca_name.build();

    let mut ca_builder = X509::builder().map_err(|e| MeshError::Tls(e.to_string()))?;
    ca_builder
        .set_version(2)
        .map_err(|e| MeshError::Tls(e.to_string()))?;
    let serial = BigNum::from_u32(1)
        .and_then(|bn| bn.to_asn1_integer())
        .map_err(|e| MeshError::Tls(e.to_string()))?;
    ca_builder
        .set_serial_number(&serial)
        .map_err(|e| MeshError::Tls(e.to_string()))?;
    ca_builder
        .set_subject_name(&ca_name)
        .map_err(|e| MeshError::Tls(e.to_string()))?;
    ca_builder
        .set_issuer_name(&ca_name)
        .map_err(|e| MeshError::Tls(e.to_string()))?;
    ca_builder
        .set_pubkey(&ca_pkey)
        .map_err(|e| MeshError::Tls(e.to_string()))?;
    let not_before = Asn1Time::days_from_now(0).map_err(|e| MeshError::Tls(e.to_string()))?;
    let not_after = Asn1Time::days_from_now(365).map_err(|e| MeshError::Tls(e.to_string()))?;
    ca_builder
        .set_not_before(&not_before)
        .map_err(|e| MeshError::Tls(e.to_string()))?;
    ca_builder
        .set_not_after(&not_after)
        .map_err(|e| MeshError::Tls(e.to_string()))?;
    let bc = BasicConstraints::new()
        .critical()
        .ca()
        .build()
        .map_err(|e| MeshError::Tls(e.to_string()))?;
    ca_builder
        .append_extension(bc)
        .map_err(|e| MeshError::Tls(e.to_string()))?;
    let ku = KeyUsage::new()
        .critical()
        .key_cert_sign()
        .crl_sign()
        .build()
        .map_err(|e| MeshError::Tls(e.to_string()))?;
    ca_builder
        .append_extension(ku)
        .map_err(|e| MeshError::Tls(e.to_string()))?;
    let ski = SubjectKeyIdentifier::new()
        .build(&ca_builder.x509v3_context(None, None))
        .map_err(|e| MeshError::Tls(e.to_string()))?;
    ca_builder
        .append_extension(ski)
        .map_err(|e| MeshError::Tls(e.to_string()))?;
    ca_builder
        .sign(&ca_pkey, MessageDigest::sha256())
        .map_err(|e| MeshError::Tls(e.to_string()))?;
    let ca_cert = ca_builder.build();
    let ca_der = CertificateDer::from(
        ca_cert
            .to_der()
            .map_err(|e| MeshError::Tls(e.to_string()))?,
    );

    let mut out = Vec::with_capacity(node_dns_names.len());
    for (idx, dns_name) in node_dns_names.iter().enumerate() {
        let leaf_ec = EcKey::generate(&group).map_err(|e| MeshError::Tls(e.to_string()))?;
        let leaf_pkey = PKey::from_ec_key(leaf_ec).map_err(|e| MeshError::Tls(e.to_string()))?;

        let mut leaf_name = X509NameBuilder::new().map_err(|e| MeshError::Tls(e.to_string()))?;
        leaf_name
            .append_entry_by_nid(Nid::COMMONNAME, dns_name)
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        let leaf_name = leaf_name.build();

        let mut leaf_builder = X509::builder().map_err(|e| MeshError::Tls(e.to_string()))?;
        leaf_builder
            .set_version(2)
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        let leaf_serial = BigNum::from_u32(u32::try_from(idx + 2).unwrap_or(2))
            .and_then(|bn| bn.to_asn1_integer())
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        leaf_builder
            .set_serial_number(&leaf_serial)
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        leaf_builder
            .set_subject_name(&leaf_name)
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        leaf_builder
            .set_issuer_name(ca_cert.subject_name())
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        leaf_builder
            .set_pubkey(&leaf_pkey)
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        leaf_builder
            .set_not_before(&not_before)
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        leaf_builder
            .set_not_after(&not_after)
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        let leaf_constraints = BasicConstraints::new()
            .build()
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        leaf_builder
            .append_extension(leaf_constraints)
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        let leaf_key_usage = KeyUsage::new()
            .critical()
            .digital_signature()
            .key_encipherment()
            .build()
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        leaf_builder
            .append_extension(leaf_key_usage)
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        let leaf_ext_usage = ExtendedKeyUsage::new()
            .server_auth()
            .client_auth()
            .build()
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        leaf_builder
            .append_extension(leaf_ext_usage)
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        let leaf_aki = AuthorityKeyIdentifier::new()
            .keyid(false)
            .issuer(false)
            .build(&leaf_builder.x509v3_context(Some(&ca_cert), None))
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        leaf_builder
            .append_extension(leaf_aki)
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        let mut san = SubjectAlternativeName::new();
        san.dns(dns_name);
        san.dns("mesh.mabox.local");
        san.dns("localhost");
        san.ip("127.0.0.1");
        san.ip("::1");
        let san_ext = san
            .build(&leaf_builder.x509v3_context(Some(&ca_cert), None))
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        leaf_builder
            .append_extension(san_ext)
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        leaf_builder
            .sign(&ca_pkey, MessageDigest::sha256())
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        let leaf_cert = leaf_builder.build();
        let leaf_der = CertificateDer::from(
            leaf_cert
                .to_der()
                .map_err(|e| MeshError::Tls(e.to_string()))?,
        );
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            leaf_pkey
                .private_key_to_pkcs8()
                .map_err(|e| MeshError::Tls(e.to_string()))?,
        ));

        let mut server_roots = RootCertStore::empty();
        server_roots
            .add(ca_der.clone())
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        let verifier = WebPkiClientVerifier::builder(Arc::new(server_roots))
            .build()
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        let server_cfg = ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![leaf_der.clone(), ca_der.clone()], key_der.clone_key())
            .map_err(|e| MeshError::Tls(e.to_string()))?;

        let mut client_roots = RootCertStore::empty();
        client_roots
            .add(ca_der.clone())
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        let client_cfg = ClientConfig::builder()
            .with_root_certificates(client_roots)
            .with_client_auth_cert(vec![leaf_der, ca_der.clone()], key_der)
            .map_err(|e| MeshError::Tls(e.to_string()))?;

        out.push(MeshNodeTlsIdentity {
            server_config: Arc::new(server_cfg),
            client_config: Arc::new(client_cfg),
            tls_server_name: "mesh.mabox.local".to_owned(),
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Routing Directory & Local Endpoint Registry Types
// ---------------------------------------------------------------------------

/// Policy and prefix metadata for one tenant-scoped `PrivateNetwork`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MeshNetworkPolicy {
    pub tenant: String,
    pub network_id: String,
    pub ipv6_prefix: String,
    pub ipv4_cidr: String,
    pub default_policy: PureMeshDefaultPolicy,
    pub intra_rules: Vec<PureMeshL4Rule>,
    pub auto_wake_paused: bool,
}

impl MeshNetworkPolicy {
    fn prefix_for_ip(&self, dst: IpAddr) -> Option<(PureMeshIp, u8)> {
        match dst {
            IpAddr::V4(_) => parse_cidr_pure(&self.ipv4_cidr),
            IpAddr::V6(_) => parse_cidr_pure(&self.ipv6_prefix),
        }
    }
}

/// Live routable endpoint synced from the control plane for a `PrivateNetwork`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MeshEndpointTarget {
    pub tenant: String,
    pub network_id: String,
    pub dns_label: String,
    pub fqdn: String,
    pub short_name: String,
    pub ipv6: Ipv6Addr,
    pub ipv4: Ipv4Addr,
    pub target_node_id: Option<String>,
    pub target_node_addr: Option<String>,
    pub sandbox_id: String,
    pub service_id: Option<String>,
    pub service_port: Option<u16>,
    pub generation: u64,
    pub fence_token: u64,
    pub phase: PureMeshEndpointPhase,
    pub auto_wake_enabled: bool,
}

/// Scoped routing table update for one `PrivateNetwork`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MeshNetworkSync {
    pub network: MeshNetworkPolicy,
    pub endpoints: Vec<MeshEndpointTarget>,
}

/// Local delivery backend for a sandbox hosted on this worker node.
///
/// Works uniformly across L1 `crun`, L2 `gVisor`, L3 `Firecracker`, and
/// single-node `mabox dev` without mutating guest `eth0` IP configuration.
#[derive(Clone, Debug)]
pub enum LocalMeshBackend {
    /// Connects via an existing `SandboxIngressTarget` (`FirecrackerVsock`
    /// `CONNECT 1026`, L2 `gVisor` `DirectTcp`, L1 `crun` `DirectTcp`, etc.).
    IngressTarget {
        target: SandboxIngressTarget,
        /// Optional host-side UDP port map (`logical_port -> bound host UDP port`).
        udp_ports: BTreeMap<u16, SocketAddr>,
    },
    /// Connects directly to local host TCP/UDP socket ports (ideal for L1/L2
    /// host-mapped slots, `mabox dev`, and cross-platform tests).
    LocalPorts {
        tcp_ports: BTreeMap<u16, SocketAddr>,
        udp_ports: BTreeMap<u16, SocketAddr>,
    },
}

/// Ground-truth local sandbox registration maintained by the hosting worker node.
#[derive(Clone, Debug)]
pub struct LocalMeshSandbox {
    pub tenant: String,
    pub network_id: String,
    pub sandbox_id: String,
    pub dns_label: String,
    pub assigned_ipv4: Ipv4Addr,
    pub assigned_ipv6: Ipv6Addr,
    /// Constant in-guest `eth0` IP (`169.254.0.21`) preserved unchanged across
    /// `pause`/`resume`/`fork` (`ADR-013`).
    pub guest_constant_ip: Ipv4Addr,
    pub generation: u64,
    pub fence_token: u64,
    pub phase: PureMeshEndpointPhase,
    pub backend: LocalMeshBackend,
}

/// Identity and source-packet context for a sandbox initiating a DNS query or
/// East-West L4 flow.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MeshCallerContext {
    pub tenant: String,
    pub network_id: Option<String>,
    pub sandbox_id: String,
    pub dns_label: String,
    pub expected_src_ip: IpAddr,
    pub packet_src_ip: IpAddr,
    pub phase: PureMeshEndpointPhase,
}

/// Target address supplied when dialing an East-West private mesh flow.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MeshDialTarget {
    /// Internal DNS hostname (`<name>.internal` or `<name>.<network>.internal`).
    InternalHost(String),
    /// Direct private IPv4 (`100.64.0.0/10`) or IPv6 ULA (`fdaa:...`) address.
    Ip(IpAddr),
}

/// Resolved internal DNS answer returned by [`PrivateMeshNode::resolve_internal_dns`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MeshDnsResolution {
    pub fqdn: String,
    pub ipv4s: Vec<Ipv4Addr>,
    pub ipv6s: Vec<Ipv6Addr>,
    pub endpoints: Vec<MeshEndpointTarget>,
    pub requires_auto_wake: bool,
}

/// Request delivered to the pluggable [`MeshAutoWakeCallback`] when dialing a
/// `Paused` internal TCP target with auto-wake enabled.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MeshAutoWakeRequest {
    pub tenant: String,
    pub network_id: String,
    pub target_sandbox_id: String,
    pub target_dns_label: String,
    pub service_id: Option<String>,
}

/// Pluggable async callback invoked (single-flight coalesced) to resume a
/// `Paused` internal sandbox/service target and return its live endpoint.
pub type MeshAutoWakeCallback = Arc<
    dyn Fn(
            MeshAutoWakeRequest,
        ) -> Pin<Box<dyn Future<Output = Result<MeshEndpointTarget, String>> + Send>>
        + Send
        + Sync,
>;

// ---------------------------------------------------------------------------
// Authenticated Cross-Host Wire Protocol (`MeshFlowEnvelope` / `MeshFlowAck`)
// ---------------------------------------------------------------------------

/// L4 transport kind carried inside a cross-host encrypted mesh stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeshTransportProto {
    Tcp,
    Udp,
}

impl From<MeshTransportProto> for PureMeshProtocol {
    fn from(p: MeshTransportProto) -> Self {
        match p {
            MeshTransportProto::Tcp => Self::Tcp,
            MeshTransportProto::Udp => Self::Udp,
        }
    }
}

/// Authenticated header sent immediately after TLS/mTLS handshake before any
/// East-West L4 payload bytes cross between worker nodes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MeshFlowEnvelope {
    pub version: u16,
    pub proto: MeshTransportProto,
    pub src_node_id: String,
    pub tenant_id: String,
    pub network_id: String,
    pub src_sandbox_id: String,
    pub src_name: String,
    pub src_ip: IpAddr,
    pub dst_sandbox_id: String,
    pub dst_name: String,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub target_generation: u64,
    pub target_fence_token: u64,
    pub timestamp_unix_ms: u64,
    pub mac_hex: String,
}

impl MeshFlowEnvelope {
    fn canonical_signing_bytes(&self) -> Vec<u8> {
        format!(
            "v={}\0proto={:?}\0node={}\0tenant={}\0net={}\0src_sb={}\0src_name={}\0src_ip={}\0dst_sb={}\0dst_name={}\0dst_ip={}\0port={}\0gen={}\0fence={}\0ts={}",
            self.version,
            self.proto,
            self.src_node_id,
            self.tenant_id,
            self.network_id,
            self.src_sandbox_id,
            self.src_name,
            self.src_ip,
            self.dst_sandbox_id,
            self.dst_name,
            self.dst_ip,
            self.dst_port,
            self.target_generation,
            self.target_fence_token,
            self.timestamp_unix_ms,
        )
        .into_bytes()
    }

    /// Computes and attaches the HMAC-SHA256 authentication tag over all routing fields.
    ///
    /// # Errors
    ///
    /// Returns [`MeshError::AuthFailed`] if HMAC computation fails.
    pub fn sign(&mut self, cluster_secret: &[u8]) -> Result<(), MeshError> {
        self.mac_hex = hmac_sha256_hex(cluster_secret, &self.canonical_signing_bytes())?;
        Ok(())
    }

    /// Verifies the HMAC-SHA256 tag in constant time (`openssl::memcmp::eq`).
    ///
    /// # Errors
    ///
    /// Returns [`MeshError::AuthFailed`] on version mismatch or invalid MAC.
    pub fn verify(&self, cluster_secret: &[u8]) -> Result<(), MeshError> {
        if self.version != MESH_ENVELOPE_VERSION {
            return Err(MeshError::AuthFailed(format!(
                "unsupported mesh envelope version {}",
                self.version
            )));
        }
        let expected = hmac_sha256_hex(cluster_secret, &self.canonical_signing_bytes())?;
        if !constant_time_hex_eq(&expected, &self.mac_hex) {
            return Err(MeshError::AuthFailed(
                "invalid mesh envelope HMAC-SHA256 tag".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Reply returned by the receiving node after cryptographic & FSM verification.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MeshFlowAck {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

async fn write_length_prefixed_json<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), MeshError> {
    let bytes = serde_json::to_vec(value).map_err(|e| MeshError::Protocol(e.to_string()))?;
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(MeshError::Protocol(format!(
            "mesh control frame size {} exceeds limit {MAX_ENVELOPE_BYTES}",
            bytes.len()
        )));
    }
    let len =
        u32::try_from(bytes.len()).map_err(|_| MeshError::Protocol("frame overflow".into()))?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_length_prefixed_json<R: AsyncRead + Unpin, T: for<'de> Deserialize<'de>>(
    reader: &mut R,
) -> Result<T, MeshError> {
    let mut hdr = [0_u8; 4];
    reader.read_exact(&mut hdr).await?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > MAX_ENVELOPE_BYTES {
        return Err(MeshError::Protocol(format!(
            "invalid mesh control frame size {len}"
        )));
    }
    let mut buf = vec![0_u8; len];
    reader.read_exact(&mut buf).await?;
    serde_json::from_slice(&buf).map_err(|e| MeshError::Protocol(e.to_string()))
}

// ---------------------------------------------------------------------------
// Immediate Flow Cancellation & Fence Drain Registry
// ---------------------------------------------------------------------------

struct SandboxFlowGate {
    cancelled: AtomicBool,
    cancel_tx: watch::Sender<bool>,
    active_flows: AtomicUsize,
    drained_notify: Notify,
}

impl SandboxFlowGate {
    fn new() -> Self {
        let (cancel_tx, _) = watch::channel(false);
        Self {
            cancelled: AtomicBool::new(false),
            cancel_tx,
            active_flows: AtomicUsize::new(0),
            drained_notify: Notify::new(),
        }
    }

    fn subscribe(&self) -> Option<watch::Receiver<bool>> {
        if self.cancelled.load(Ordering::Acquire) {
            return None;
        }
        self.active_flows.fetch_add(1, Ordering::AcqRel);
        if self.cancelled.load(Ordering::Acquire) {
            if self.active_flows.fetch_sub(1, Ordering::AcqRel) == 1 {
                self.drained_notify.notify_waiters();
            }
            return None;
        }
        Some(self.cancel_tx.subscribe())
    }

    fn release(&self) {
        if self.active_flows.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.drained_notify.notify_waiters();
        }
    }

    fn is_fenced(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    fn cancel_all(&self) {
        self.cancelled.store(true, Ordering::Release);
        let _ = self.cancel_tx.send(true);
    }

    async fn wait_drained(&self, max_wait: Duration) {
        let deadline = tokio::time::Instant::now() + max_wait;
        loop {
            if self.active_flows.load(Ordering::Acquire) == 0 {
                return;
            }
            let notified = self.drained_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.active_flows.load(Ordering::Acquire) == 0 {
                return;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return;
            }
            let _ = timeout(remaining, notified).await;
        }
    }
}

struct ActiveFlowGuard {
    gates: Vec<Arc<SandboxFlowGate>>,
}

impl Drop for ActiveFlowGuard {
    fn drop(&mut self) {
        for gate in &self.gates {
            gate.release();
        }
    }
}

async fn wait_for_cancel(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn wait_any_cancel(rxs: &mut [watch::Receiver<bool>]) {
    if rxs.is_empty() {
        std::future::pending::<()>().await;
    } else if rxs.len() == 1 {
        wait_for_cancel(&mut rxs[0]).await;
    } else {
        let (first, rest) = rxs.split_at_mut(1);
        tokio::select! {
            () = wait_for_cancel(&mut first[0]) => {}
            () = wait_for_cancel(&mut rest[0]) => {}
        }
    }
}

/// Bidirectional TCP stream connected over the private mesh (same-host zero-hop
/// or encrypted cross-host TLS/mTLS tunnel), automatically torn down when
/// either participating sandbox is fenced, paused, or destroyed.
#[derive(Debug)]
pub struct MeshTcpStream {
    inner: DuplexStream,
}

impl AsyncRead for MeshTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for MeshTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Coalesced Single-Flight Auto-Wake State (`InFlightFetchFsm`)
// ---------------------------------------------------------------------------

struct WakeSlot {
    done: AtomicBool,
    notify: Notify,
    result: RwLock<Option<Result<MeshEndpointTarget, String>>>,
}

impl WakeSlot {
    fn new() -> Self {
        Self {
            done: AtomicBool::new(false),
            notify: Notify::new(),
            result: RwLock::new(None),
        }
    }
}

struct WakeLeaderGuard<'a> {
    map: &'a ConcurrentHashMap<String, Arc<WakeSlot>>,
    sandbox_id: String,
    slot: Arc<WakeSlot>,
    phase: InFlightFetchPhase,
}

impl WakeLeaderGuard<'_> {
    fn settle(&mut self, outcome: Result<MeshEndpointTarget, String>) {
        if let Ok(mut guard) = self.slot.result.write() {
            *guard = Some(outcome);
        }
        let (next, _) = InFlightFetchFsm::transition(self.phase, InFlightFetchEvent::SetReady);
        self.phase = next;
    }
}

impl Drop for WakeLeaderGuard<'_> {
    fn drop(&mut self) {
        let (next, effect) =
            InFlightFetchFsm::transition(self.phase, InFlightFetchEvent::DropLeader);
        self.phase = next;
        if effect.is_some() {
            self.map.pin().remove(&self.sandbox_id);
            self.slot.done.store(true, Ordering::Release);
            self.slot.notify.notify_waiters();
        }
    }
}

// ---------------------------------------------------------------------------
// Host-Side `PrivateMeshNode` (Directory + Same-Host Fast Path + Cross-Host mTLS)
// ---------------------------------------------------------------------------

/// Configuration for [`PrivateMeshNode`].
#[derive(Clone)]
pub struct PrivateMeshNodeConfig {
    pub node_id: String,
    /// Socket address to bind the encrypted East-West host-to-host listener (e.g. `127.0.0.1:0`).
    pub listen_addr: SocketAddr,
    /// Shared cluster HMAC-SHA256 secret authenticating [`MeshFlowEnvelope`] headers.
    pub cluster_secret: Vec<u8>,
    /// Native `rustls` TLS/mTLS identity for encrypted cross-host mesh transport.
    pub tls_identity: MeshNodeTlsIdentity,
    /// Optional pluggable auto-wake callback for `Paused` internal TCP targets.
    pub auto_wake: Option<MeshAutoWakeCallback>,
    /// Maximum wait for auto-wake resume before failing the TCP handshake.
    pub auto_wake_timeout: Duration,
}

struct DirectorySnapshot {
    networks: HashMap<(String, String), MeshNetworkPolicy>,
    endpoints_by_net: HashMap<(String, String), Vec<MeshEndpointTarget>>,
    endpoints_by_ip: HashMap<IpAddr, Vec<MeshEndpointTarget>>,
}

impl DirectorySnapshot {
    fn empty() -> Self {
        Self {
            networks: HashMap::new(),
            endpoints_by_net: HashMap::new(),
            endpoints_by_ip: HashMap::new(),
        }
    }
}

/// Live telemetry counters for [`PrivateMeshNode`].
#[derive(Debug, Default)]
pub struct PrivateMeshMetrics {
    pub dns_queries_total: AtomicU64,
    pub dns_nxdomain_total: AtomicU64,
    pub same_host_tcp_flows: AtomicU64,
    pub cross_host_tcp_flows: AtomicU64,
    pub same_host_udp_datagrams: AtomicU64,
    pub cross_host_udp_datagrams: AtomicU64,
    pub denied_flows_total: AtomicU64,
    pub auto_wake_triggers: AtomicU64,
    pub auto_wake_coalesced: AtomicU64,
    pub fenced_teardowns: AtomicU64,
}

struct PrivateMeshInner {
    node_id: String,
    listen_addr: SocketAddr,
    cluster_secret: Vec<u8>,
    tls_client_config: Arc<ClientConfig>,
    tls_server_name: String,
    auto_wake: Option<MeshAutoWakeCallback>,
    auto_wake_timeout: Duration,
    directory: RwLock<DirectorySnapshot>,
    local_sandboxes: ConcurrentHashMap<String, Arc<LocalMeshSandbox>>,
    flow_gates: ConcurrentHashMap<String, Arc<SandboxFlowGate>>,
    in_flight_wakes: ConcurrentHashMap<String, Arc<WakeSlot>>,
    rr_counter: AtomicUsize,
    metrics: Arc<PrivateMeshMetrics>,
}

struct PrivateMeshShutdownGuard {
    shutdown_tx: watch::Sender<bool>,
}

impl Drop for PrivateMeshShutdownGuard {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Worker-node host-side East-West private mesh coordinator combining:
/// - Scoped routing directory synced from `mabox-control`
/// - Host-side split-horizon `*.internal` DNS resolver
/// - Zero-hop same-host TCP/UDP fast path
/// - Authenticated TLS/mTLS + HMAC cross-host encrypted TCP/UDP transport
/// - Single-flight coalesced auto-wake for `Paused` internal TCP targets
/// - Immediate flow teardown on sandbox `pause`/`destroy`/stale-generation fence
#[derive(Clone)]
pub struct PrivateMeshNode {
    inner: Arc<PrivateMeshInner>,
    shutdown_guard: Arc<PrivateMeshShutdownGuard>,
}

impl PrivateMeshNode {
    /// Starts a [`PrivateMeshNode`] and binds its encrypted TLS/mTLS cross-host
    /// listener on `config.listen_addr`.
    ///
    /// # Errors
    ///
    /// Returns [`MeshError`] if `cluster_secret` is empty or the listener fails to bind.
    pub async fn start(config: PrivateMeshNodeConfig) -> Result<Self, MeshError> {
        if config.cluster_secret.is_empty() {
            return Err(MeshError::AuthFailed(
                "private mesh cluster_secret must not be empty".to_owned(),
            ));
        }
        let listener = TcpListener::bind(config.listen_addr).await?;
        let bound_addr = listener.local_addr()?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let acceptor = TlsAcceptor::from(Arc::clone(&config.tls_identity.server_config));

        let inner = Arc::new(PrivateMeshInner {
            node_id: config.node_id,
            listen_addr: bound_addr,
            cluster_secret: config.cluster_secret,
            tls_client_config: Arc::clone(&config.tls_identity.client_config),
            tls_server_name: config.tls_identity.tls_server_name,
            auto_wake: config.auto_wake,
            auto_wake_timeout: if config.auto_wake_timeout.is_zero() {
                DEFAULT_MESH_AUTO_WAKE_TIMEOUT
            } else {
                config.auto_wake_timeout
            },
            directory: RwLock::new(DirectorySnapshot::empty()),
            local_sandboxes: ConcurrentHashMap::new(),
            flow_gates: ConcurrentHashMap::new(),
            in_flight_wakes: ConcurrentHashMap::new(),
            rr_counter: AtomicUsize::new(0),
            metrics: Arc::new(PrivateMeshMetrics::default()),
        });
        let shutdown_guard = Arc::new(PrivateMeshShutdownGuard { shutdown_tx });

        let accept_inner = Arc::clone(&inner);
        tokio::spawn(async move {
            run_cross_host_accept_loop(accept_inner, listener, acceptor, shutdown_rx).await;
        });

        Ok(Self {
            inner,
            shutdown_guard,
        })
    }

    /// Returns this worker node's identifier.
    #[must_use]
    pub fn node_id(&self) -> &str {
        &self.inner.node_id
    }

    /// Returns the bound local socket address of the encrypted cross-host mesh listener.
    #[must_use]
    pub fn listen_addr(&self) -> SocketAddr {
        self.inner.listen_addr
    }

    /// Returns live mesh counters.
    #[must_use]
    pub fn metrics(&self) -> Arc<PrivateMeshMetrics> {
        Arc::clone(&self.inner.metrics)
    }

    /// Atomically replaces this node's scoped private network routing snapshot
    /// received from `mabox-control` heartbeat/poll responses.
    pub fn sync_networks(&self, syncs: Vec<MeshNetworkSync>) {
        let mut next = DirectorySnapshot::empty();
        for item in syncs {
            let key = (item.network.tenant.clone(), item.network.network_id.clone());
            next.networks.insert(key.clone(), item.network);
            for ep in &item.endpoints {
                next.endpoints_by_ip
                    .entry(IpAddr::V4(ep.ipv4))
                    .or_default()
                    .push(ep.clone());
                next.endpoints_by_ip
                    .entry(IpAddr::V6(ep.ipv6))
                    .or_default()
                    .push(ep.clone());
            }
            next.endpoints_by_net.insert(key, item.endpoints);
        }
        if let Ok(mut guard) = self.inner.directory.write() {
            *guard = next;
        }
    }

    /// Registers (or updates) a locally hosted sandbox in the host-side mesh
    /// registry, installing an active flow gate if `phase == Running` and
    /// immediately canceling any previous generation's active flows.
    pub fn register_local_sandbox(&self, sandbox: LocalMeshSandbox) {
        let id = sandbox.sandbox_id.clone();
        let new_gen = sandbox.generation;
        let is_running = sandbox.phase == PureMeshEndpointPhase::Running;
        let prev_gen = self
            .inner
            .local_sandboxes
            .pin()
            .get(&id)
            .map(|sb| sb.generation);
        self.inner
            .local_sandboxes
            .pin()
            .insert(id.clone(), Arc::new(sandbox));
        if is_running {
            let fg = self.inner.flow_gates.pin();
            let replace_gate =
                prev_gen.is_none_or(|g| g != new_gen) || fg.get(&id).is_none_or(|g| g.is_fenced());
            if replace_gate {
                if let Some(old) = fg.get(&id) {
                    old.cancel_all();
                }
                fg.insert(id, Arc::new(SandboxFlowGate::new()));
            }
        }
    }

    /// Looks up the locally hosted sandbox record by `sandbox_id`.
    #[must_use]
    pub fn get_local_sandbox(&self, sandbox_id: &str) -> Option<Arc<LocalMeshSandbox>> {
        self.inner.local_sandboxes.pin().get(sandbox_id).cloned()
    }

    /// Synchronously fences `sandbox_id` (updating its local phase and
    /// immediately signaling cancellation to all active TCP/UDP flows without
    /// waiting for drain). Safe to call from blocking lifecycle tasks.
    pub fn fence_sandbox_immediate(&self, sandbox_id: &str, next_phase: PureMeshEndpointPhase) {
        let updated = {
            let guard = self.inner.local_sandboxes.pin();
            guard.get(sandbox_id).map(|sb| {
                let mut copy = (**sb).clone();
                copy.phase = next_phase;
                Arc::new(copy)
            })
        };
        if let Some(sb) = updated {
            self.inner
                .local_sandboxes
                .pin()
                .insert(sandbox_id.to_owned(), sb);
        }
        if let Some(g) = self.inner.flow_gates.pin().get(sandbox_id).cloned() {
            g.cancel_all();
            self.inner
                .metrics
                .fenced_teardowns
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Synchronously fences and unregisters `sandbox_id` on `destroy`.
    pub fn teardown_sandbox_immediate(&self, sandbox_id: &str) {
        self.fence_sandbox_immediate(sandbox_id, PureMeshEndpointPhase::Stopped);
        self.inner.local_sandboxes.pin().remove(sandbox_id);
        self.inner.flow_gates.pin().remove(sandbox_id);
    }

    /// Immediately fences `sandbox_id` (e.g. on `pause` or stale-generation
    /// fence), rejects new East-West flows and DNS queries, severs all active
    /// same-host and cross-host TCP/UDP flows touching `sandbox_id`, and waits
    /// until drained (bounded by `FENCE_DRAIN_TIMEOUT`).
    pub async fn fence_sandbox(&self, sandbox_id: &str, next_phase: PureMeshEndpointPhase) {
        self.fence_sandbox_immediate(sandbox_id, next_phase);
        let gate = self.inner.flow_gates.pin().get(sandbox_id).cloned();
        if let Some(g) = gate {
            g.wait_drained(FENCE_DRAIN_TIMEOUT).await;
        }
    }

    /// Immediately tears down `sandbox_id` (on `destroy`), severing all active
    /// East-West flows within `FENCE_DRAIN_TIMEOUT` and removing local registration.
    pub async fn teardown_sandbox(&self, sandbox_id: &str) {
        self.fence_sandbox(sandbox_id, PureMeshEndpointPhase::Stopped)
            .await;
        self.inner.local_sandboxes.pin().remove(sandbox_id);
        self.inner.flow_gates.pin().remove(sandbox_id);
    }

    /// Stops the encrypted cross-host listener gracefully.
    pub fn shutdown(&self) {
        let _ = self.shutdown_guard.shutdown_tx.send(true);
    }

    /// Evaluates a split-horizon `*.internal` DNS query strictly scoped to
    /// `caller`'s `(tenant, network_id)`, delegating authorization to
    /// `mabox_core::fsm::mesh::evaluate_mesh_dns_query`.
    ///
    /// # Errors
    ///
    /// Returns [`MeshDenyReason`] (mapped to `NXDOMAIN` on the DNS wire) for
    /// unknown names, detached callers, fenced callers, cross-tenant, or
    /// cross-network queries.
    #[allow(clippy::too_many_lines)]
    pub fn resolve_internal_dns(
        &self,
        caller: &MeshCallerContext,
        qname: &str,
    ) -> Result<MeshDnsResolution, MeshDenyReason> {
        self.inner
            .metrics
            .dns_queries_total
            .fetch_add(1, Ordering::Relaxed);

        let Some((target_label, requested_network)) = parse_internal_dns_name(qname) else {
            self.inner
                .metrics
                .dns_nxdomain_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(MeshDenyReason::CrossNetworkDenied);
        };
        let Some(caller_net) = caller.network_id.as_deref().filter(|s| !s.is_empty()) else {
            self.inner
                .metrics
                .dns_nxdomain_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(MeshDenyReason::CallerNotAttached);
        };
        if let Some(req_net) = requested_network.as_deref()
            && req_net != caller_net
        {
            self.inner
                .metrics
                .dns_nxdomain_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(MeshDenyReason::CrossNetworkDenied);
        }

        let (matched, net_auto_wake) = {
            let Ok(dir) = self.inner.directory.read() else {
                return Err(MeshDenyReason::CallerFenced);
            };
            let key = (caller.tenant.clone(), caller_net.to_owned());
            let auto_wake = dir.networks.get(&key).is_some_and(|n| n.auto_wake_paused);
            let candidates: Vec<MeshEndpointTarget> =
                dir.endpoints_by_net.get(&key).map_or_default(|eps| {
                    eps.iter()
                        .filter(|ep| ep.dns_label.eq_ignore_ascii_case(&target_label))
                        .cloned()
                        .collect()
                });
            (candidates, auto_wake)
        };

        let mut allowed = Vec::new();
        let mut requires_wake = false;
        let mut last_deny = MeshDenyReason::TargetStopped;
        for ep in matched {
            let decision = evaluate_mesh_dns_query(&MeshDnsQueryContext {
                caller_tenant: &caller.tenant,
                caller_network_id: caller.network_id.as_deref(),
                caller_phase: caller.phase,
                requested_network_id: requested_network.as_deref(),
                target_tenant: &ep.tenant,
                target_network_id: &ep.network_id,
                target_phase: ep.phase,
                auto_wake_enabled: net_auto_wake && ep.auto_wake_enabled,
            });
            match decision {
                MeshDnsDecision::ResolveDirect => {
                    allowed.push(ep);
                }
                MeshDnsDecision::ResolveAutoWake => {
                    requires_wake = true;
                    allowed.push(ep);
                }
                MeshDnsDecision::NxDomain(reason) => {
                    last_deny = reason;
                }
            }
        }

        if allowed.is_empty() {
            self.inner
                .metrics
                .dns_nxdomain_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(last_deny);
        }

        // Round-robin rotation for multi-replica service VIPs/endpoints.
        if allowed.len() > 1 {
            let offset = self.inner.rr_counter.fetch_add(1, Ordering::Relaxed) % allowed.len();
            allowed.rotate_left(offset);
        }

        let mut ipv4s = Vec::new();
        let mut ipv6s = Vec::new();
        for ep in &allowed {
            if !ipv4s.contains(&ep.ipv4) {
                ipv4s.push(ep.ipv4);
            }
            if !ipv6s.contains(&ep.ipv6) {
                ipv6s.push(ep.ipv6);
            }
        }
        Ok(MeshDnsResolution {
            fqdn: format!("{target_label}.{caller_net}.{INTERNAL_DNS_SUFFIX}"),
            ipv4s,
            ipv6s,
            endpoints: allowed,
            requires_auto_wake: requires_wake,
        })
    }

    /// Opens an East-West private TCP stream from `caller` to `dst:dst_port`:
    /// - Evaluates pure FVDD isolation, anti-spoofing, IMDS/RFC1918 block,
    ///   stale-generation fence, and L4 intra-network rules.
    /// - If target is `Paused` and auto-wake is enabled, coalesces a single-flight
    ///   wake via [`MeshAutoWakeCallback`] and holds the TCP handshake until ready.
    /// - Uses the zero-hop same-host fast path when the target is local, or
    ///   the authenticated TLS/mTLS + HMAC cross-host transport when remote.
    ///
    /// # Errors
    ///
    /// Returns [`MeshError`] fail-closed on any policy, auth, fence, or I/O error.
    #[allow(clippy::too_many_lines)]
    pub async fn open_tcp_stream(
        &self,
        caller: &MeshCallerContext,
        dst: &MeshDialTarget,
        dst_port: u16,
    ) -> Result<MeshTcpStream, MeshError> {
        let (policy, mut target, dst_ip) =
            self.resolve_and_authorize_flow(caller, dst, PureMeshProtocol::Tcp, dst_port)?;

        let decision = self.evaluate_flow_policy(
            caller,
            &policy,
            &target,
            dst_ip,
            PureMeshProtocol::Tcp,
            dst_port,
        );
        match decision {
            MeshFlowDecision::AllowDirect => {}
            MeshFlowDecision::AllowAutoWake => {
                target = self.trigger_coalesced_auto_wake(&target).await?;
                // Re-verify post-wake endpoint against pure FSM invariants.
                let post_ip = match dst_ip {
                    IpAddr::V4(_) => IpAddr::V4(target.ipv4),
                    IpAddr::V6(_) => IpAddr::V6(target.ipv6),
                };
                match self.evaluate_flow_policy(
                    caller,
                    &policy,
                    &target,
                    post_ip,
                    PureMeshProtocol::Tcp,
                    dst_port,
                ) {
                    MeshFlowDecision::AllowDirect => {}
                    MeshFlowDecision::AllowAutoWake => {
                        return Err(MeshError::AutoWakeFailed(format!(
                            "target {} remained Paused after auto-wake",
                            target.sandbox_id
                        )));
                    }
                    MeshFlowDecision::Deny(reason) => {
                        self.inner
                            .metrics
                            .denied_flows_total
                            .fetch_add(1, Ordering::Relaxed);
                        return Err(MeshError::Denied(reason));
                    }
                }
            }
            MeshFlowDecision::Deny(reason) => {
                self.inner
                    .metrics
                    .denied_flows_total
                    .fetch_add(1, Ordering::Relaxed);
                return Err(MeshError::Denied(reason));
            }
        }

        // Same-host zero-hop fast path when destination sandbox lives on this worker node.
        if let Some(local_dst) = self.get_local_sandbox(&target.sandbox_id) {
            return self.open_same_host_tcp(caller, &local_dst, dst_port).await;
        }

        // Cross-host encrypted TLS/mTLS + HMAC transport.
        let remote_addr = target.target_node_addr.clone().ok_or_else(|| {
            MeshError::NotFound(format!(
                "target sandbox {} has no advertised mesh node address",
                target.sandbox_id
            ))
        })?;
        self.open_cross_host_tcp(caller, &target, dst_ip, dst_port, &remote_addr)
            .await
    }

    /// Sends one East-West private UDP datagram from `caller` to `dst:dst_port`
    /// and awaits one response datagram (bounded by `reply_timeout`), supporting
    /// both same-host zero-hop and encrypted cross-host TLS/mTLS transport.
    ///
    /// # Errors
    ///
    /// Returns [`MeshError`] fail-closed on policy denial, auth failure, fence
    /// teardown, or timeout.
    pub async fn exchange_udp_datagram(
        &self,
        caller: &MeshCallerContext,
        dst: &MeshDialTarget,
        dst_port: u16,
        payload: &[u8],
        reply_timeout: Duration,
    ) -> Result<Vec<u8>, MeshError> {
        if payload.len() > MAX_UDP_DATAGRAM_BYTES {
            return Err(MeshError::Protocol(
                "UDP payload exceeds max datagram size".into(),
            ));
        }
        let (policy, target, dst_ip) =
            self.resolve_and_authorize_flow(caller, dst, PureMeshProtocol::Udp, dst_port)?;
        match self.evaluate_flow_policy(
            caller,
            &policy,
            &target,
            dst_ip,
            PureMeshProtocol::Udp,
            dst_port,
        ) {
            MeshFlowDecision::AllowDirect => {}
            MeshFlowDecision::AllowAutoWake => {
                // Pure FSM denies UDP auto-wake; defense-in-depth fail closed.
                return Err(MeshError::Denied(MeshDenyReason::TargetPaused));
            }
            MeshFlowDecision::Deny(reason) => {
                self.inner
                    .metrics
                    .denied_flows_total
                    .fetch_add(1, Ordering::Relaxed);
                return Err(MeshError::Denied(reason));
            }
        }

        // Same-host zero-hop UDP fast path.
        if let Some(local_dst) = self.get_local_sandbox(&target.sandbox_id) {
            return self
                .exchange_same_host_udp(caller, &local_dst, dst_port, payload, reply_timeout)
                .await;
        }

        // Cross-host encrypted UDP relay over TLS/mTLS + HMAC.
        let remote_addr = target.target_node_addr.clone().ok_or_else(|| {
            MeshError::NotFound(format!(
                "target sandbox {} has no advertised mesh node address",
                target.sandbox_id
            ))
        })?;
        self.exchange_cross_host_udp(
            caller,
            &target,
            dst_ip,
            dst_port,
            &remote_addr,
            payload,
            reply_timeout,
        )
        .await
    }

    fn resolve_and_authorize_flow(
        &self,
        caller: &MeshCallerContext,
        dst: &MeshDialTarget,
        _proto: PureMeshProtocol,
        _dst_port: u16,
    ) -> Result<(MeshNetworkPolicy, MeshEndpointTarget, IpAddr), MeshError> {
        if caller.network_id.as_deref().is_none_or(str::is_empty) {
            self.inner
                .metrics
                .denied_flows_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(MeshError::Denied(MeshDenyReason::CallerNotAttached));
        }
        if caller.phase != PureMeshEndpointPhase::Running {
            self.inner
                .metrics
                .denied_flows_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(MeshError::Denied(MeshDenyReason::CallerFenced));
        }
        if caller.packet_src_ip != caller.expected_src_ip {
            self.inner
                .metrics
                .denied_flows_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(MeshError::Denied(MeshDenyReason::SourceSpoofed));
        }

        let caller_net = caller.network_id.as_deref().unwrap_or_default();
        let net_policy = {
            let dir = self
                .inner
                .directory
                .read()
                .map_err(|_| MeshError::Protocol("directory lock poisoned".into()))?;
            dir.networks
                .get(&(caller.tenant.clone(), caller_net.to_owned()))
                .cloned()
        }
        .ok_or(MeshError::Denied(MeshDenyReason::CallerNotAttached))?;

        match dst {
            MeshDialTarget::InternalHost(host) => {
                let resolved = self
                    .resolve_internal_dns(caller, host)
                    .map_err(MeshError::Denied)?;
                let ep =
                    resolved.endpoints.into_iter().next().ok_or_else(|| {
                        MeshError::NotFound(format!("no live endpoints for {host}"))
                    })?;
                let dst_ip = IpAddr::V4(ep.ipv4);
                Ok((net_policy, ep, dst_ip))
            }
            MeshDialTarget::Ip(ip) => {
                if is_mesh_blocked_host_or_metadata_ip(ip_to_pure(*ip)) {
                    self.inner
                        .metrics
                        .denied_flows_total
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(MeshError::Denied(MeshDenyReason::HostOrMetadataBlocked));
                }
                let candidates = {
                    let dir = self
                        .inner
                        .directory
                        .read()
                        .map_err(|_| MeshError::Protocol("directory lock poisoned".into()))?;
                    dir.endpoints_by_ip.get(ip).cloned().unwrap_or_default()
                };
                if candidates.is_empty() {
                    self.inner
                        .metrics
                        .denied_flows_total
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(MeshError::Denied(MeshDenyReason::InvalidDestinationPrefix));
                }
                let idx = if candidates.len() > 1 {
                    self.inner.rr_counter.fetch_add(1, Ordering::Relaxed) % candidates.len()
                } else {
                    0
                };
                Ok((net_policy, candidates[idx].clone(), *ip))
            }
        }
    }

    fn evaluate_flow_policy(
        &self,
        caller: &MeshCallerContext,
        policy: &MeshNetworkPolicy,
        target: &MeshEndpointTarget,
        dst_ip: IpAddr,
        protocol: PureMeshProtocol,
        dst_port: u16,
    ) -> MeshFlowDecision {
        let Some((prefix_ip, prefix_len)) = policy.prefix_for_ip(dst_ip) else {
            return MeshFlowDecision::Deny(MeshDenyReason::InvalidDestinationPrefix);
        };
        // If target is hosted locally, enforce against ground-truth local generation & phase.
        let (live_gen, live_phase) = self
            .get_local_sandbox(&target.sandbox_id)
            .map_or((target.generation, target.phase), |local| {
                (local.generation, local.phase)
            });
        evaluate_mesh_flow(&MeshFlowRequest {
            caller_tenant: &caller.tenant,
            caller_network_id: caller.network_id.as_deref(),
            caller_phase: caller.phase,
            caller_name: &caller.dns_label,
            packet_src_ip: ip_to_pure(caller.packet_src_ip),
            expected_src_ip: ip_to_pure(caller.expected_src_ip),
            dst_ip: ip_to_pure(dst_ip),
            caller_network_prefix: prefix_ip,
            caller_network_prefix_len: prefix_len,
            target_tenant: &target.tenant,
            target_network_id: &target.network_id,
            target_name: &target.dns_label,
            target_phase: live_phase,
            claimed_target_generation: target.generation,
            live_target_generation: live_gen,
            protocol,
            dst_port,
            default_policy: policy.default_policy,
            intra_rules: &policy.intra_rules,
            auto_wake_enabled: policy.auto_wake_paused && target.auto_wake_enabled,
        })
    }

    async fn trigger_coalesced_auto_wake(
        &self,
        target: &MeshEndpointTarget,
    ) -> Result<MeshEndpointTarget, MeshError> {
        let Some(callback) = self.inner.auto_wake.clone() else {
            return Err(MeshError::AutoWakeFailed(
                "auto-wake callback is not configured on this node".to_owned(),
            ));
        };
        let sb_id = target.sandbox_id.clone();
        let new_slot = Arc::new(WakeSlot::new());
        let leader_or_follower = {
            let guard = self.inner.in_flight_wakes.pin();
            match guard.try_insert(sb_id.clone(), Arc::clone(&new_slot)) {
                Ok(_) => Ok(new_slot),
                Err(occupied) => Err(Arc::clone(occupied.current)),
            }
        };

        match leader_or_follower {
            Ok(slot) => {
                self.inner
                    .metrics
                    .auto_wake_triggers
                    .fetch_add(1, Ordering::Relaxed);
                let mut leader_guard = WakeLeaderGuard {
                    map: &self.inner.in_flight_wakes,
                    sandbox_id: sb_id,
                    slot,
                    phase: InFlightFetchPhase::Pending,
                };
                let req = MeshAutoWakeRequest {
                    tenant: target.tenant.clone(),
                    network_id: target.network_id.clone(),
                    target_sandbox_id: target.sandbox_id.clone(),
                    target_dns_label: target.dns_label.clone(),
                    service_id: target.service_id.clone(),
                };
                let res = match timeout(self.inner.auto_wake_timeout, callback(req)).await {
                    Ok(inner) => inner,
                    Err(_) => Err(format!(
                        "timed out waiting for internal target {} to resume",
                        target.sandbox_id
                    )),
                };
                if let Ok(ref woken) = res {
                    self.update_directory_endpoint(woken);
                }
                leader_guard.settle(res.clone());
                res.map_err(MeshError::AutoWakeFailed)
            }
            Err(existing) => {
                self.inner
                    .metrics
                    .auto_wake_coalesced
                    .fetch_add(1, Ordering::Relaxed);
                let notified = existing.notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if !existing.done.load(Ordering::Acquire) {
                    let _ = timeout(self.inner.auto_wake_timeout, notified).await;
                }
                let outcome = existing
                    .result
                    .read()
                    .ok()
                    .and_then(|g| g.clone())
                    .unwrap_or_else(|| Err("auto-wake leader aborted before settling".to_owned()));
                outcome.map_err(MeshError::AutoWakeFailed)
            }
        }
    }

    fn update_directory_endpoint(&self, woken: &MeshEndpointTarget) {
        let Ok(mut dir) = self.inner.directory.write() else {
            return;
        };
        let key = (woken.tenant.clone(), woken.network_id.clone());
        if let Some(list) = dir.endpoints_by_net.get_mut(&key) {
            for ep in list.iter_mut() {
                if ep.sandbox_id == woken.sandbox_id {
                    ep.phase = woken.phase;
                    ep.generation = woken.generation;
                    ep.fence_token = woken.fence_token;
                    ep.target_node_id.clone_from(&woken.target_node_id);
                    ep.target_node_addr.clone_from(&woken.target_node_addr);
                    ep.ipv4 = woken.ipv4;
                    ep.ipv6 = woken.ipv6;
                }
            }
        }
        for list in dir.endpoints_by_ip.values_mut() {
            for ep in list.iter_mut() {
                if ep.tenant == woken.tenant
                    && ep.network_id == woken.network_id
                    && ep.sandbox_id == woken.sandbox_id
                {
                    ep.phase = woken.phase;
                    ep.generation = woken.generation;
                    ep.fence_token = woken.fence_token;
                    ep.target_node_id.clone_from(&woken.target_node_id);
                    ep.target_node_addr.clone_from(&woken.target_node_addr);
                    ep.ipv4 = woken.ipv4;
                    ep.ipv6 = woken.ipv6;
                }
            }
        }
    }

    fn acquire_flow_gates(
        &self,
        sandbox_ids: &[&str],
    ) -> Result<(ActiveFlowGuard, Vec<watch::Receiver<bool>>), MeshError> {
        let mut acquired: Vec<Arc<SandboxFlowGate>> = Vec::with_capacity(sandbox_ids.len());
        let mut rxs = Vec::with_capacity(sandbox_ids.len());
        let guard = self.inner.flow_gates.pin();
        for &sb_id in sandbox_ids {
            let gate = if let Some(g) = guard.get(sb_id) {
                Arc::clone(g)
            } else {
                let fresh = Arc::new(SandboxFlowGate::new());
                let _ = guard.try_insert(sb_id.to_owned(), Arc::clone(&fresh));
                guard.get(sb_id).map_or(fresh, Arc::clone)
            };
            let Some(rx) = gate.subscribe() else {
                for g in acquired {
                    g.release();
                }
                return Err(MeshError::Denied(MeshDenyReason::TargetFenced));
            };
            acquired.push(gate);
            rxs.push(rx);
        }
        Ok((ActiveFlowGuard { gates: acquired }, rxs))
    }

    async fn open_same_host_tcp(
        &self,
        caller: &MeshCallerContext,
        local_dst: &LocalMeshSandbox,
        dst_port: u16,
    ) -> Result<MeshTcpStream, MeshError> {
        let (flow_guard, mut cancel_rxs) =
            self.acquire_flow_gates(&[&caller.sandbox_id, &local_dst.sandbox_id])?;
        let mut backend_stream = connect_local_mesh_tcp(&local_dst.backend, dst_port).await?;
        self.inner
            .metrics
            .same_host_tcp_flows
            .fetch_add(1, Ordering::Relaxed);

        let (client_side, mut relay_side) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let _guard = flow_guard;
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut relay_side, &mut backend_stream) => {}
                () = wait_any_cancel(&mut cancel_rxs) => {
                    let _ = relay_side.shutdown().await;
                    let _ = backend_stream.shutdown().await;
                }
            }
        });
        Ok(MeshTcpStream { inner: client_side })
    }

    async fn exchange_same_host_udp(
        &self,
        caller: &MeshCallerContext,
        local_dst: &LocalMeshSandbox,
        dst_port: u16,
        payload: &[u8],
        reply_timeout: Duration,
    ) -> Result<Vec<u8>, MeshError> {
        let (_flow_guard, mut cancel_rxs) =
            self.acquire_flow_gates(&[&caller.sandbox_id, &local_dst.sandbox_id])?;
        let target_addr = resolve_local_mesh_udp(&local_dst.backend, dst_port)?;
        let bind_ip: IpAddr = if target_addr.is_ipv6() {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        let sock = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?;
        sock.connect(target_addr).await?;
        sock.send(payload).await?;
        self.inner
            .metrics
            .same_host_udp_datagrams
            .fetch_add(1, Ordering::Relaxed);

        let mut buf = vec![0_u8; MAX_UDP_DATAGRAM_BYTES];
        tokio::select! {
            res = timeout(reply_timeout, sock.recv(&mut buf)) => {
                let n = res
                    .map_err(|_| MeshError::Io(io::Error::new(io::ErrorKind::TimedOut, "UDP reply timeout")))??;
                buf.truncate(n);
                Ok(buf)
            }
            () = wait_any_cancel(&mut cancel_rxs) => {
                Err(MeshError::Denied(MeshDenyReason::TargetFenced))
            }
        }
    }

    async fn open_cross_host_tcp(
        &self,
        caller: &MeshCallerContext,
        target: &MeshEndpointTarget,
        dst_ip: IpAddr,
        dst_port: u16,
        remote_addr: &str,
    ) -> Result<MeshTcpStream, MeshError> {
        let (flow_guard, mut cancel_rxs) = self.acquire_flow_gates(&[&caller.sandbox_id])?;
        let mut tls_stream = self
            .dial_authenticated_remote(
                caller,
                target,
                dst_ip,
                dst_port,
                MeshTransportProto::Tcp,
                remote_addr,
            )
            .await?;
        self.inner
            .metrics
            .cross_host_tcp_flows
            .fetch_add(1, Ordering::Relaxed);

        let (client_side, mut relay_side) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let _guard = flow_guard;
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut relay_side, &mut tls_stream) => {}
                () = wait_any_cancel(&mut cancel_rxs) => {
                    let _ = relay_side.shutdown().await;
                    let _ = tls_stream.shutdown().await;
                }
            }
        });
        Ok(MeshTcpStream { inner: client_side })
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange_cross_host_udp(
        &self,
        caller: &MeshCallerContext,
        target: &MeshEndpointTarget,
        dst_ip: IpAddr,
        dst_port: u16,
        remote_addr: &str,
        payload: &[u8],
        reply_timeout: Duration,
    ) -> Result<Vec<u8>, MeshError> {
        let (_flow_guard, mut cancel_rxs) = self.acquire_flow_gates(&[&caller.sandbox_id])?;
        let mut tls_stream = self
            .dial_authenticated_remote(
                caller,
                target,
                dst_ip,
                dst_port,
                MeshTransportProto::Udp,
                remote_addr,
            )
            .await?;
        let len_u16 = u16::try_from(payload.len())
            .map_err(|_| MeshError::Protocol("UDP payload exceeds u16::MAX".into()))?;
        tls_stream.write_all(&len_u16.to_be_bytes()).await?;
        tls_stream.write_all(payload).await?;
        tls_stream.flush().await?;
        self.inner
            .metrics
            .cross_host_udp_datagrams
            .fetch_add(1, Ordering::Relaxed);

        tokio::select! {
            res = timeout(reply_timeout, read_udp_frame(&mut tls_stream)) => {
                res.map_err(|_| MeshError::Io(io::Error::new(io::ErrorKind::TimedOut, "cross-host UDP reply timeout")))?
            }
            () = wait_any_cancel(&mut cancel_rxs) => {
                let _ = tls_stream.shutdown().await;
                Err(MeshError::Denied(MeshDenyReason::TargetFenced))
            }
        }
    }

    async fn dial_authenticated_remote(
        &self,
        caller: &MeshCallerContext,
        target: &MeshEndpointTarget,
        dst_ip: IpAddr,
        dst_port: u16,
        proto: MeshTransportProto,
        remote_addr: &str,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, MeshError> {
        let tcp = timeout(
            DEFAULT_MESH_HANDSHAKE_TIMEOUT,
            TcpStream::connect(remote_addr),
        )
        .await
        .map_err(|_| {
            MeshError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "mesh connect timeout",
            ))
        })??;
        let _ = tcp.set_nodelay(true);
        let server_name = ServerName::try_from(self.inner.tls_server_name.clone())
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        let connector = TlsConnector::from(Arc::clone(&self.inner.tls_client_config));
        let mut tls = timeout(
            DEFAULT_MESH_HANDSHAKE_TIMEOUT,
            connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| MeshError::Tls("TLS handshake timed out".into()))?
        .map_err(|e| MeshError::Tls(e.to_string()))?;

        let mut env = MeshFlowEnvelope {
            version: MESH_ENVELOPE_VERSION,
            proto,
            src_node_id: self.inner.node_id.clone(),
            tenant_id: caller.tenant.clone(),
            network_id: caller.network_id.clone().unwrap_or_default(),
            src_sandbox_id: caller.sandbox_id.clone(),
            src_name: caller.dns_label.clone(),
            src_ip: caller.packet_src_ip,
            dst_sandbox_id: target.sandbox_id.clone(),
            dst_name: target.dns_label.clone(),
            dst_ip,
            dst_port,
            target_generation: target.generation,
            target_fence_token: target.fence_token,
            timestamp_unix_ms: unix_now_ms(),
            mac_hex: String::new(),
        };
        env.sign(&self.inner.cluster_secret)?;
        write_length_prefixed_json(&mut tls, &env).await?;

        let ack: MeshFlowAck = timeout(
            DEFAULT_MESH_HANDSHAKE_TIMEOUT,
            read_length_prefixed_json(&mut tls),
        )
        .await
        .map_err(|_| MeshError::Protocol("mesh ack timeout".into()))??;
        if !ack.ok {
            return Err(MeshError::AuthFailed(
                ack.error
                    .unwrap_or_else(|| "remote node rejected mesh flow".into()),
            ));
        }
        Ok(tls)
    }

    /// Sends a raw crafted [`MeshFlowEnvelope`] over TLS/mTLS directly to a
    /// remote node's encrypted mesh listener (used by security/red-team tests
    /// to verify cryptographic rejection of tampered tenant/network/generation/MAC).
    ///
    /// # Errors
    ///
    /// Returns [`MeshError`] when the TLS connection or remote verification rejects the envelope.
    pub async fn send_raw_envelope_for_verification(
        &self,
        remote_addr: &str,
        envelope: &MeshFlowEnvelope,
    ) -> Result<MeshFlowAck, MeshError> {
        let tcp = TcpStream::connect(remote_addr).await?;
        let server_name = ServerName::try_from(self.inner.tls_server_name.clone())
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        let connector = TlsConnector::from(Arc::clone(&self.inner.tls_client_config));
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| MeshError::Tls(e.to_string()))?;
        write_length_prefixed_json(&mut tls, envelope).await?;
        read_length_prefixed_json(&mut tls).await
    }

    /// Spawns a host-side split-horizon UDP DNS responder bound to `bind_addr`
    /// serving `*.internal` queries strictly for `caller` (and optionally
    /// forwarding non-`.internal` queries to `upstream_dns`).
    ///
    /// # Errors
    ///
    /// Returns [`MeshError::Io`] if binding the UDP socket fails.
    pub async fn spawn_split_horizon_dns(
        &self,
        bind_addr: SocketAddr,
        caller: MeshCallerContext,
        upstream_dns: Option<SocketAddr>,
    ) -> Result<SplitHorizonDnsHandle, MeshError> {
        let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
        let local_addr = socket.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let node = self.clone();
        let sock_task = Arc::clone(&socket);
        tokio::spawn(async move {
            let mut buf = vec![0_u8; 4096];
            loop {
                tokio::select! {
                    () = wait_for_cancel(&mut shutdown_rx) => break,
                    recv = sock_task.recv_from(&mut buf) => {
                        let Ok((len, peer)) = recv else { break };
                        let query = buf[..len].to_vec();
                        let reply = handle_dns_udp_packet(&node, &caller, &query, upstream_dns).await;
                        if let Some(resp) = reply {
                            let _ = sock_task.send_to(&resp, peer).await;
                        }
                    }
                }
            }
        });
        Ok(SplitHorizonDnsHandle {
            local_addr,
            shutdown_tx,
        })
    }

    /// Spawns a host-side Unix-domain socket relay bridging an air-gapped guest
    /// microVM's `HOST_MESH_VSOCK_PORT` (`1030`) directly into this
    /// [`PrivateMeshNode`].
    ///
    /// Speaks a minimal line-framed text protocol on each vsock stream:
    /// - `DIAL <host> <port>\n` -> replies `OK\n` and splices raw TCP traffic
    ///   through [`Self::open_tcp_stream`] (enforcing L4 policy and triggering
    ///   coalesced `auto-wake` if the peer is paused), or `ERR <reason>\n`.
    /// - `RESOLVE <host>\n` -> replies `OK <ipv4> <ipv6>\n` via
    ///   [`Self::resolve_internal_dns`], or `ERR <reason>\n`.
    ///
    /// # Errors
    ///
    /// Returns [`MeshError::Io`] if binding the Unix domain socket fails.
    #[cfg(unix)]
    pub fn spawn_vsock_relay_unix(
        &self,
        uds_path: impl AsRef<std::path::Path>,
        caller: MeshCallerContext,
    ) -> Result<MeshVsockRelayHandle, MeshError> {
        let path = uds_path.as_ref().to_path_buf();
        if path.exists() {
            let _ = std::fs::remove_file(&path);
        }
        let listener = tokio::net::UnixListener::bind(&path)?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let node = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = wait_for_cancel(&mut shutdown_rx) => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        let n = node.clone();
                        let c = caller.clone();
                        tokio::spawn(async move {
                            handle_vsock_mesh_stream(n, c, stream).await;
                        });
                    }
                }
            }
        });
        Ok(MeshVsockRelayHandle {
            uds_path: path,
            shutdown_tx,
        })
    }
}

#[cfg(unix)]
async fn handle_vsock_mesh_stream(
    node: PrivateMeshNode,
    caller: MeshCallerContext,
    mut stream: tokio::net::UnixStream,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut line_buf = Vec::with_capacity(128);
    let mut byte = [0_u8; 1];
    loop {
        match stream.read(&mut byte).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                line_buf.push(byte[0]);
                if line_buf.len() > 512 {
                    let _ = stream.write_all(b"ERR request line too long\n").await;
                    return;
                }
            }
        }
    }
    let line = String::from_utf8_lossy(&line_buf).trim().to_owned();
    let parts: Vec<&str> = line.split_whitespace().collect();
    match parts.as_slice() {
        ["DIAL", host, port_raw] => {
            let Ok(port) = port_raw.parse::<u16>() else {
                let _ = stream.write_all(b"ERR invalid port\n").await;
                return;
            };
            let dst = if let Ok(ip) = host.parse::<IpAddr>() {
                MeshDialTarget::Ip(ip)
            } else {
                let fqdn = normalize_mesh_qname(host);
                MeshDialTarget::InternalHost(fqdn)
            };
            match node.open_tcp_stream(&caller, &dst, port).await {
                Ok(mut upstream) => {
                    if stream.write_all(b"OK\n").await.is_err() {
                        return;
                    }
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                }
                Err(err) => {
                    let msg = format!("ERR {err}\n");
                    let _ = stream.write_all(msg.as_bytes()).await;
                }
            }
        }
        ["RESOLVE", host] => {
            let fqdn = normalize_mesh_qname(host);
            match node.resolve_internal_dns(&caller, &fqdn) {
                Ok(res) => {
                    let v4 = res
                        .ipv4s
                        .first()
                        .map_or_else(|| "-".to_owned(), ToString::to_string);
                    let v6 = res
                        .ipv6s
                        .first()
                        .map_or_else(|| "-".to_owned(), ToString::to_string);
                    let msg = format!("OK {v4} {v6}\n");
                    let _ = stream.write_all(msg.as_bytes()).await;
                }
                Err(err) => {
                    let msg = format!("ERR {err:?}\n");
                    let _ = stream.write_all(msg.as_bytes()).await;
                }
            }
        }
        _ => {
            let _ = stream
                .write_all(b"ERR expected 'DIAL <host> <port>' or 'RESOLVE <host>'\n")
                .await;
        }
    }
}

#[cfg(unix)]
fn normalize_mesh_qname(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed
        .rsplit_once('.')
        .is_some_and(|(_, tld)| tld.eq_ignore_ascii_case(INTERNAL_DNS_SUFFIX))
    {
        trimmed.to_owned()
    } else {
        format!("{trimmed}.{INTERNAL_DNS_SUFFIX}")
    }
}

/// Handle for a running host-side Unix-socket `vsock` `PrivateMesh` relay.
#[cfg(unix)]
pub struct MeshVsockRelayHandle {
    uds_path: std::path::PathBuf,
    shutdown_tx: watch::Sender<bool>,
}

#[cfg(unix)]
impl MeshVsockRelayHandle {
    /// Path to the host Unix socket bound for `HOST_MESH_VSOCK_PORT` (`1030`).
    #[must_use]
    pub fn uds_path(&self) -> &std::path::Path {
        &self.uds_path
    }

    /// Stops the relay task and unlinks the Unix domain socket.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let _ = std::fs::remove_file(&self.uds_path);
    }
}

#[cfg(unix)]
impl Drop for MeshVsockRelayHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Handle for a running host-side split-horizon UDP DNS responder.
pub struct SplitHorizonDnsHandle {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
}

impl SplitHorizonDnsHandle {
    /// Bound UDP socket address of the host-side DNS responder.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stops the DNS responder task cleanly.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for SplitHorizonDnsHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn read_udp_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, MeshError> {
    let mut hdr = [0_u8; 2];
    reader.read_exact(&mut hdr).await?;
    let len = usize::from(u16::from_be_bytes(hdr));
    if len > MAX_UDP_DATAGRAM_BYTES {
        return Err(MeshError::Protocol("UDP frame exceeds max size".into()));
    }
    let mut buf = vec![0_u8; len];
    if len > 0 {
        reader.read_exact(&mut buf).await?;
    }
    Ok(buf)
}

async fn connect_local_mesh_tcp(
    backend: &LocalMeshBackend,
    dst_port: u16,
) -> Result<Box<dyn AsyncMeshStream>, MeshError> {
    match backend {
        LocalMeshBackend::IngressTarget { target, .. } => {
            let stream = connect_local_ingress_target(target, dst_port)
                .await
                .map_err(|e| MeshError::Io(io::Error::other(e.clone())))?;
            Ok(Box::new(stream))
        }
        LocalMeshBackend::LocalPorts { tcp_ports, .. } => {
            let addr = tcp_ports.get(&dst_port).copied().ok_or_else(|| {
                MeshError::NotFound(format!(
                    "no local TCP listener registered for port {dst_port}"
                ))
            })?;
            let stream = TcpStream::connect(addr).await?;
            let _ = stream.set_nodelay(true);
            Ok(Box::new(stream))
        }
    }
}

fn resolve_local_mesh_udp(
    backend: &LocalMeshBackend,
    dst_port: u16,
) -> Result<SocketAddr, MeshError> {
    let map = match backend {
        LocalMeshBackend::IngressTarget { udp_ports, .. }
        | LocalMeshBackend::LocalPorts { udp_ports, .. } => udp_ports,
    };
    map.get(&dst_port).copied().ok_or_else(|| {
        MeshError::NotFound(format!(
            "no local UDP listener registered for port {dst_port}"
        ))
    })
}

trait AsyncMeshStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncMeshStream for T {}

// ---------------------------------------------------------------------------
// Cross-Host Receiving Node Verification & Relay Loop
// ---------------------------------------------------------------------------

async fn run_cross_host_accept_loop(
    inner: Arc<PrivateMeshInner>,
    listener: TcpListener,
    acceptor: TlsAcceptor,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            () = wait_for_cancel(&mut shutdown_rx) => break,
            accepted = listener.accept() => {
                let Ok((tcp, _peer)) = accepted else { break };
                let _ = tcp.set_nodelay(true);
                let inner_conn = Arc::clone(&inner);
                let acceptor_conn = acceptor.clone();
                tokio::spawn(async move {
                    let _ = handle_incoming_cross_host_conn(inner_conn, acceptor_conn, tcp).await;
                });
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_incoming_cross_host_conn(
    inner: Arc<PrivateMeshInner>,
    acceptor: TlsAcceptor,
    tcp: TcpStream,
) -> Result<(), MeshError> {
    let mut tls = timeout(DEFAULT_MESH_HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
        .await
        .map_err(|_| MeshError::Tls("inbound TLS handshake timed out".into()))?
        .map_err(|e| MeshError::Tls(e.to_string()))?;

    let env: MeshFlowEnvelope = timeout(
        DEFAULT_MESH_HANDSHAKE_TIMEOUT,
        read_length_prefixed_json(&mut tls),
    )
    .await
    .map_err(|_| MeshError::Protocol("inbound mesh envelope timeout".into()))??;

    // 1. Cryptographically verify HMAC-SHA256 tag over all routing/tenant/generation fields.
    if let Err(err) = env.verify(&inner.cluster_secret) {
        inner
            .metrics
            .denied_flows_total
            .fetch_add(1, Ordering::Relaxed);
        let _ = write_length_prefixed_json(
            &mut tls,
            &MeshFlowAck {
                ok: false,
                error: Some(err.to_string()),
            },
        )
        .await;
        return Err(err);
    }

    // 2. Verify destination sandbox exists locally and check ground-truth tenant,
    //    network_id, generation fence, IMDS/RFC1918 block, and L4 policy via pure FSM!
    let Some(local_dst) = inner
        .local_sandboxes
        .pin()
        .get(&env.dst_sandbox_id)
        .cloned()
    else {
        inner
            .metrics
            .denied_flows_total
            .fetch_add(1, Ordering::Relaxed);
        let _ = write_length_prefixed_json(
            &mut tls,
            &MeshFlowAck {
                ok: false,
                error: Some(format!(
                    "destination sandbox {} not hosted here",
                    env.dst_sandbox_id
                )),
            },
        )
        .await;
        return Err(MeshError::NotFound(env.dst_sandbox_id));
    };

    let policy_opt = inner.directory.read().ok().and_then(|dir| {
        dir.networks
            .get(&(local_dst.tenant.clone(), local_dst.network_id.clone()))
            .cloned()
    });
    let (prefix_ip, prefix_len, default_policy, intra_rules, auto_wake_enabled) =
        if let Some(p) = policy_opt {
            let Some((pip, plen)) = p.prefix_for_ip(env.dst_ip) else {
                inner
                    .metrics
                    .denied_flows_total
                    .fetch_add(1, Ordering::Relaxed);
                let _ = write_length_prefixed_json(
                    &mut tls,
                    &MeshFlowAck {
                        ok: false,
                        error: Some("invalid destination network prefix".into()),
                    },
                )
                .await;
                return Err(MeshError::Denied(MeshDenyReason::InvalidDestinationPrefix));
            };
            (
                pip,
                plen,
                p.default_policy,
                p.intra_rules,
                p.auto_wake_paused,
            )
        } else {
            // Even before a directory refresh, still strictly verify prefix from dst IP class + tenant/net/gen.
            let default_prefix = match env.dst_ip {
                IpAddr::V4(_) => (PureMeshIp::V4([100, 64, 0, 0]), 10),
                IpAddr::V6(_) => (
                    PureMeshIp::V6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
                    8,
                ),
            };
            (
                default_prefix.0,
                default_prefix.1,
                PureMeshDefaultPolicy::AllowAll,
                Vec::new(),
                true,
            )
        };

    let decision = evaluate_mesh_flow(&MeshFlowRequest {
        caller_tenant: &env.tenant_id,
        caller_network_id: Some(env.network_id.as_str()),
        caller_phase: PureMeshEndpointPhase::Running,
        caller_name: &env.src_name,
        packet_src_ip: ip_to_pure(env.src_ip),
        expected_src_ip: ip_to_pure(env.src_ip),
        dst_ip: ip_to_pure(env.dst_ip),
        caller_network_prefix: prefix_ip,
        caller_network_prefix_len: prefix_len,
        target_tenant: &local_dst.tenant,
        target_network_id: &local_dst.network_id,
        target_name: &local_dst.dns_label,
        target_phase: local_dst.phase,
        claimed_target_generation: env.target_generation,
        live_target_generation: local_dst.generation,
        protocol: env.proto.into(),
        dst_port: env.dst_port,
        default_policy,
        intra_rules: &intra_rules,
        auto_wake_enabled,
    });

    if decision != MeshFlowDecision::AllowDirect {
        inner
            .metrics
            .denied_flows_total
            .fetch_add(1, Ordering::Relaxed);
        let _ = write_length_prefixed_json(
            &mut tls,
            &MeshFlowAck {
                ok: false,
                error: Some(format!(
                    "destination flow verification denied: {decision:?}"
                )),
            },
        )
        .await;
        return Err(MeshError::AuthFailed(format!("denied: {decision:?}")));
    }

    let gate = inner.flow_gates.pin().get(&local_dst.sandbox_id).cloned();
    let Some(gate) = gate else {
        let _ = write_length_prefixed_json(
            &mut tls,
            &MeshFlowAck {
                ok: false,
                error: Some("destination flow gate closed".into()),
            },
        )
        .await;
        return Err(MeshError::Denied(MeshDenyReason::TargetFenced));
    };
    let Some(mut cancel_rx) = gate.subscribe() else {
        let _ = write_length_prefixed_json(
            &mut tls,
            &MeshFlowAck {
                ok: false,
                error: Some("destination sandbox is fenced".into()),
            },
        )
        .await;
        return Err(MeshError::Denied(MeshDenyReason::TargetFenced));
    };
    let _guard = ActiveFlowGuard { gates: vec![gate] };

    match env.proto {
        MeshTransportProto::Tcp => {
            let mut backend = match connect_local_mesh_tcp(&local_dst.backend, env.dst_port).await {
                Ok(b) => b,
                Err(err) => {
                    let _ = write_length_prefixed_json(
                        &mut tls,
                        &MeshFlowAck {
                            ok: false,
                            error: Some(err.to_string()),
                        },
                    )
                    .await;
                    return Err(err);
                }
            };
            write_length_prefixed_json(
                &mut tls,
                &MeshFlowAck {
                    ok: true,
                    error: None,
                },
            )
            .await?;
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut tls, &mut backend) => {}
                () = wait_for_cancel(&mut cancel_rx) => {
                    let _ = tls.shutdown().await;
                    let _ = backend.shutdown().await;
                }
            }
            Ok(())
        }
        MeshTransportProto::Udp => {
            let target_addr = match resolve_local_mesh_udp(&local_dst.backend, env.dst_port) {
                Ok(a) => a,
                Err(err) => {
                    let _ = write_length_prefixed_json(
                        &mut tls,
                        &MeshFlowAck {
                            ok: false,
                            error: Some(err.to_string()),
                        },
                    )
                    .await;
                    return Err(err);
                }
            };
            write_length_prefixed_json(
                &mut tls,
                &MeshFlowAck {
                    ok: true,
                    error: None,
                },
            )
            .await?;
            let bind_ip: IpAddr = if target_addr.is_ipv6() {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            } else {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            };
            let sock = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?;
            sock.connect(target_addr).await?;

            let mut udp_buf = vec![0_u8; MAX_UDP_DATAGRAM_BYTES];
            loop {
                tokio::select! {
                    () = wait_for_cancel(&mut cancel_rx) => {
                        let _ = tls.shutdown().await;
                        break;
                    }
                    inbound = read_udp_frame(&mut tls) => {
                        match inbound {
                            Ok(datagram) => {
                                sock.send(&datagram).await?;
                            }
                            Err(_) => break,
                        }
                    }
                    outbound = sock.recv(&mut udp_buf) => {
                        match outbound {
                            Ok(n) => {
                                let len_u16 = u16::try_from(n).unwrap_or(u16::MAX);
                                tls.write_all(&len_u16.to_be_bytes()).await?;
                                tls.write_all(&udp_buf[..n]).await?;
                                tls.flush().await?;
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// RFC 1035 Split-Horizon Internal DNS Parser & Wire Builder (Zero Extra Crates)
// ---------------------------------------------------------------------------

const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_TYPE_ANY: u16 = 255;
const DNS_CLASS_IN: u16 = 1;

/// Parses `<label>.internal` -> `Some((label, None))` or
/// `<label>.<network_id>.internal` -> `Some((label, Some(network_id)))`.
#[must_use]
pub fn parse_internal_dns_name(raw: &str) -> Option<(String, Option<String>)> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = trimmed.split('.').collect();
    match labels.as_slice() {
        [name, suffix] if *suffix == INTERNAL_DNS_SUFFIX && !name.is_empty() => {
            Some(((*name).to_owned(), None))
        }
        [name, network, suffix]
            if *suffix == INTERNAL_DNS_SUFFIX && !name.is_empty() && !network.is_empty() =>
        {
            Some(((*name).to_owned(), Some((*network).to_owned())))
        }
        _ => None,
    }
}

struct ParsedDnsQuestion {
    tx_id: u16,
    rd_flag: bool,
    qname: String,
    qtype: u16,
    question_end: usize,
}

fn parse_dns_question(pkt: &[u8]) -> Option<ParsedDnsQuestion> {
    if pkt.len() < 12 {
        return None;
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let rd_flag = (flags & 0x0100) != 0;
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }

    let mut pos = 12_usize;
    let mut labels = Vec::new();
    let mut total_len = 0_usize;
    loop {
        if pos >= pkt.len() {
            return None;
        }
        let len = usize::from(pkt[pos]);
        pos += 1;
        if len == 0 {
            break;
        }
        // Reject compression pointers inside QNAME or oversized labels (> 63 bytes).
        if (len & 0xc0) != 0 || len > 63 || pos + len > pkt.len() {
            return None;
        }
        let label = std::str::from_utf8(&pkt[pos..pos + len]).ok()?;
        total_len += len + 1;
        if total_len > 255 {
            return None;
        }
        labels.push(label.to_ascii_lowercase());
        pos += len;
    }
    if pos + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let _qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
    let question_end = pos + 4;
    Some(ParsedDnsQuestion {
        tx_id,
        rd_flag,
        qname: labels.join("."),
        qtype,
        question_end,
    })
}

/// Builds a minimal RFC 1035 UDP DNS query packet for testing and host probes.
#[must_use]
pub fn encode_dns_query(tx_id: u16, qname: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100_u16.to_be_bytes()); // standard query, RD=1
    pkt.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0_u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0_u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0_u16.to_be_bytes()); // ARCOUNT=0
    for label in qname.trim().trim_end_matches('.').split('.') {
        if !label.is_empty() && label.len() <= 63 {
            pkt.push(u8::try_from(label.len()).unwrap_or(0));
            pkt.extend_from_slice(label.as_bytes());
        }
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    pkt
}

/// Parsed subset of an RFC 1035 DNS reply (`rcode`, `A` records, `AAAA` records).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedDnsReply {
    pub tx_id: u16,
    pub rcode: u8,
    pub ipv4s: Vec<Ipv4Addr>,
    pub ipv6s: Vec<Ipv6Addr>,
}

/// Decodes an RFC 1035 DNS reply packet returned by [`SplitHorizonDnsServer`].
#[must_use]
pub fn decode_dns_reply(pkt: &[u8]) -> Option<ParsedDnsReply> {
    let q = parse_dns_question(pkt)?;
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let rcode = u8::try_from(flags & 0x000f).unwrap_or(0);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut pos = q.question_end;
    let mut ipv4s = Vec::new();
    let mut ipv6s = Vec::new();
    for _ in 0..ancount {
        if pos >= pkt.len() {
            break;
        }
        // Skip NAME (either 2-byte pointer or labels)
        if (pkt[pos] & 0xc0) == 0xc0 {
            pos += 2;
        } else {
            while pos < pkt.len() && pkt[pos] != 0 {
                pos += usize::from(pkt[pos]) + 1;
            }
            pos += 1;
        }
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlength = usize::from(u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]));
        pos += 10;
        if pos + rdlength > pkt.len() {
            break;
        }
        if rtype == DNS_TYPE_A && rdlength == 4 {
            ipv4s.push(Ipv4Addr::new(
                pkt[pos],
                pkt[pos + 1],
                pkt[pos + 2],
                pkt[pos + 3],
            ));
        } else if rtype == DNS_TYPE_AAAA && rdlength == 16 {
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&pkt[pos..pos + 16]);
            ipv6s.push(Ipv6Addr::from(octets));
        }
        pos += rdlength;
    }
    Some(ParsedDnsReply {
        tx_id: q.tx_id,
        rcode,
        ipv4s,
        ipv6s,
    })
}

fn build_dns_response(
    query_pkt: &[u8],
    q: &ParsedDnsQuestion,
    rcode: u8,
    ipv4s: &[Ipv4Addr],
    ipv6s: &[Ipv6Addr],
) -> Vec<u8> {
    let include_v4 = matches!(q.qtype, DNS_TYPE_A | DNS_TYPE_ANY);
    let include_v6 = matches!(q.qtype, DNS_TYPE_AAAA | DNS_TYPE_ANY);
    let mut answers: Vec<(u16, Vec<u8>)> = Vec::new();
    if rcode == 0 {
        if include_v4 {
            for ip in ipv4s {
                answers.push((DNS_TYPE_A, ip.octets().to_vec()));
            }
        }
        if include_v6 {
            for ip in ipv6s {
                answers.push((DNS_TYPE_AAAA, ip.octets().to_vec()));
            }
        }
    }

    let mut out = Vec::with_capacity(q.question_end + answers.len() * 28);
    let mut flags: u16 = 0x8480 | u16::from(rcode & 0x0f); // QR=1, AA=1, RA=1
    if q.rd_flag {
        flags |= 0x0100;
    }
    out.extend_from_slice(&q.tx_id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT
    let ancount = u16::try_from(answers.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&0_u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0_u16.to_be_bytes()); // ARCOUNT
    out.extend_from_slice(&query_pkt[12..q.question_end]);

    for (rtype, rdata) in answers {
        out.extend_from_slice(&[0xc0, 0x0c]); // pointer to QNAME at offset 12
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        out.extend_from_slice(&DEFAULT_INTERNAL_DNS_TTL_SECS.to_be_bytes());
        let rdlen = u16::try_from(rdata.len()).unwrap_or(0);
        out.extend_from_slice(&rdlen.to_be_bytes());
        out.extend_from_slice(&rdata);
    }
    out
}

async fn handle_dns_udp_packet(
    node: &PrivateMeshNode,
    caller: &MeshCallerContext,
    query_pkt: &[u8],
    upstream_dns: Option<SocketAddr>,
) -> Option<Vec<u8>> {
    let q = parse_dns_question(query_pkt)?;
    let is_internal =
        q.qname == INTERNAL_DNS_SUFFIX || q.qname.ends_with(&format!(".{INTERNAL_DNS_SUFFIX}"));
    if is_internal {
        // Refresh caller phase from ground-truth local sandbox if registered on this node.
        let effective_caller = node.get_local_sandbox(&caller.sandbox_id).map_or_else(
            || caller.clone(),
            |local| MeshCallerContext {
                phase: local.phase,
                ..caller.clone()
            },
        );
        return match node.resolve_internal_dns(&effective_caller, &q.qname) {
            Ok(res) => Some(build_dns_response(query_pkt, &q, 0, &res.ipv4s, &res.ipv6s)),
            Err(_) => Some(build_dns_response(query_pkt, &q, 3, &[], &[])), // NXDOMAIN
        };
    }

    // External domain: forward ONLY if upstream_dns is configured and caller is not fenced.
    let caller_live = node
        .get_local_sandbox(&caller.sandbox_id)
        .map_or(caller.phase, |local| local.phase)
        == PureMeshEndpointPhase::Running;
    let Some(upstream) = upstream_dns.filter(|_| caller_live) else {
        return Some(build_dns_response(query_pkt, &q, 5, &[], &[])); // REFUSED
    };
    let bind_ip: IpAddr = if upstream.is_ipv6() {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    };
    let Ok(fwd) = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await else {
        return Some(build_dns_response(query_pkt, &q, 2, &[], &[])); // SERVFAIL
    };
    if fwd.send_to(query_pkt, upstream).await.is_err() {
        return Some(build_dns_response(query_pkt, &q, 2, &[], &[]));
    }
    let mut resp = vec![0_u8; 4096];
    match timeout(DEFAULT_UPSTREAM_DNS_TIMEOUT, fwd.recv(&mut resp)).await {
        Ok(Ok(n)) => {
            resp.truncate(n);
            Some(resp)
        }
        _ => Some(build_dns_response(query_pkt, &q, 2, &[], &[])),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_dns_name_parser_and_wire_codec_round_trip() {
        assert_eq!(
            parse_internal_dns_name("db.internal."),
            Some(("db".to_owned(), None))
        );
        assert_eq!(
            parse_internal_dns_name("DB.PR-42.INTERNAL"),
            Some(("db".to_owned(), Some("pr-42".to_owned())))
        );
        assert_eq!(parse_internal_dns_name("a.b.c.internal"), None);
        assert_eq!(parse_internal_dns_name("example.com"), None);

        let query = encode_dns_query(0x1234, "db.prod.internal", DNS_TYPE_A);
        let parsed_q = parse_dns_question(&query).expect("parse query");
        assert_eq!(parsed_q.tx_id, 0x1234);
        assert_eq!(parsed_q.qname, "db.prod.internal");
        assert_eq!(parsed_q.qtype, DNS_TYPE_A);

        let reply_pkt = build_dns_response(
            &query,
            &parsed_q,
            0,
            &[Ipv4Addr::new(100, 64, 16, 2)],
            &[Ipv6Addr::new(0xfdaa, 1, 2, 0, 0, 0, 0, 2)],
        );
        let decoded = decode_dns_reply(&reply_pkt).expect("decode reply");
        assert_eq!(decoded.rcode, 0);
        assert_eq!(decoded.ipv4s, vec![Ipv4Addr::new(100, 64, 16, 2)]);
        assert_eq!(decoded.ipv6s.len(), 0); // QTYPE was A only
    }

    #[test]
    fn envelope_hmac_rejects_tampered_tenant_network_or_generation() {
        let secret = b"cluster-mesh-secret-key-32bytes!";
        let mut env = MeshFlowEnvelope {
            version: MESH_ENVELOPE_VERSION,
            proto: MeshTransportProto::Tcp,
            src_node_id: "node-1".to_owned(),
            tenant_id: "acme".to_owned(),
            network_id: "net-a".to_owned(),
            src_sandbox_id: "sb-api".to_owned(),
            src_name: "api".to_owned(),
            src_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 16, 2)),
            dst_sandbox_id: "sb-db".to_owned(),
            dst_name: "db".to_owned(),
            dst_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 16, 3)),
            dst_port: 5432,
            target_generation: 2,
            target_fence_token: 4,
            timestamp_unix_ms: 100_000,
            mac_hex: String::new(),
        };
        env.sign(secret).expect("sign");
        env.verify(secret).expect("valid mac");

        let mut bad_tenant = env.clone();
        bad_tenant.tenant_id = "evil".to_owned();
        assert!(bad_tenant.verify(secret).is_err());

        let mut bad_gen = env.clone();
        bad_gen.target_generation = 1;
        assert!(bad_gen.verify(secret).is_err());

        assert!(env.verify(b"wrong-secret").is_err());
    }

    #[tokio::test]
    async fn dropping_last_private_mesh_node_releases_listener_and_auto_wake_arc() {
        let sentinel = Arc::new(AtomicUsize::new(7));
        let weak_sentinel = Arc::downgrade(&sentinel);
        let auto_wake: MeshAutoWakeCallback = {
            let captured = Arc::clone(&sentinel);
            Arc::new(move |_req| {
                let v = captured.load(Ordering::Relaxed);
                Box::pin(async move { Err(format!("sentinel={v}")) })
            })
        };
        drop(sentinel);

        let mut identities = generate_mesh_cluster_mtls(&["drop-test-node"]).expect("mtls");
        let tls_identity = identities.pop().expect("identity");
        let cluster_secret = generate_mesh_cluster_secret().expect("secret");
        let node = PrivateMeshNode::start(PrivateMeshNodeConfig {
            node_id: "drop-test-node".to_owned(),
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            cluster_secret,
            tls_identity,
            auto_wake: Some(auto_wake),
            auto_wake_timeout: Duration::from_secs(5),
        })
        .await
        .expect("start mesh node");
        let addr = node.listen_addr();

        // Cloning keeps the listener alive until the last handle drops.
        let cloned = node.clone();
        drop(node);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            TcpListener::bind(addr).await.is_err(),
            "listener must stay bound while a clone still exists"
        );

        drop(cloned);
        let mut released = false;
        for _ in 0..40 {
            if weak_sentinel.strong_count() == 0 && TcpListener::bind(addr).await.is_ok() {
                released = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            released,
            "dropping last PrivateMeshNode must release TCP listener and captured auto_wake Arc"
        );
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn vsock_mesh_relay_resolves_dials_and_autowakes_paused_peer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Start a mock target service (e.g., Postgres/Redis echo listener).
        let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
        let target_addr = target_listener.local_addr().expect("target addr");
        tokio::spawn(async move {
            while let Ok((mut s, _)) = target_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 64];
                    if let Ok(n) = s.read(&mut buf).await
                        && n > 0
                    {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let mut identities = generate_mesh_cluster_mtls(&["vsock-node"]).expect("mtls");
        let tls_identity = identities.pop().expect("identity");
        let cluster_secret = generate_mesh_cluster_secret().expect("secret");
        let wake_calls = Arc::new(AtomicU64::new(0));
        let wake_calls_cb = Arc::clone(&wake_calls);
        let node_slot: Arc<std::sync::Mutex<Option<PrivateMeshNode>>> =
            Arc::new(std::sync::Mutex::new(None));
        let node_slot_cb = Arc::clone(&node_slot);
        let auto_wake: MeshAutoWakeCallback = Arc::new(move |req| {
            let calls = Arc::clone(&wake_calls_cb);
            let slot = Arc::clone(&node_slot_cb);
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                let target = MeshEndpointTarget {
                    tenant: "acme".to_owned(),
                    network_id: "stack".to_owned(),
                    sandbox_id: req.target_sandbox_id.clone(),
                    dns_label: "postgres".to_owned(),
                    fqdn: "postgres.stack.internal".to_owned(),
                    short_name: "postgres.internal".to_owned(),
                    ipv4: Ipv4Addr::new(100, 64, 0, 2),
                    ipv6: Ipv6Addr::new(0xfdaa, 0, 0, 0, 0, 0, 0, 2),
                    target_node_id: Some("vsock-node".to_owned()),
                    target_node_addr: Some("127.0.0.1:1".to_owned()),
                    phase: PureMeshEndpointPhase::Running,
                    service_id: None,
                    service_port: Some(5432),
                    generation: 2,
                    fence_token: 2,
                    auto_wake_enabled: true,
                };
                if let Some(mesh_node) = slot.lock().unwrap().as_ref() {
                    mesh_node.register_local_sandbox(LocalMeshSandbox {
                        tenant: "acme".to_owned(),
                        network_id: "stack".to_owned(),
                        sandbox_id: "sb-pg".to_owned(),
                        dns_label: "postgres".to_owned(),
                        assigned_ipv4: target.ipv4,
                        assigned_ipv6: target.ipv6,
                        guest_constant_ip: Ipv4Addr::new(169, 254, 0, 21),
                        generation: 2,
                        fence_token: 2,
                        phase: PureMeshEndpointPhase::Running,
                        backend: LocalMeshBackend::LocalPorts {
                            tcp_ports: BTreeMap::from([(5432, target_addr)]),
                            udp_ports: BTreeMap::new(),
                        },
                    });
                }
                Ok(target)
            })
        });

        let node = PrivateMeshNode::start(PrivateMeshNodeConfig {
            node_id: "vsock-node".to_owned(),
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            cluster_secret,
            tls_identity,
            auto_wake: Some(auto_wake),
            auto_wake_timeout: Duration::from_secs(5),
        })
        .await
        .expect("start mesh node");
        *node_slot.lock().unwrap() = Some(node.clone());

        node.sync_networks(vec![MeshNetworkSync {
            network: MeshNetworkPolicy {
                tenant: "acme".to_owned(),
                network_id: "stack".to_owned(),
                ipv6_prefix: "fdaa::/48".to_owned(),
                ipv4_cidr: "100.64.0.0/16".to_owned(),
                default_policy: PureMeshDefaultPolicy::AllowAll,
                intra_rules: Vec::new(),
                auto_wake_paused: true,
            },
            endpoints: vec![
                MeshEndpointTarget {
                    tenant: "acme".to_owned(),
                    network_id: "stack".to_owned(),
                    sandbox_id: "sb-app".to_owned(),
                    dns_label: "app".to_owned(),
                    fqdn: "app.stack.internal".to_owned(),
                    short_name: "app.internal".to_owned(),
                    ipv4: Ipv4Addr::new(100, 64, 0, 1),
                    ipv6: Ipv6Addr::new(0xfdaa, 0, 0, 0, 0, 0, 0, 1),
                    target_node_id: Some("vsock-node".to_owned()),
                    target_node_addr: Some(node.listen_addr().to_string()),
                    phase: PureMeshEndpointPhase::Running,
                    service_id: None,
                    service_port: None,
                    generation: 1,
                    fence_token: 1,
                    auto_wake_enabled: false,
                },
                MeshEndpointTarget {
                    tenant: "acme".to_owned(),
                    network_id: "stack".to_owned(),
                    sandbox_id: "sb-pg".to_owned(),
                    dns_label: "postgres".to_owned(),
                    fqdn: "postgres.stack.internal".to_owned(),
                    short_name: "postgres.internal".to_owned(),
                    ipv4: Ipv4Addr::new(100, 64, 0, 2),
                    ipv6: Ipv6Addr::new(0xfdaa, 0, 0, 0, 0, 0, 0, 2),
                    target_node_id: Some("vsock-node".to_owned()),
                    target_node_addr: Some(node.listen_addr().to_string()),
                    phase: PureMeshEndpointPhase::Paused,
                    service_id: None,
                    service_port: Some(5432),
                    generation: 1,
                    fence_token: 1,
                    auto_wake_enabled: true,
                },
            ],
        }]);
        node.register_local_sandbox(LocalMeshSandbox {
            tenant: "acme".to_owned(),
            network_id: "stack".to_owned(),
            sandbox_id: "sb-app".to_owned(),
            dns_label: "app".to_owned(),
            assigned_ipv4: Ipv4Addr::new(100, 64, 0, 1),
            assigned_ipv6: Ipv6Addr::new(0xfdaa, 0, 0, 0, 0, 0, 0, 1),
            guest_constant_ip: Ipv4Addr::new(169, 254, 0, 21),
            generation: 1,
            fence_token: 1,
            phase: PureMeshEndpointPhase::Running,
            backend: LocalMeshBackend::LocalPorts {
                tcp_ports: BTreeMap::new(),
                udp_ports: BTreeMap::new(),
            },
        });

        let uds_path =
            std::env::temp_dir().join(format!("mabox-vsock-mesh-test-{}.sock", std::process::id()));
        let caller = MeshCallerContext {
            tenant: "acme".to_owned(),
            network_id: Some("stack".to_owned()),
            sandbox_id: "sb-app".to_owned(),
            dns_label: "app".to_owned(),
            expected_src_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            packet_src_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            phase: PureMeshEndpointPhase::Running,
        };
        let relay = node
            .spawn_vsock_relay_unix(&uds_path, caller.clone())
            .expect("spawn vsock relay");
        assert_eq!(relay.uds_path(), uds_path.as_path());
        assert_eq!(normalize_mesh_qname("postgres"), "postgres.internal");
        assert_eq!(
            normalize_mesh_qname("postgres.internal."),
            "postgres.internal"
        );
        assert_eq!(
            normalize_mesh_qname("db.stack.INTERNAL"),
            "db.stack.INTERNAL"
        );

        // 1. RESOLVE postgres -> returns deterministic mesh IPs
        let mut r_conn = tokio::net::UnixStream::connect(&uds_path)
            .await
            .expect("connect resolve");
        r_conn
            .write_all(b"RESOLVE postgres\n")
            .await
            .expect("write resolve");
        let mut r_buf = vec![0_u8; 128];
        let n = r_conn.read(&mut r_buf).await.expect("read resolve");
        let resolve_reply = String::from_utf8_lossy(&r_buf[..n]);
        assert!(
            resolve_reply.starts_with("OK 100.64.0.2 "),
            "unexpected resolve reply: {resolve_reply}"
        );

        // 2. DIAL postgres 5432 -> auto-wakes paused peer and echoes payload
        let mut d_conn = tokio::net::UnixStream::connect(&uds_path)
            .await
            .expect("connect dial");
        d_conn
            .write_all(b"DIAL postgres 5432\n")
            .await
            .expect("write dial");
        let mut ok_line = [0_u8; 3];
        d_conn.read_exact(&mut ok_line).await.expect("read OK");
        assert_eq!(&ok_line, b"OK\n");
        assert_eq!(wake_calls.load(Ordering::SeqCst), 1);

        d_conn.write_all(b"PING-PG").await.expect("write payload");
        let mut echo = [0_u8; 7];
        d_conn.read_exact(&mut echo).await.expect("read echo");
        assert_eq!(&echo, b"PING-PG");

        // 3. DIAL by IP, invalid port, unknown command, and 512 vs 513 byte line limit
        let mut ip_conn = tokio::net::UnixStream::connect(&uds_path)
            .await
            .expect("connect dial ip");
        ip_conn
            .write_all(b"DIAL 100.64.0.2 5432\n")
            .await
            .expect("write dial ip");
        let mut ip_ok = [0_u8; 3];
        ip_conn.read_exact(&mut ip_ok).await.expect("read ip OK");
        assert_eq!(&ip_ok, b"OK\n");

        let mut bad_port = tokio::net::UnixStream::connect(&uds_path)
            .await
            .expect("connect bad port");
        bad_port
            .write_all(b"DIAL postgres notaport\n")
            .await
            .expect("write bad port");
        let mut bp_buf = vec![0_u8; 128];
        let bp_n = bad_port.read(&mut bp_buf).await.expect("read bad port");
        assert!(
            String::from_utf8_lossy(&bp_buf[..bp_n]).starts_with("ERR invalid port"),
            "unexpected bad port reply"
        );

        let mut unknown_cmd = tokio::net::UnixStream::connect(&uds_path)
            .await
            .expect("connect unknown");
        unknown_cmd
            .write_all(b"NOOP\n")
            .await
            .expect("write unknown");
        let mut unk_buf = vec![0_u8; 128];
        let unk_n = unknown_cmd.read(&mut unk_buf).await.expect("read unknown");
        assert!(
            String::from_utf8_lossy(&unk_buf[..unk_n]).starts_with("ERR expected"),
            "unexpected unknown reply"
        );

        // Exact 512-byte line is accepted (fails DNS lookup, NOT "too long").
        let mut exact_line = b"RESOLVE ".to_vec();
        exact_line.extend(std::iter::repeat_n(b'a', 504));
        exact_line.push(b'\n');
        let mut exact_conn = tokio::net::UnixStream::connect(&uds_path)
            .await
            .expect("connect exact 512");
        exact_conn
            .write_all(&exact_line)
            .await
            .expect("write exact 512");
        let mut ex_buf = vec![0_u8; 128];
        let ex_n = exact_conn.read(&mut ex_buf).await.expect("read exact 512");
        let ex_reply = String::from_utf8_lossy(&ex_buf[..ex_n]);
        assert!(
            ex_reply.starts_with("ERR ") && !ex_reply.contains("too long"),
            "512-byte line must not be rejected as too long: {ex_reply}"
        );

        // 513-byte line is rejected as too long.
        let mut over_line = vec![b'a'; 513];
        over_line.push(b'\n');
        let mut over_conn = tokio::net::UnixStream::connect(&uds_path)
            .await
            .expect("connect over 512");
        over_conn
            .write_all(&over_line)
            .await
            .expect("write over 512");
        let mut ov_buf = vec![0_u8; 128];
        let ov_n = over_conn.read(&mut ov_buf).await.expect("read over 512");
        assert!(
            String::from_utf8_lossy(&ov_buf[..ov_n]).contains("request line too long"),
            "513-byte line must be rejected"
        );

        relay.shutdown();
        assert!(!uds_path.exists(), "shutdown must unlink uds_path");

        // Dropping a second relay without explicit shutdown() must also unlink its socket.
        let uds_path_drop = std::env::temp_dir().join(format!(
            "mabox-vsock-mesh-drop-test-{}.sock",
            std::process::id()
        ));
        {
            let relay_drop = node
                .spawn_vsock_relay_unix(&uds_path_drop, caller)
                .expect("spawn drop relay");
            assert!(uds_path_drop.exists());
            assert_eq!(relay_drop.uds_path(), uds_path_drop.as_path());
        }
        assert!(!uds_path_drop.exists(), "Drop must unlink uds_path");

        node.shutdown();
    }
}
