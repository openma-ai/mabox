//! Minimal lock-free HTTP/1.1 + HTTPS/TLS (`rustls`) client shared by
//! `mabox-autoscaler` and `mabox-node-agent`.
//!
//! Built directly on `std::net::TcpStream` and native `rustls` with full SNI,
//! certificate verification, optional `MABOX_TLS_CA_FILE` custom CA bundles,
//! and optional mTLS client certificates (`MABOX_TLS_CLIENT_CERT_FILE` /
//! `MABOX_TLS_CLIENT_KEY_FILE`).

use std::fmt::Write as _;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::{ClientConfig, ClientConnection, StreamOwned};
use rustls_pki_types::ServerName;

use crate::tls::{TlsClientOptions, build_rustls_client_config};

const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Parsed HTTP or HTTPS control-plane endpoint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpEndpoint {
    pub use_tls: bool,
    pub host: String,
    pub port: u16,
    pub host_header: String,
    pub base_path: String,
}

impl HttpEndpoint {
    /// Parses an `http://` or `https://` endpoint URL (also accepting bare `host:port` as HTTP).
    ///
    /// # Errors
    ///
    /// Returns a descriptive error when the URL scheme, host, or port is invalid.
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.contains(['\r', '\n']) {
            return Err("control endpoint must not contain CR or LF".to_owned());
        }
        let trimmed = raw.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return Err("control endpoint must not be empty".to_owned());
        }
        let (use_tls, default_port, rest) = if let Some(after) = trimmed.strip_prefix("https://") {
            (true, 443_u16, after)
        } else if let Some(after) = trimmed.strip_prefix("http://") {
            (false, 80_u16, after)
        } else if trimmed.contains("://") {
            return Err(format!(
                "unsupported endpoint scheme in {raw:?}; use http:// or https://"
            ));
        } else {
            (false, 80_u16, trimmed)
        };
        if rest.is_empty() {
            return Err("control endpoint host must not be empty".to_owned());
        }

        let (authority, base_path) = match rest.split_once('/') {
            Some((auth, path)) => {
                let clean = path.trim_end_matches('/');
                if clean.is_empty() {
                    (auth, String::new())
                } else {
                    (auth, format!("/{clean}"))
                }
            }
            None => (rest, String::new()),
        };
        if authority.is_empty() {
            return Err(format!("invalid control endpoint: {raw:?}"));
        }

        let (host, port) = parse_host_port(authority, default_port)?;
        let host_header = if port == default_port {
            if host.contains(':') {
                format!("[{host}]")
            } else {
                host.clone()
            }
        } else if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };

        Ok(Self {
            use_tls,
            host,
            port,
            host_header,
            base_path,
        })
    }

    /// Returns `host:port` suitable for socket resolution.
    #[must_use]
    pub fn socket_addr_string(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

fn parse_host_port(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((ipv6, remainder)) = after_bracket.split_once(']') else {
            return Err(format!("unclosed IPv6 host bracket in {authority:?}"));
        };
        if ipv6.is_empty() {
            return Err("IPv6 host must not be empty".to_owned());
        }
        if remainder.is_empty() {
            return Ok((ipv6.to_owned(), default_port));
        }
        let Some(port_str) = remainder.strip_prefix(':') else {
            return Err(format!("invalid port suffix in {authority:?}"));
        };
        let port = port_str
            .parse::<u16>()
            .map_err(|error| format!("invalid port {port_str:?}: {error}"))?;
        return Ok((ipv6.to_owned(), port));
    }

    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.is_empty() {
            return Err(format!("empty host in {authority:?}"));
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|error| format!("invalid port {port_str:?}: {error}"))?;
        return Ok((host.to_owned(), port));
    }

    Ok((authority.to_owned(), default_port))
}

/// Unified plain TCP or native `rustls` TLS/mTLS stream supporting HTTP/1.1 keep-alive.
pub enum TransportStream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl TransportStream {
    /// Returns the remote peer socket address of the underlying TCP connection.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if querying the socket peer address fails.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Plain(stream) => stream.peer_addr(),
            Self::Tls(stream) => stream.sock.peer_addr(),
        }
    }

    /// Returns whether `TCP_NODELAY` is enabled on the underlying TCP socket.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if querying `TCP_NODELAY` fails.
    pub fn nodelay(&self) -> io::Result<bool> {
        match self {
            Self::Plain(stream) => stream.nodelay(),
            Self::Tls(stream) => stream.sock.nodelay(),
        }
    }
}

impl std::fmt::Debug for TransportStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Plain(_) => formatter.write_str("TransportStream::Plain"),
            Self::Tls(_) => formatter.write_str("TransportStream::Tls"),
        }
    }
}

impl Read for TransportStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(buf),
            Self::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for TransportStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.write(buf),
            Self::Tls(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
        }
    }
}

/// Builds a native `rustls` [`ClientConfig`] honoring `ca_file` (or `MABOX_TLS_CA_FILE`)
/// and optional mTLS client certificates (`MABOX_TLS_CLIENT_CERT_FILE` / `MABOX_TLS_CLIENT_KEY_FILE`).
///
/// # Errors
///
/// Returns an `io::Error` if CA or client certificate files cannot be loaded.
pub fn build_tls_connector_with_ca(
    ca_file: Option<&std::path::Path>,
) -> io::Result<Arc<ClientConfig>> {
    let mut opts = TlsClientOptions::from_env().map_err(io::Error::other)?;
    if let Some(ca) = ca_file {
        opts.ca_file = Some(ca.to_path_buf());
    }
    build_rustls_client_config(&opts).map_err(io::Error::other)
}

/// Builds a native `rustls` [`ClientConfig`] honoring `MABOX_TLS_*` environment variables.
///
/// # Errors
///
/// Returns an `io::Error` if TLS configuration fails.
pub fn build_tls_connector() -> io::Result<Arc<ClientConfig>> {
    build_tls_connector_with_ca(None)
}

/// Opens a connected [`TransportStream`] (plain TCP or verified `rustls` TLS/mTLS
/// with SNI) using explicit [`TlsClientOptions`].
///
/// # Errors
///
/// Returns an `io::Error` on TCP connect, timeout configuration, or TLS/mTLS handshake failure.
pub fn connect_transport_with_tls(
    host: &str,
    use_tls: bool,
    addr: SocketAddr,
    connect_timeout: Duration,
    read_timeout: Duration,
    write_timeout: Duration,
    tls_options: &TlsClientOptions,
) -> io::Result<TransportStream> {
    let tcp = TcpStream::connect_timeout(&addr, connect_timeout)?;
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(read_timeout));
    let _ = tcp.set_write_timeout(Some(write_timeout));
    if !use_tls {
        return Ok(TransportStream::Plain(tcp));
    }
    let config = build_rustls_client_config(tls_options).map_err(io::Error::other)?;
    let server_name = ServerName::try_from(host.to_owned()).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid TLS host {host:?}: {err}"),
        )
    })?;
    let conn = ClientConnection::new(config, server_name)
        .map_err(|err| io::Error::other(format!("rustls client init failed for {host}: {err}")))?;
    let mut tls = StreamOwned::new(conn, tcp);
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|err| io::Error::other(format!("TLS handshake with {host} failed: {err}")))?;
    }
    Ok(TransportStream::Tls(Box::new(tls)))
}

/// Opens a connected [`TransportStream`] (plain TCP or verified TLS with SNI)
/// to `addr` using `host` as the TLS server name and optional `ca_file`.
///
/// # Errors
///
/// Returns an `io::Error` on TCP connect, timeout configuration, or TLS handshake failure.
pub fn connect_transport_with_ca(
    host: &str,
    use_tls: bool,
    addr: SocketAddr,
    connect_timeout: Duration,
    read_timeout: Duration,
    write_timeout: Duration,
    ca_file: Option<&std::path::Path>,
) -> io::Result<TransportStream> {
    let mut opts = TlsClientOptions::from_env().map_err(io::Error::other)?;
    if let Some(ca) = ca_file {
        opts.ca_file = Some(ca.to_path_buf());
    }
    connect_transport_with_tls(
        host,
        use_tls,
        addr,
        connect_timeout,
        read_timeout,
        write_timeout,
        &opts,
    )
}

/// Opens a connected [`TransportStream`] (plain TCP or verified TLS with SNI)
/// to `addr` using `host` as the TLS server name.
///
/// # Errors
///
/// Returns an `io::Error` on TCP connect, timeout configuration, or TLS handshake failure.
pub fn connect_transport(
    host: &str,
    use_tls: bool,
    addr: SocketAddr,
    connect_timeout: Duration,
    read_timeout: Duration,
    write_timeout: Duration,
) -> io::Result<TransportStream> {
    connect_transport_with_ca(
        host,
        use_tls,
        addr,
        connect_timeout,
        read_timeout,
        write_timeout,
        None,
    )
}

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` body.
///
/// # Errors
///
/// Returns a descriptive error on malformed or truncated chunks.
pub fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < raw.len() {
        let Some(crlf_offset) = raw[pos..].windows(2).position(|pair| pair == b"\r\n") else {
            return Err("malformed chunked HTTP body: missing size delimiter".to_owned());
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + crlf_offset])
            .map_err(|error| format!("invalid chunk size line: {error}"))?;
        let hex_part = size_line.split(';').next().unwrap_or(size_line).trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|error| format!("invalid chunk length {hex_part:?}: {error}"))?;
        pos += crlf_offset + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > raw.len() {
            return Err("truncated chunked HTTP body".to_owned());
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if raw.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

/// Parses a raw HTTP/1.1 response buffer into `(status_code, decoded_body)`.
///
/// # Errors
///
/// Returns a descriptive error when headers or body framing are malformed.
pub fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let Some(header_end) = raw.windows(4).position(|win| win == b"\r\n\r\n") else {
        return Err("malformed HTTP response: missing header terminator".to_owned());
    };
    let header_text = std::str::from_utf8(&raw[..header_end])
        .map_err(|error| format!("non-UTF8 HTTP response headers: {error}"))?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "empty HTTP response status line".to_owned())?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("malformed HTTP status line: {status_line:?}"))?
        .parse::<u16>()
        .map_err(|error| format!("invalid HTTP status code in {status_line:?}: {error}"))?;

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse::<usize>().ok();
            }
        }
    }
    let body_slice = &raw[header_end + 4..];
    let body = if is_chunked {
        decode_chunked_body(body_slice)?
    } else if let Some(len) = content_length {
        body_slice[..len.min(body_slice.len())].to_vec()
    } else {
        body_slice.to_vec()
    };
    Ok((status_code, body))
}

/// Executes a one-shot HTTP/1.1 or HTTPS/TLS request and returns `(status_code, body)`.
///
/// # Errors
///
/// Returns a descriptive error on DNS resolution, TCP connect, TLS handshake,
/// I/O, or HTTP framing failure.
pub fn request(
    endpoint: &HttpEndpoint,
    bearer_token: Option<&str>,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), String> {
    request_with_ca(endpoint, bearer_token, method, path, body, timeout, None)
}

/// Executes a one-shot HTTP/1.1 or HTTPS/TLS request with an explicit optional CA bundle.
///
/// # Errors
///
/// Returns a descriptive error on DNS resolution, TCP connect, TLS handshake,
/// I/O, or HTTP framing failure.
pub fn request_with_ca(
    endpoint: &HttpEndpoint,
    bearer_token: Option<&str>,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    timeout: Duration,
    ca_file: Option<&std::path::Path>,
) -> Result<(u16, Vec<u8>), String> {
    request_with_headers_and_ca(
        endpoint,
        bearer_token,
        &[],
        method,
        path,
        body,
        timeout,
        ca_file,
    )
}

/// Executes a one-shot HTTP/1.1 or HTTPS/TLS/mTLS request with explicit [`TlsClientOptions`].
///
/// # Errors
///
/// Returns a descriptive error on DNS resolution, TCP connect, TLS/mTLS handshake,
/// I/O, or HTTP framing failure.
#[allow(clippy::too_many_arguments)]
pub fn request_with_headers_and_tls(
    endpoint: &HttpEndpoint,
    bearer_token: Option<&str>,
    extra_headers: &[(&str, &str)],
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    timeout: Duration,
    tls_options: &TlsClientOptions,
) -> Result<(u16, Vec<u8>), String> {
    validate_http_request_parts(endpoint, bearer_token, extra_headers, method, path)?;
    let addr_str = endpoint.socket_addr_string();
    let addrs: Vec<SocketAddr> = addr_str
        .to_socket_addrs()
        .map_err(|error| format!("failed to resolve {addr_str}: {error}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("DNS returned no addresses for {addr_str}"));
    }

    let mut last_err = None;
    let mut stream = None;
    for addr in addrs {
        match connect_transport_with_tls(
            &endpoint.host,
            endpoint.use_tls,
            addr,
            timeout,
            timeout,
            timeout,
            tls_options,
        ) {
            Ok(connected) => {
                stream = Some(connected);
                break;
            }
            Err(error) => {
                last_err = Some(error);
            }
        }
    }
    let mut stream = stream.ok_or_else(|| {
        format!(
            "failed to connect to {addr_str}: {}",
            last_err.map_or_else(|| "unknown error".to_owned(), |e| e.to_string())
        )
    })?;
    send_request_on_stream(
        &mut stream,
        endpoint,
        bearer_token,
        extra_headers,
        method,
        path,
        body,
    )
}

/// Executes a one-shot HTTP/1.1 or HTTPS/TLS request with custom headers and an optional CA bundle.
///
/// # Errors
///
/// Returns a descriptive error on DNS resolution, TCP connect, TLS handshake,
/// I/O, or HTTP framing failure.
#[allow(clippy::too_many_arguments)]
pub fn request_with_headers_and_ca(
    endpoint: &HttpEndpoint,
    bearer_token: Option<&str>,
    extra_headers: &[(&str, &str)],
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    timeout: Duration,
    ca_file: Option<&std::path::Path>,
) -> Result<(u16, Vec<u8>), String> {
    let mut opts = TlsClientOptions::from_env()?;
    if let Some(ca) = ca_file {
        opts.ca_file = Some(ca.to_path_buf());
    }
    request_with_headers_and_tls(
        endpoint,
        bearer_token,
        extra_headers,
        method,
        path,
        body,
        timeout,
        &opts,
    )
}

fn validate_http_request_parts(
    endpoint: &HttpEndpoint,
    bearer_token: Option<&str>,
    extra_headers: &[(&str, &str)],
    method: &str,
    path: &str,
) -> Result<(), String> {
    if method.is_empty()
        || method.contains(['\r', '\n', ' ', '\t'])
        || method.bytes().any(|b| b.is_ascii_control())
    {
        return Err(format!("invalid HTTP method: {method:?}"));
    }
    if endpoint.host_header.contains(['\r', '\n']) || endpoint.base_path.contains(['\r', '\n']) {
        return Err("invalid HTTP endpoint containing CR/LF".to_owned());
    }
    if path.contains(['\r', '\n']) {
        return Err("invalid HTTP path containing CR/LF".to_owned());
    }
    if let Some(bearer) = bearer_token
        && bearer.contains(['\r', '\n'])
    {
        return Err("invalid HTTP bearer token containing CR/LF".to_owned());
    }
    for (name, value) in extra_headers {
        if name.is_empty() || name.contains(['\r', '\n', ':']) {
            return Err(format!("invalid HTTP header name: {name:?}"));
        }
        if value.contains(['\r', '\n']) {
            return Err(format!(
                "invalid HTTP header value for {name:?} containing CR/LF"
            ));
        }
    }
    Ok(())
}

fn send_request_on_stream(
    stream: &mut TransportStream,
    endpoint: &HttpEndpoint,
    bearer_token: Option<&str>,
    extra_headers: &[(&str, &str)],
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>), String> {
    validate_http_request_parts(endpoint, bearer_token, extra_headers, method, path)?;
    let full_path = format!("{}{}", endpoint.base_path, path);
    let payload = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {full_path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: application/json\r\n",
        endpoint.host_header
    );
    if let Some(bearer) = bearer_token.filter(|value| !value.trim().is_empty()) {
        req.push_str("Authorization: Bearer ");
        req.push_str(bearer.trim());
        req.push_str("\r\n");
    }
    let has_content_type = extra_headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("content-type"));
    for (name, value) in extra_headers {
        let _ = write!(req, "{name}: {value}\r\n");
    }
    if body.is_some() {
        if !has_content_type {
            req.push_str("Content-Type: application/json\r\n");
        }
        let _ = write!(req, "Content-Length: {}\r\n", payload.len());
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .and_then(|()| stream.write_all(payload))
        .and_then(|()| stream.flush())
        .map_err(|error| format!("failed to send {method} {full_path}: {error}"))?;

    read_http_response(stream, MAX_RESPONSE_BYTES)
        .map_err(|error| format!("failed to read {method} {full_path} response: {error}"))
}

fn read_http_response<R: Read>(stream: R, max_bytes: usize) -> Result<(u16, Vec<u8>), String> {
    let mut reader = BufReader::new(stream);
    let mut header_bytes = 0usize;
    let mut status_line = String::new();
    let n = reader
        .read_line(&mut status_line)
        .map_err(|error| error.to_string())?;
    if n == 0 {
        return Err("empty HTTP response status line".to_owned());
    }
    header_bytes += n;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("malformed HTTP status line: {status_line:?}"))?
        .parse::<u16>()
        .map_err(|error| format!("invalid HTTP status code in {status_line:?}: {error}"))?;

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    loop {
        let mut line = String::new();
        let read = reader
            .read_line(&mut line)
            .map_err(|error| error.to_string())?;
        if read == 0 {
            return Err("unexpected EOF while reading HTTP headers".to_owned());
        }
        header_bytes += read;
        if header_bytes > MAX_HEADER_BYTES {
            return Err(format!("HTTP headers exceeded {MAX_HEADER_BYTES} bytes"));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            if name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse::<usize>().ok();
            }
        }
    }

    if is_chunked {
        let out = read_chunked_body(&mut reader, max_bytes)?;
        return Ok((status_code, out));
    }

    if let Some(len) = content_length {
        if len > max_bytes {
            return Err(format!("HTTP response exceeded {max_bytes} bytes"));
        }
        let mut body = vec![0_u8; len];
        reader
            .read_exact(&mut body)
            .map_err(|error| error.to_string())?;
        return Ok((status_code, body));
    }

    if matches!(status_code, 204 | 304) {
        return Ok((status_code, Vec::new()));
    }

    let mut body = Vec::new();
    let mut limited = reader.take((max_bytes + 1) as u64);
    limited
        .read_to_end(&mut body)
        .map_err(|error| error.to_string())?;
    if body.len() > max_bytes {
        return Err(format!("HTTP response exceeded {max_bytes} bytes"));
    }
    Ok((status_code, body))
}

fn read_chunked_body<R: Read>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let read = reader
            .read_line(&mut size_line)
            .map_err(|error| error.to_string())?;
        if read == 0 {
            return Err("truncated chunked HTTP body".to_owned());
        }
        let hex_part = size_line
            .trim_end_matches(['\r', '\n'])
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|error| format!("invalid chunk length {hex_part:?}: {error}"))?;
        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(format!("chunked HTTP response exceeded {max_bytes} bytes"));
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader
            .read_exact(&mut out[start..])
            .map_err(|error| error.to_string())?;
        let mut crlf = [0_u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|error| error.to_string())?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_parser_supports_http_https_default_ports_and_ipv6() {
        let http = HttpEndpoint::parse("http://127.0.0.1:8080/api/").expect("http");
        assert!(!http.use_tls);
        assert_eq!(http.host, "127.0.0.1");
        assert_eq!(http.port, 8080);
        assert_eq!(http.host_header, "127.0.0.1:8080");
        assert_eq!(http.base_path, "/api");

        let https = HttpEndpoint::parse("https://mabox-control.a.run.app/").expect("https");
        assert!(https.use_tls);
        assert_eq!(https.host, "mabox-control.a.run.app");
        assert_eq!(https.port, 443);
        assert_eq!(https.host_header, "mabox-control.a.run.app");
        assert_eq!(https.base_path, "");

        let https_custom = HttpEndpoint::parse("https://control.internal:8443/v2").expect("8443");
        assert!(https_custom.use_tls);
        assert_eq!(https_custom.port, 8443);
        assert_eq!(https_custom.host_header, "control.internal:8443");
        assert_eq!(https_custom.base_path, "/v2");

        let ipv6 = HttpEndpoint::parse("https://[::1]:9443").expect("ipv6");
        assert!(ipv6.use_tls);
        assert_eq!(ipv6.host, "::1");
        assert_eq!(ipv6.port, 9443);
        assert_eq!(ipv6.socket_addr_string(), "[::1]:9443");

        assert!(HttpEndpoint::parse("ftp://example.com").is_err());
        assert!(HttpEndpoint::parse("").is_err());
        assert!(HttpEndpoint::parse("http://127.0.0.1:8080/api\r\nX-Injected: 1").is_err());
    }

    #[test]
    fn http_client_rejects_crlf_injection_in_request_line_bearer_and_headers() {
        let ep = HttpEndpoint::parse("http://127.0.0.1:8080").expect("endpoint");
        assert!(
            validate_http_request_parts(&ep, Some("tok"), &[("X-Ok", "1")], "GET", "/v1").is_ok()
        );
        assert!(validate_http_request_parts(&ep, None, &[], "GET\r\nEvil", "/v1").is_err());
        assert!(validate_http_request_parts(&ep, None, &[], "GET", "/v1\r\nX-Evil: 1").is_err());
        assert!(validate_http_request_parts(&ep, None, &[], "GET", "/v1\nX-Evil: 1").is_err());
        assert!(
            validate_http_request_parts(&ep, Some("tok\r\nX-Evil: 1"), &[], "GET", "/v1").is_err()
        );
        assert!(
            validate_http_request_parts(&ep, None, &[("X-Bad\r\n", "1")], "GET", "/v1").is_err()
        );
        assert!(
            validate_http_request_parts(&ep, None, &[("X-Bad", "ok\r\nX-Evil: 1")], "GET", "/v1")
                .is_err()
        );
    }
}
