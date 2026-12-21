//! Minimal zero-dependency-overhead HTTP/1.1 + HTTPS (`rustls`) client for
//! speaking the native `mabox` control-plane API identically against local
//! `mabox dev` (`http://127.0.0.1:8080`) and cloud endpoints (`https://...`).

use std::fmt::{self, Write as _};
use std::io;
use std::sync::Arc;
use std::time::Duration;

use mabox_control::{TlsClientOptions, build_rustls_client_config};
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug)]
pub struct ApiClient {
    scheme: Scheme,
    host: String,
    port: u16,
    base_path: String,
    token: Option<String>,
    tls: Arc<ClientConfig>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Scheme {
    Http,
    Https,
}

#[derive(Debug)]
pub struct ApiError {
    pub status: Option<u16>,
    pub message: String,
}

impl fmt::Display for ApiError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.status {
            Some(status) => write!(formatter, "mabox API ({status}): {}", self.message),
            None => formatter.write_str(&self.message),
        }
    }
}

impl std::error::Error for ApiError {}

impl ApiClient {
    pub fn new(endpoint: &str, token: Option<String>) -> Result<Self, ApiError> {
        let tls_options = TlsClientOptions::from_env().map_err(|message| ApiError {
            status: None,
            message,
        })?;
        Self::new_with_tls(endpoint, token, &tls_options)
    }

    pub fn new_with_tls(
        endpoint: &str,
        token: Option<String>,
        tls_options: &TlsClientOptions,
    ) -> Result<Self, ApiError> {
        let trimmed = endpoint.trim().trim_end_matches('/');
        let (scheme, rest) = if let Some(after) = trimmed.strip_prefix("https://") {
            (Scheme::Https, after)
        } else if let Some(after) = trimmed.strip_prefix("http://") {
            (Scheme::Http, after)
        } else {
            return Err(ApiError {
                status: None,
                message: format!("endpoint must start with http:// or https://: {endpoint}"),
            });
        };

        let (authority, base_path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/').to_owned()),
            None => (rest, String::new()),
        };
        let (host, port) = parse_authority(authority, scheme)?;

        mabox_node::install_default_crypto_provider();
        let tls = build_rustls_client_config(tls_options).map_err(|message| ApiError {
            status: None,
            message,
        })?;

        Ok(Self {
            scheme,
            host,
            port,
            base_path,
            token: token.filter(|value| !value.trim().is_empty()),
            tls,
        })
    }

    pub async fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, ApiError> {
        let body = self
            .request("GET", path, None, None, "application/json")
            .await?;
        serde_json::from_slice(&body).map_err(|error| ApiError {
            status: None,
            message: format!("failed to decode JSON response from GET {path}: {error}"),
        })
    }

    pub async fn get_bytes(&self, path: &str, accept: &str) -> Result<Vec<u8>, ApiError> {
        self.request("GET", path, None, None, accept).await
    }

    pub async fn delete_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, ApiError> {
        let body = self
            .request("DELETE", path, None, None, "application/json")
            .await?;
        serde_json::from_slice(&body).map_err(|error| ApiError {
            status: None,
            message: format!("failed to decode JSON response from DELETE {path}: {error}"),
        })
    }

    pub async fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        payload: &B,
    ) -> Result<T, ApiError> {
        let encoded = serde_json::to_vec(payload).map_err(|error| ApiError {
            status: None,
            message: format!("failed to encode JSON request for POST {path}: {error}"),
        })?;
        let body = self
            .request(
                "POST",
                path,
                Some(&encoded),
                Some("application/json"),
                "application/json",
            )
            .await?;
        serde_json::from_slice(&body).map_err(|error| ApiError {
            status: None,
            message: format!("failed to decode JSON response from POST {path}: {error}"),
        })
    }

    pub async fn put_bytes_json<T: DeserializeOwned>(
        &self,
        path: &str,
        content_type: &str,
        payload: &[u8],
    ) -> Result<T, ApiError> {
        let body = self
            .request(
                "PUT",
                path,
                Some(payload),
                Some(content_type),
                "application/json",
            )
            .await?;
        serde_json::from_slice(&body).map_err(|error| ApiError {
            status: None,
            message: format!("failed to decode JSON response from PUT {path}: {error}"),
        })
    }

    pub async fn get_ndjson<T: DeserializeOwned>(
        &self,
        path: &str,
        mut on_item: impl FnMut(T),
    ) -> Result<(), ApiError> {
        let req_bytes = self.build_raw_request("GET", path, None, None, "application/x-ndjson");
        let tcp = self.connect_tcp().await?;
        match self.scheme {
            Scheme::Http => {
                let mut reader = BufReader::new(tcp);
                reader
                    .get_mut()
                    .write_all(&req_bytes)
                    .await
                    .map_err(|e| io_api_err(&e))?;
                reader.get_mut().flush().await.map_err(|e| io_api_err(&e))?;
                stream_ndjson_response(&mut reader, path, &mut on_item).await
            }
            Scheme::Https => {
                let server_name =
                    ServerName::try_from(self.host.clone()).map_err(|_| ApiError {
                        status: None,
                        message: format!("invalid TLS server name: {}", self.host),
                    })?;
                let connector = TlsConnector::from(Arc::clone(&self.tls));
                let tls_stream = connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(|e| io_api_err(&e))?;
                let mut reader = BufReader::new(tls_stream);
                reader
                    .get_mut()
                    .write_all(&req_bytes)
                    .await
                    .map_err(|e| io_api_err(&e))?;
                reader.get_mut().flush().await.map_err(|e| io_api_err(&e))?;
                stream_ndjson_response(&mut reader, path, &mut on_item).await
            }
        }
    }

    /// Streams a local file directly as an `application/octet-stream` POST
    /// body in 64 KiB chunks (zero full-file RAM buffering) and decodes the
    /// JSON response (Issue #288).
    ///
    /// # Errors
    ///
    /// Returns [`ApiError`] if the file cannot be read, upload fails, or the
    /// server returns a non-2xx status (surfacing HTTP 413 cleanly even on
    /// early connection close).
    pub async fn post_file_stream(
        &self,
        path: &str,
        file_path: &std::path::Path,
    ) -> Result<serde_json::Value, ApiError> {
        let mut file = tokio::fs::File::open(file_path)
            .await
            .map_err(|e| ApiError {
                status: None,
                message: format!("failed to open {}: {e}", file_path.display()),
            })?;
        let file_len = file
            .metadata()
            .await
            .map_err(|e| ApiError {
                status: None,
                message: format!("failed to stat {}: {e}", file_path.display()),
            })?
            .len();

        let headers = self.build_raw_headers(
            "POST",
            path,
            Some(file_len),
            Some("application/octet-stream"),
            "application/json",
        );
        let tcp = self.connect_tcp().await?;
        let (status, resp_body) = match self.scheme {
            Scheme::Http => write_headers_and_stream_file(tcp, &headers, &mut file).await?,
            Scheme::Https => {
                let server_name =
                    ServerName::try_from(self.host.clone()).map_err(|_| ApiError {
                        status: None,
                        message: format!("invalid TLS server name: {}", self.host),
                    })?;
                let connector = TlsConnector::from(Arc::clone(&self.tls));
                let tls_stream = connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(|e| io_api_err(&e))?;
                write_headers_and_stream_file(tls_stream, &headers, &mut file).await?
            }
        };
        if (200..300).contains(&status) {
            serde_json::from_slice(&resp_body).map_err(|error| ApiError {
                status: Some(status),
                message: format!("invalid JSON response from {path}: {error}"),
            })
        } else {
            Err(api_error_from_response(status, &resp_body))
        }
    }

    fn build_raw_headers(
        &self,
        method: &str,
        path: &str,
        content_len: Option<u64>,
        content_type: Option<&str>,
        accept: &str,
    ) -> Vec<u8> {
        let full_path = if self.base_path.is_empty() {
            path.to_owned()
        } else {
            format!("{}{}", self.base_path, path)
        };
        let host_header = if (self.scheme == Scheme::Http && self.port == 80)
            || (self.scheme == Scheme::Https && self.port == 443)
        {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        };
        let mut raw_req = format!(
            "{method} {full_path} HTTP/1.1\r\nHost: {host_header}\r\nAccept: {accept}\r\nConnection: close\r\n"
        );
        if let Some(token) = &self.token {
            raw_req.push_str("Authorization: Bearer ");
            raw_req.push_str(token);
            raw_req.push_str("\r\n");
        }
        if let Some(len) = content_len {
            let ct = content_type.unwrap_or("application/json");
            let _ = write!(raw_req, "Content-Type: {ct}\r\n");
            let _ = write!(raw_req, "Content-Length: {len}\r\n");
        }
        raw_req.push_str("\r\n");
        raw_req.into_bytes()
    }

    fn build_raw_request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        content_type: Option<&str>,
        accept: &str,
    ) -> Vec<u8> {
        let mut req_bytes = self.build_raw_headers(
            method,
            path,
            body.map(|b| u64::try_from(b.len()).unwrap_or(u64::MAX)),
            content_type,
            accept,
        );
        if let Some(payload) = body {
            req_bytes.extend_from_slice(payload);
        }
        req_bytes
    }

    async fn connect_tcp(&self) -> Result<TcpStream, ApiError> {
        let tcp = tokio::time::timeout(
            CONNECT_TIMEOUT,
            TcpStream::connect((self.host.as_str(), self.port)),
        )
        .await
        .map_err(|_| ApiError {
            status: None,
            message: format!(
                "timed out connecting to {}:{}; is `mabox dev` or `mabox-control-server` running?",
                self.host, self.port
            ),
        })?
        .map_err(|error| ApiError {
            status: None,
            message: format!(
                "failed to connect to {}:{}: {error} (start a local server with `mabox dev`)",
                self.host, self.port
            ),
        })?;
        let _ = tcp.set_nodelay(true);
        Ok(tcp)
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        content_type: Option<&str>,
        accept: &str,
    ) -> Result<Vec<u8>, ApiError> {
        let req_bytes = self.build_raw_request(method, path, body, content_type, accept);
        let tcp = self.connect_tcp().await?;

        let (status, resp_body) = match self.scheme {
            Scheme::Http => write_all_or_read_early_response(tcp, &req_bytes).await?,
            Scheme::Https => {
                let server_name =
                    ServerName::try_from(self.host.clone()).map_err(|_| ApiError {
                        status: None,
                        message: format!("invalid TLS server name: {}", self.host),
                    })?;
                let connector = TlsConnector::from(Arc::clone(&self.tls));
                let tls_stream = connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(|e| io_api_err(&e))?;
                write_all_or_read_early_response(tls_stream, &req_bytes).await?
            }
        };

        if (200..300).contains(&status) {
            Ok(resp_body)
        } else {
            Err(api_error_from_response(status, &resp_body))
        }
    }
}

fn api_error_from_response(status: u16, resp_body: &[u8]) -> ApiError {
    let message = serde_json::from_slice::<serde_json::Value>(resp_body)
        .ok()
        .and_then(|val| {
            val.get("error")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| String::from_utf8_lossy(resp_body).trim().to_owned());
    ApiError {
        status: Some(status),
        message: if message.is_empty() {
            format!("HTTP {status}")
        } else {
            message
        },
    }
}

async fn write_all_or_read_early_response<S>(
    stream: S,
    req_bytes: &[u8],
) -> Result<(u16, Vec<u8>), ApiError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    if req_bytes.is_empty() {
        return Err(ApiError {
            status: None,
            message: "empty HTTP request".to_owned(),
        });
    }
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let read_fut = read_http_response(&mut reader);
    tokio::pin!(read_fut);
    let write_fut = async {
        write_half.write_all(req_bytes).await?;
        write_half.flush().await
    };
    tokio::pin!(write_fut);

    tokio::select! {
        biased;
        resp = &mut read_fut => resp.map_err(|e| io_api_err(&e)),
        write_res = &mut write_fut => match write_res {
            Ok(()) => read_fut.await.map_err(|e| io_api_err(&e)),
            Err(err) => {
                if matches!(
                    err.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::WriteZero
                ) && let Ok(resp) = read_fut.await
                {
                    return Ok(resp);
                }
                Err(io_api_err(&err))
            }
        }
    }
}

async fn write_headers_and_stream_file<S>(
    stream: S,
    headers: &[u8],
    file: &mut tokio::fs::File,
) -> Result<(u16, Vec<u8>), ApiError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    if headers.is_empty() {
        return Err(ApiError {
            status: None,
            message: "empty HTTP request headers".to_owned(),
        });
    }
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let read_fut = read_http_response(&mut reader);
    tokio::pin!(read_fut);
    let write_fut = async {
        write_half.write_all(headers).await?;
        tokio::io::copy(file, &mut write_half).await?;
        write_half.flush().await
    };
    tokio::pin!(write_fut);

    tokio::select! {
        biased;
        resp = &mut read_fut => resp.map_err(|e| io_api_err(&e)),
        write_res = &mut write_fut => match write_res {
            Ok(()) => read_fut.await.map_err(|e| io_api_err(&e)),
            Err(err) => {
                if matches!(
                    err.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::WriteZero
                ) && let Ok(resp) = read_fut.await
                {
                    return Ok(resp);
                }
                Err(io_api_err(&err))
            }
        }
    }
}

fn io_api_err(error: &io::Error) -> ApiError {
    ApiError {
        status: None,
        message: error.to_string(),
    }
}

fn api_error_from_body(status: u16, resp_body: &[u8]) -> ApiError {
    let message = serde_json::from_slice::<serde_json::Value>(resp_body)
        .ok()
        .and_then(|val| {
            val.get("error")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| String::from_utf8_lossy(resp_body).trim().to_owned());
    ApiError {
        status: Some(status),
        message: if message.is_empty() {
            format!("HTTP {status}")
        } else {
            message
        },
    }
}

async fn read_http_headers<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> io::Result<(u16, Option<usize>, bool)> {
    let mut line = Vec::with_capacity(256);
    let mut total_header_bytes =
        read_line_limited(reader, &mut line, MAX_HEADER_LINE_BYTES).await?;
    if total_header_bytes == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty HTTP response",
        ));
    }
    let status_line = std::str::from_utf8(&line)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 HTTP status line"))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("malformed HTTP status line: {status_line}"),
            )
        })?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    loop {
        let n = read_line_limited(reader, &mut line, MAX_HEADER_LINE_BYTES).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF in HTTP headers",
            ));
        }
        total_header_bytes = total_header_bytes.saturating_add(n);
        if total_header_bytes > MAX_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP response headers exceed limit",
            ));
        }
        if line.is_empty() {
            break;
        }
        let header = std::str::from_utf8(&line)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 HTTP header"))?;
        if let Some((name, value)) = header.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse::<usize>().ok();
            } else if name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
            {
                chunked = true;
            }
        }
    }
    Ok((status, content_length, chunked))
}

fn emit_ndjson_lines<T: DeserializeOwned>(
    carry: &mut Vec<u8>,
    path: &str,
    on_item: &mut impl FnMut(T),
) -> Result<(), ApiError> {
    while let Some(pos) = carry.iter().position(|&b| b == b'\n') {
        let line_bytes: Vec<u8> = carry.drain(..=pos).collect();
        let trimmed = String::from_utf8_lossy(&line_bytes);
        let trimmed = trimmed.trim();
        if trimmed.is_empty() {
            continue;
        }
        let item: T = serde_json::from_str(trimmed).map_err(|error| ApiError {
            status: None,
            message: format!("invalid NDJSON line from {path}: {error}"),
        })?;
        on_item(item);
    }
    Ok(())
}

async fn stream_ndjson_response<R: AsyncBufRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
    path: &str,
    on_item: &mut impl FnMut(T),
) -> Result<(), ApiError> {
    let (status, content_length, chunked) = read_http_headers(reader)
        .await
        .map_err(|e| io_api_err(&e))?;
    if !(200..300).contains(&status) {
        let body = if chunked {
            read_chunked_body(reader)
                .await
                .map_err(|e| io_api_err(&e))?
        } else if let Some(len) = content_length {
            let mut buf = vec![0_u8; len.min(MAX_BODY_BYTES)];
            reader
                .read_exact(&mut buf)
                .await
                .map_err(|e| io_api_err(&e))?;
            buf
        } else {
            let mut buf = Vec::new();
            reader
                .take(1024 * 1024)
                .read_to_end(&mut buf)
                .await
                .map_err(|e| io_api_err(&e))?;
            buf
        };
        return Err(api_error_from_body(status, &body));
    }

    let mut carry = Vec::new();
    if chunked {
        let mut size_line = Vec::with_capacity(64);
        let mut crlf = [0_u8; 2];
        loop {
            let n = read_line_limited(reader, &mut size_line, MAX_HEADER_LINE_BYTES)
                .await
                .map_err(|e| io_api_err(&e))?;
            if n == 0 {
                break;
            }
            let size_text = std::str::from_utf8(&size_line)
                .map_err(|_| ApiError {
                    status: None,
                    message: "non-UTF-8 chunk size".to_owned(),
                })?
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            let chunk_len = usize::from_str_radix(size_text, 16).map_err(|_| ApiError {
                status: None,
                message: format!("invalid chunk length: {size_text}"),
            })?;
            if chunk_len == 0 {
                let _ = read_line_limited(reader, &mut size_line, MAX_HEADER_LINE_BYTES).await;
                break;
            }
            let mut chunk = vec![0_u8; chunk_len];
            reader
                .read_exact(&mut chunk)
                .await
                .map_err(|e| io_api_err(&e))?;
            reader
                .read_exact(&mut crlf)
                .await
                .map_err(|e| io_api_err(&e))?;
            carry.extend_from_slice(&chunk);
            emit_ndjson_lines(&mut carry, path, on_item)?;
        }
    } else if let Some(len) = content_length {
        let mut buf = vec![0_u8; len.min(MAX_BODY_BYTES)];
        reader
            .read_exact(&mut buf)
            .await
            .map_err(|e| io_api_err(&e))?;
        carry.extend_from_slice(&buf);
        emit_ndjson_lines(&mut carry, path, on_item)?;
    } else {
        let mut chunk = [0_u8; 4096];
        loop {
            let n = reader.read(&mut chunk).await.map_err(|e| io_api_err(&e))?;
            if n == 0 {
                break;
            }
            carry.extend_from_slice(&chunk[..n]);
            emit_ndjson_lines(&mut carry, path, on_item)?;
        }
    }

    if !carry.is_empty() {
        carry.push(b'\n');
        emit_ndjson_lines(&mut carry, path, on_item)?;
    }
    Ok(())
}

fn parse_authority(authority: &str, scheme: Scheme) -> Result<(String, u16), ApiError> {
    let default_port = match scheme {
        Scheme::Http => 80,
        Scheme::Https => 443,
    };
    if authority.is_empty() {
        return Err(ApiError {
            status: None,
            message: "endpoint host must not be empty".to_owned(),
        });
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(ApiError {
                status: None,
                message: format!("invalid IPv6 authority: {authority}"),
            });
        };
        let port = if let Some(port_str) = after.strip_prefix(':') {
            port_str.parse::<u16>().map_err(|_| ApiError {
                status: None,
                message: format!("invalid port in authority: {authority}"),
            })?
        } else if after.is_empty() {
            default_port
        } else {
            return Err(ApiError {
                status: None,
                message: format!("invalid authority: {authority}"),
            });
        };
        return Ok((host.to_owned(), port));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        let port = port_str.parse::<u16>().map_err(|_| ApiError {
            status: None,
            message: format!("invalid port in authority: {authority}"),
        })?;
        return Ok((host.to_owned(), port));
    }
    Ok((authority.to_owned(), default_port))
}

async fn read_http_response<R: AsyncBufRead + Unpin>(reader: &mut R) -> io::Result<(u16, Vec<u8>)> {
    let mut line = Vec::with_capacity(128);
    let read = read_line_limited(reader, &mut line, MAX_HEADER_LINE_BYTES).await?;
    if read == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "server closed connection before status line",
        ));
    }
    let status_line = std::str::from_utf8(&line)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 HTTP status line"))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP status line"))?;

    let mut total_header_bytes = read;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;

    loop {
        let n = read_line_limited(reader, &mut line, MAX_HEADER_LINE_BYTES).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF in HTTP headers",
            ));
        }
        total_header_bytes = total_header_bytes.saturating_add(n);
        if total_header_bytes > MAX_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP response headers exceed limit",
            ));
        }
        if line.is_empty() {
            break;
        }
        let header = std::str::from_utf8(&line)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 HTTP header"))?;
        if let Some((name, value)) = header.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse::<usize>().ok();
            } else if name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
            {
                chunked = true;
            }
        }
    }

    let body = if (100..200).contains(&status) || status == 204 || status == 304 {
        Vec::new()
    } else if chunked {
        read_chunked_body(reader).await?
    } else if let Some(len) = content_length {
        if len > MAX_BODY_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP response body exceeds limit",
            ));
        }
        let mut buf = vec![0_u8; len];
        reader.read_exact(&mut buf).await?;
        buf
    } else {
        let mut buf = Vec::new();
        reader
            .take(u64::try_from(MAX_BODY_BYTES.saturating_add(1)).unwrap_or(u64::MAX))
            .read_to_end(&mut buf)
            .await?;
        if buf.len() > MAX_BODY_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP response body exceeds limit",
            ));
        }
        buf
    };
    Ok((status, body))
}

async fn read_line_limited<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_len: usize,
) -> io::Result<usize> {
    buf.clear();
    let limit = u64::try_from(max_len.saturating_add(1)).unwrap_or(u64::MAX);
    let read = reader.take(limit).read_until(b'\n', buf).await?;
    if read == 0 {
        return Ok(0);
    }
    if buf.last() != Some(&b'\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP header line exceeds limit or truncated",
        ));
    }
    buf.pop();
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(read)
}

async fn read_chunked_body<R: AsyncBufRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    let mut line = Vec::with_capacity(64);
    loop {
        let n = read_line_limited(reader, &mut line, MAX_HEADER_LINE_BYTES).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF in chunked body",
            ));
        }
        let header = std::str::from_utf8(&line)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk header"))?;
        let hex = header.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(hex, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        if size == 0 {
            loop {
                let tn = read_line_limited(reader, &mut line, MAX_HEADER_LINE_BYTES).await?;
                if tn == 0 || line.is_empty() {
                    return Ok(body);
                }
            }
        }
        if body.len().saturating_add(size) > MAX_BODY_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunked response body exceeds limit",
            ));
        }
        let start = body.len();
        body.resize(start + size, 0);
        reader.read_exact(&mut body[start..]).await?;
        let mut crlf = [0_u8; 2];
        reader.read_exact(&mut crlf).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::{Scheme, parse_authority};

    #[test]
    fn parses_ipv4_ipv6_and_default_ports() {
        assert_eq!(
            parse_authority("127.0.0.1:8080", Scheme::Http).expect("ipv4"),
            ("127.0.0.1".to_owned(), 8080)
        );
        assert_eq!(
            parse_authority("api.mabox.dev", Scheme::Https).expect("https default"),
            ("api.mabox.dev".to_owned(), 443)
        );
        assert_eq!(
            parse_authority("[::1]:9000", Scheme::Http).expect("ipv6"),
            ("::1".to_owned(), 9000)
        );
    }

    #[test]
    fn build_raw_headers_and_request_emit_exact_http11_wire_format() {
        let client =
            super::ApiClient::new("http://api.example.com:8080/prefix", Some("tok-1".into()))
                .expect("client");
        let headers = client.build_raw_headers(
            "POST",
            "/v1/templates/blobs",
            Some(123),
            Some("application/octet-stream"),
            "application/json",
        );
        assert_eq!(
            String::from_utf8(headers).expect("utf8 headers"),
            concat!(
                "POST /prefix/v1/templates/blobs HTTP/1.1\r\n",
                "Host: api.example.com:8080\r\n",
                "Accept: application/json\r\n",
                "Connection: close\r\n",
                "Authorization: Bearer tok-1\r\n",
                "Content-Type: application/octet-stream\r\n",
                "Content-Length: 123\r\n",
                "\r\n",
            )
        );

        let default_http = super::ApiClient::new("http://example.com", None).expect("http80");
        let req = default_http.build_raw_request(
            "POST",
            "/v1/exec",
            Some(b"{\"ok\":true}"),
            None,
            "application/json",
        );
        assert_eq!(
            String::from_utf8(req).expect("utf8 req"),
            concat!(
                "POST /v1/exec HTTP/1.1\r\n",
                "Host: example.com\r\n",
                "Accept: application/json\r\n",
                "Connection: close\r\n",
                "Content-Type: application/json\r\n",
                "Content-Length: 11\r\n",
                "\r\n",
                "{\"ok\":true}",
            )
        );

        let get_req = default_http.build_raw_request("GET", "/healthz", None, None, "*/*");
        assert_eq!(
            String::from_utf8(get_req).expect("utf8 get"),
            concat!(
                "GET /healthz HTTP/1.1\r\n",
                "Host: example.com\r\n",
                "Accept: */*\r\n",
                "Connection: close\r\n",
                "\r\n",
            )
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn post_file_stream_uploads_and_surfaces_early_413_without_broken_pipe() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let file_path = std::env::temp_dir().join(format!(
            "mabox-cli-stream-test-{}-{stamp}.bin",
            std::process::id()
        ));
        let payload: Vec<u8> = (0..(256 * 1024))
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        std::fs::write(&file_path, &payload).expect("write test blob");

        // 1. Streaming upload happy path.
        let ok_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let ok_addr = ok_listener.local_addr().expect("addr");
        let expected_payload = payload.clone();
        let ok_server = tokio::spawn(async move {
            let (mut sock, _) = tokio::time::timeout(Duration::from_secs(2), ok_listener.accept())
                .await
                .expect("accept timeout")
                .expect("accept");
            let expected_len = expected_payload.len();
            let mut req_buf = Vec::with_capacity(expected_len + 512);
            let mut tmp = [0_u8; 8192];
            let mut header_end = None;
            let mut invalid_prefix = false;
            loop {
                let Ok(read_res) =
                    tokio::time::timeout(Duration::from_secs(2), sock.read(&mut tmp)).await
                else {
                    break;
                };
                let n = read_res.expect("read");
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&tmp[..n]);
                if req_buf.len() >= 5 && !req_buf.starts_with(b"POST ") {
                    invalid_prefix = true;
                    break;
                }
                if header_end.is_none()
                    && let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                }
                if let Some(body_start) = header_end
                    && req_buf.len() - body_start >= expected_len
                {
                    break;
                }
            }
            if invalid_prefix || header_end.is_none() {
                let _ = sock
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                return;
            }
            let body_start = header_end.expect("headers");
            assert_eq!(req_buf.len() - body_start, expected_len);
            assert_eq!(
                &req_buf[body_start..body_start + expected_len],
                expected_payload.as_slice()
            );
            let resp_body = r#"{"blob_ref":"blob://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size_bytes":262144}"#;
            let resp = format!(
                "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            sock.write_all(resp.as_bytes()).await.expect("write");
        });

        let ok_client =
            super::ApiClient::new(&format!("http://127.0.0.1:{}", ok_addr.port()), None)
                .expect("client");
        let ok_res = tokio::time::timeout(
            Duration::from_secs(5),
            ok_client.post_file_stream("/v1/templates/blobs", &file_path),
        )
        .await
        .expect("upload timeout")
        .expect("upload ok");
        assert_eq!(ok_res["size_bytes"].as_u64(), Some(262_144));
        ok_server.await.expect("server join");

        // 2. Early 413 rejection before body finishes must return status 413, not Broken pipe.
        let reject_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let reject_addr = reject_listener.local_addr().expect("addr");
        let reject_server = tokio::spawn(async move {
            let Ok(Ok((mut sock, _))) =
                tokio::time::timeout(Duration::from_secs(2), reject_listener.accept()).await
            else {
                return;
            };
            let mut hdr = [0_u8; 512];
            let _ = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut hdr)).await;
            let resp_body = r#"{"error":"template blob exceeds maximum allowed size"}"#;
            let resp = format!(
                "HTTP/1.1 413 Payload Too Large\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        });

        // Use a larger file so client writes hit the closed socket after headers.
        let big_file_path = std::env::temp_dir().join(format!(
            "mabox-cli-stream-big-{}-{stamp}.bin",
            std::process::id()
        ));
        std::fs::write(&big_file_path, vec![0x5A_u8; 2 * 1024 * 1024]).expect("write big");
        let reject_client =
            super::ApiClient::new(&format!("http://127.0.0.1:{}", reject_addr.port()), None)
                .expect("client");
        let err = tokio::time::timeout(
            Duration::from_secs(5),
            reject_client.post_file_stream("/v1/templates/blobs", &big_file_path),
        )
        .await
        .expect("reject upload timeout")
        .expect_err("must return 413 error");
        assert_eq!(err.status, Some(413), "got error: {err}");
        assert!(err.message.contains("maximum allowed size"), "got: {err}");
        reject_server.await.expect("reject server join");

        let _ = std::fs::remove_file(&file_path);
        let _ = std::fs::remove_file(&big_file_path);
    }
}
