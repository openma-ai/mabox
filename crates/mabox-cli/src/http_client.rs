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
        let body = self.request("GET", path, None, "application/json").await?;
        serde_json::from_slice(&body).map_err(|error| ApiError {
            status: None,
            message: format!("failed to decode JSON response from GET {path}: {error}"),
        })
    }

    pub async fn delete_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, ApiError> {
        let body = self
            .request("DELETE", path, None, "application/json")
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
            .request("POST", path, Some(&encoded), "application/json")
            .await?;
        serde_json::from_slice(&body).map_err(|error| ApiError {
            status: None,
            message: format!("failed to decode JSON response from POST {path}: {error}"),
        })
    }

    pub async fn get_ndjson<T: DeserializeOwned>(
        &self,
        path: &str,
        mut on_item: impl FnMut(T),
    ) -> Result<(), ApiError> {
        let body = self
            .request("GET", path, None, "application/x-ndjson")
            .await?;
        let text = String::from_utf8_lossy(&body);
        for line in text.lines() {
            let trimmed = line.trim();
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

    #[allow(clippy::too_many_lines)]
    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        accept: &str,
    ) -> Result<Vec<u8>, ApiError> {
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
        let payload = body.unwrap_or(&[]);
        let mut raw_req = format!(
            "{method} {full_path} HTTP/1.1\r\nHost: {host_header}\r\nAccept: {accept}\r\nConnection: close\r\n"
        );
        if let Some(token) = &self.token {
            raw_req.push_str("Authorization: Bearer ");
            raw_req.push_str(token);
            raw_req.push_str("\r\n");
        }
        if body.is_some() {
            raw_req.push_str("Content-Type: application/json\r\n");
            let _ = write!(raw_req, "Content-Length: {}\r\n", payload.len());
        }
        raw_req.push_str("\r\n");
        let mut req_bytes = raw_req.into_bytes();
        req_bytes.extend_from_slice(payload);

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

        let (status, resp_body) = match self.scheme {
            Scheme::Http => {
                let mut reader = BufReader::new(tcp);
                reader
                    .get_mut()
                    .write_all(&req_bytes)
                    .await
                    .map_err(|e| io_api_err(&e))?;
                reader.get_mut().flush().await.map_err(|e| io_api_err(&e))?;
                read_http_response(&mut reader)
                    .await
                    .map_err(|e| io_api_err(&e))?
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
                read_http_response(&mut reader)
                    .await
                    .map_err(|e| io_api_err(&e))?
            }
        };

        if (200..300).contains(&status) {
            Ok(resp_body)
        } else {
            let message = serde_json::from_slice::<serde_json::Value>(&resp_body)
                .ok()
                .and_then(|val| {
                    val.get("error")
                        .and_then(serde_json::Value::as_str)
                        .map(ToOwned::to_owned)
                })
                .unwrap_or_else(|| String::from_utf8_lossy(&resp_body).trim().to_owned());
            Err(ApiError {
                status: Some(status),
                message: if message.is_empty() {
                    format!("HTTP {status}")
                } else {
                    message
                },
            })
        }
    }
}

fn io_api_err(error: &io::Error) -> ApiError {
    ApiError {
        status: None,
        message: error.to_string(),
    }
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
}
