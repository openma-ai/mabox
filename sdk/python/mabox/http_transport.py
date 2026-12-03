"""Zero-dependency HTTP/1.1 + HTTPS/mTLS + chunked NDJSON streaming transports
for both synchronous (`http.client`) and native `asyncio` (`asyncio.open_connection`) clients."""

from __future__ import annotations

import asyncio
import http.client
import json
import os
import ssl
from typing import Any, AsyncIterator, Dict, Iterator, Mapping, Optional, Tuple
from urllib.parse import urlsplit

from .errors import MaboxApiError, MaboxError


def build_ssl_context(
    *,
    ca_file: Optional[str] = None,
    client_cert_file: Optional[str] = None,
    client_key_file: Optional[str] = None,
) -> ssl.SSLContext:
    """Constructs a TLS/mTLS `ssl.SSLContext` honoring `MABOX_TLS_*` env vars."""
    ca = ca_file or os.environ.get("MABOX_TLS_CA_FILE") or None
    cert = client_cert_file or os.environ.get("MABOX_TLS_CLIENT_CERT_FILE") or None
    key = client_key_file or os.environ.get("MABOX_TLS_CLIENT_KEY_FILE") or None

    ctx = ssl.create_default_context(cafile=ca)
    if cert:
        ctx.load_cert_chain(certfile=cert, keyfile=key)
    return ctx


def _parse_endpoint(base_url: str, path: str) -> Tuple[str, str, int, str]:
    parsed = urlsplit(base_url.rstrip("/"))
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise MaboxError(f"unsupported endpoint scheme {scheme!r}; expected http or https")
    host = parsed.hostname
    if not host:
        raise MaboxError(f"missing hostname in endpoint {base_url!r}")
    port = parsed.port or (443 if scheme == "https" else 80)
    prefix = parsed.path.rstrip("/")
    full_path = f"{prefix}{path}" if path.startswith("/") else f"{prefix}/{path}"
    return scheme, host, port, full_path


def _extract_error_message(raw_bytes: bytes) -> str:
    text = raw_bytes.decode("utf-8", errors="replace").strip()
    if not text:
        return "empty error response"
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict) and isinstance(parsed.get("error"), str):
            return parsed["error"]
    except ValueError:
        pass
    return text


def sync_request_raw(
    base_url: str,
    method: str,
    path: str,
    *,
    headers: Optional[Mapping[str, str]] = None,
    body: Optional[bytes] = None,
    timeout: float = 60.0,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> Tuple[int, Dict[str, str], bytes]:
    """Executes one synchronous HTTP/HTTPS request and returns `(status, headers, body)`."""
    scheme, host, port, full_path = _parse_endpoint(base_url, path)
    conn: http.client.HTTPConnection
    if scheme == "https":
        conn = http.client.HTTPSConnection(
            host, port, timeout=timeout, context=ssl_context or build_ssl_context()
        )
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)

    req_headers = dict(headers or {})
    req_headers.setdefault("Connection", "close")
    try:
        conn.request(method.upper(), full_path, body=body, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw
    finally:
        conn.close()


def sync_request_json(
    base_url: str,
    method: str,
    path: str,
    *,
    headers: Optional[Mapping[str, str]] = None,
    payload: Optional[Any] = None,
    timeout: float = 60.0,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> Any:
    """Executes one synchronous JSON HTTP request, raising `MaboxApiError` on non-2xx."""
    req_headers = dict(headers or {})
    body: Optional[bytes] = None
    if payload is not None:
        req_headers.setdefault("content-type", "application/json")
        body = json.dumps(payload).encode("utf-8")
    status, _, raw = sync_request_raw(
        base_url,
        method,
        path,
        headers=req_headers,
        body=body,
        timeout=timeout,
        ssl_context=ssl_context,
    )
    if not (200 <= status < 300):
        raise MaboxApiError(status, _extract_error_message(raw))
    if not raw.strip():
        return {}
    return json.loads(raw.decode("utf-8"))


def sync_request_bytes(
    base_url: str,
    method: str,
    path: str,
    *,
    headers: Optional[Mapping[str, str]] = None,
    body: Optional[bytes] = None,
    timeout: float = 120.0,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> bytes:
    """Executes one synchronous binary HTTP request, raising `MaboxApiError` on non-2xx."""
    status, _, raw = sync_request_raw(
        base_url,
        method,
        path,
        headers=headers,
        body=body,
        timeout=timeout,
        ssl_context=ssl_context,
    )
    if not (200 <= status < 300):
        raise MaboxApiError(status, _extract_error_message(raw))
    return raw


def sync_stream_ndjson(
    base_url: str,
    method: str,
    path: str,
    *,
    headers: Optional[Mapping[str, str]] = None,
    payload: Optional[Any] = None,
    timeout: float = 120.0,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> Iterator[Dict[str, Any]]:
    """Streams newline-delimited JSON objects synchronously as chunks arrive."""
    scheme, host, port, full_path = _parse_endpoint(base_url, path)
    conn: http.client.HTTPConnection
    if scheme == "https":
        conn = http.client.HTTPSConnection(
            host, port, timeout=timeout, context=ssl_context or build_ssl_context()
        )
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)

    req_headers = dict(headers or {})
    req_headers.setdefault("accept", "application/x-ndjson")
    req_headers.setdefault("Connection", "close")
    body: Optional[bytes] = None
    if payload is not None:
        req_headers.setdefault("content-type", "application/json")
        body = json.dumps(payload).encode("utf-8")

    try:
        conn.request(method.upper(), full_path, body=body, headers=req_headers)
        resp = conn.getresponse()
        if resp.status in (404, 405):
            _ = resp.read()
            raise MaboxError("stream_unavailable")
        if not (200 <= resp.status < 300):
            raise MaboxApiError(resp.status, _extract_error_message(resp.read()))

        # Read incrementally line-by-line (handles both chunked and identity streams).
        while True:
            raw_line = resp.readline()
            if not raw_line:
                break
            trimmed = raw_line.decode("utf-8", errors="replace").strip()
            if trimmed:
                yield json.loads(trimmed)
    finally:
        conn.close()


async def _async_open_http(
    base_url: str,
    method: str,
    path: str,
    *,
    headers: Optional[Mapping[str, str]] = None,
    body: Optional[bytes] = None,
    timeout: float = 60.0,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> Tuple[int, Dict[str, str], asyncio.StreamReader, asyncio.StreamWriter]:
    scheme, host, port, full_path = _parse_endpoint(base_url, path)
    ssl_arg = (ssl_context or build_ssl_context()) if scheme == "https" else None
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port, ssl=ssl_arg, server_hostname=host if ssl_arg else None),
        timeout=timeout,
    )

    host_header = host if (scheme == "http" and port == 80) or (scheme == "https" and port == 443) else f"{host}:{port}"
    req_headers = {k.lower(): v for k, v in (headers or {}).items()}
    req_headers.setdefault("host", host_header)
    req_headers.setdefault("connection", "close")
    if body is not None:
        req_headers["content-length"] = str(len(body))
    elif method.upper() in ("POST", "PUT", "PATCH"):
        req_headers.setdefault("content-length", "0")

    lines = [f"{method.upper()} {full_path} HTTP/1.1"]
    for k, v in req_headers.items():
        if "\r" in k or "\n" in k or "\r" in v or "\n" in v:
            writer.close()
            raise MaboxError("header contains illegal CR/LF")
        lines.append(f"{k}: {v}")
    head_bytes = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8")

    try:
        writer.write(head_bytes)
        if body:
            writer.write(body)
        await asyncio.wait_for(writer.drain(), timeout=timeout)

        status_line = await asyncio.wait_for(reader.readline(), timeout=timeout)
        if not status_line:
            raise MaboxError("unexpected EOF reading HTTP status line")
        parts = status_line.decode("latin-1").strip().split(" ", 2)
        if len(parts) < 2 or not parts[1].isdigit():
            raise MaboxError(f"malformed HTTP status line: {status_line!r}")
        status = int(parts[1])

        resp_headers: Dict[str, str] = {}
        while True:
            hdr_line = await asyncio.wait_for(reader.readline(), timeout=timeout)
            if not hdr_line or hdr_line in (b"\r\n", b"\n"):
                break
            decoded = hdr_line.decode("latin-1").rstrip("\r\n")
            if ":" in decoded:
                hk, hv = decoded.split(":", 1)
                resp_headers[hk.strip().lower()] = hv.strip()
        return status, resp_headers, reader, writer
    except Exception:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        raise


async def _async_iter_body_chunks(
    reader: asyncio.StreamReader,
    resp_headers: Mapping[str, str],
    timeout: float,
) -> AsyncIterator[bytes]:
    te = resp_headers.get("transfer-encoding", "").lower()
    if "chunked" in te:
        while True:
            size_line = await asyncio.wait_for(reader.readline(), timeout=timeout)
            if not size_line:
                break
            size_hex = size_line.decode("latin-1").split(";", 1)[0].strip()
            if not size_hex:
                continue
            chunk_len = int(size_hex, 16)
            if chunk_len == 0:
                # Consume trailing CRLF / trailer headers.
                while True:
                    trailer = await asyncio.wait_for(reader.readline(), timeout=timeout)
                    if not trailer or trailer in (b"\r\n", b"\n"):
                        break
                break
            data = await asyncio.wait_for(reader.readexactly(chunk_len), timeout=timeout)
            # Trailing CRLF after chunk payload
            _ = await asyncio.wait_for(reader.readline(), timeout=timeout)
            if data:
                yield data
    elif "content-length" in resp_headers:
        remaining = int(resp_headers["content-length"])
        while remaining > 0:
            chunk = await asyncio.wait_for(
                reader.read(min(remaining, 65536)), timeout=timeout
            )
            if not chunk:
                break
            remaining -= len(chunk)
            yield chunk
    else:
        while True:
            chunk = await asyncio.wait_for(reader.read(65536), timeout=timeout)
            if not chunk:
                break
            yield chunk


async def async_request_raw(
    base_url: str,
    method: str,
    path: str,
    *,
    headers: Optional[Mapping[str, str]] = None,
    body: Optional[bytes] = None,
    timeout: float = 60.0,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> Tuple[int, Dict[str, str], bytes]:
    """Executes one native `asyncio` HTTP/HTTPS request and returns `(status, headers, body)`."""
    status, resp_headers, reader, writer = await _async_open_http(
        base_url,
        method,
        path,
        headers=headers,
        body=body,
        timeout=timeout,
        ssl_context=ssl_context,
    )
    try:
        chunks = []
        async for chunk in _async_iter_body_chunks(reader, resp_headers, timeout):
            chunks.append(chunk)
        return status, resp_headers, b"".join(chunks)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def async_request_json(
    base_url: str,
    method: str,
    path: str,
    *,
    headers: Optional[Mapping[str, str]] = None,
    payload: Optional[Any] = None,
    timeout: float = 60.0,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> Any:
    """Executes one native `asyncio` JSON HTTP request, raising `MaboxApiError` on non-2xx."""
    req_headers = dict(headers or {})
    body: Optional[bytes] = None
    if payload is not None:
        req_headers.setdefault("content-type", "application/json")
        body = json.dumps(payload).encode("utf-8")
    status, _, raw = await async_request_raw(
        base_url,
        method,
        path,
        headers=req_headers,
        body=body,
        timeout=timeout,
        ssl_context=ssl_context,
    )
    if not (200 <= status < 300):
        raise MaboxApiError(status, _extract_error_message(raw))
    if not raw.strip():
        return {}
    return json.loads(raw.decode("utf-8"))


async def async_request_bytes(
    base_url: str,
    method: str,
    path: str,
    *,
    headers: Optional[Mapping[str, str]] = None,
    body: Optional[bytes] = None,
    timeout: float = 120.0,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> bytes:
    """Executes one native `asyncio` binary HTTP request, raising `MaboxApiError` on non-2xx."""
    status, _, raw = await async_request_raw(
        base_url,
        method,
        path,
        headers=headers,
        body=body,
        timeout=timeout,
        ssl_context=ssl_context,
    )
    if not (200 <= status < 300):
        raise MaboxApiError(status, _extract_error_message(raw))
    return raw


async def async_stream_ndjson(
    base_url: str,
    method: str,
    path: str,
    *,
    headers: Optional[Mapping[str, str]] = None,
    payload: Optional[Any] = None,
    timeout: float = 120.0,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> AsyncIterator[Dict[str, Any]]:
    """Streams newline-delimited JSON objects natively over `asyncio` as chunks arrive."""
    req_headers = dict(headers or {})
    req_headers.setdefault("accept", "application/x-ndjson")
    body: Optional[bytes] = None
    if payload is not None:
        req_headers.setdefault("content-type", "application/json")
        body = json.dumps(payload).encode("utf-8")

    status, resp_headers, reader, writer = await _async_open_http(
        base_url,
        method,
        path,
        headers=req_headers,
        body=body,
        timeout=timeout,
        ssl_context=ssl_context,
    )
    try:
        if status in (404, 405):
            raise MaboxError("stream_unavailable")
        if not (200 <= status < 300):
            err_chunks = []
            async for c in _async_iter_body_chunks(reader, resp_headers, timeout):
                err_chunks.append(c)
            raise MaboxApiError(status, _extract_error_message(b"".join(err_chunks)))

        carry = ""
        async for chunk in _async_iter_body_chunks(reader, resp_headers, timeout):
            carry += chunk.decode("utf-8", errors="replace")
            lines = carry.splitlines(keepends=True)
            carry = ""
            for line in lines:
                if line.endswith("\n") or line.endswith("\r"):
                    trimmed = line.strip()
                    if trimmed:
                        yield json.loads(trimmed)
                else:
                    carry = line
        if carry.strip():
            yield json.loads(carry.strip())
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
