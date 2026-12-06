//! Clean 3-pipe binary framing for `GET /_mabox/agent/{sandbox}/stdio` `WebSockets` (ADR-020).
//!
//! Each RFC 6455 Binary frame carries a 1-byte channel prefix followed by raw
//! payload bytes, preserving 8-bit cleanliness and strict separation between
//! structured `stdout` (e.g. ACP JSON-RPC 2.0 NDJSON) and diagnostic `stderr`
//! without PTY CR/LF mangling or terminal escape codes.

use std::fmt;

/// Client -> Sandbox raw `stdin` bytes (`[0x00, payload...]`).
pub const STDIO_CH_STDIN: u8 = 0x00;
/// Sandbox -> Client raw `stdout` bytes (`[0x01, payload...]`).
pub const STDIO_CH_STDOUT: u8 = 0x01;
/// Sandbox -> Client raw `stderr` bytes (`[0x02, payload...]`).
pub const STDIO_CH_STDERR: u8 = 0x02;
/// Client -> Sandbox half-close `stdin` EOF (`[0x03]`).
pub const STDIO_CH_STDIN_EOF: u8 = 0x03;
/// Sandbox -> Client process exit status (`[0x04, i32 big-endian]`).
pub const STDIO_CH_EXIT: u8 = 0x04;
/// Sandbox -> Client transport/agent error message (`[0x05, utf8...]`).
pub const STDIO_CH_ERROR: u8 = 0x05;

/// Decoded 3-pipe WebSocket binary frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StdioFrame {
    Stdin(Vec<u8>),
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    StdinEof,
    Exit(i32),
    Error(String),
}

/// Wire framing errors returned by [`decode_stdio_frame`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StdioFrameError {
    EmptyFrame,
    UnknownChannel(u8),
    InvalidExitPayloadLen(usize),
}

impl fmt::Display for StdioFrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyFrame => f.write_str("empty stdio websocket frame"),
            Self::UnknownChannel(ch) => write!(f, "unknown stdio channel tag 0x{ch:02x}"),
            Self::InvalidExitPayloadLen(len) => {
                write!(f, "invalid stdio exit payload length {len} (expected 4)")
            }
        }
    }
}

impl std::error::Error for StdioFrameError {}

/// Encodes a [`StdioFrame`] into a single RFC 6455 Binary frame payload.
#[must_use]
pub fn encode_stdio_frame(frame: &StdioFrame) -> Vec<u8> {
    match frame {
        StdioFrame::Stdin(data) => encode_prefixed(STDIO_CH_STDIN, data),
        StdioFrame::Stdout(data) => encode_prefixed(STDIO_CH_STDOUT, data),
        StdioFrame::Stderr(data) => encode_prefixed(STDIO_CH_STDERR, data),
        StdioFrame::StdinEof => vec![STDIO_CH_STDIN_EOF],
        StdioFrame::Exit(code) => {
            let mut out = Vec::with_capacity(5);
            out.push(STDIO_CH_EXIT);
            out.extend_from_slice(&code.to_be_bytes());
            out
        }
        StdioFrame::Error(msg) => encode_prefixed(STDIO_CH_ERROR, msg.as_bytes()),
    }
}

fn encode_prefixed(channel: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + payload.len());
    out.push(channel);
    out.extend_from_slice(payload);
    out
}

/// Decodes a single RFC 6455 Binary frame payload into a [`StdioFrame`].
///
/// # Errors
///
/// Returns [`StdioFrameError`] when the frame is empty, carries an unknown
/// channel tag, or has a malformed exit code payload.
pub fn decode_stdio_frame(payload: &[u8]) -> Result<StdioFrame, StdioFrameError> {
    let (&tag, rest) = payload.split_first().ok_or(StdioFrameError::EmptyFrame)?;
    match tag {
        STDIO_CH_STDIN => Ok(StdioFrame::Stdin(rest.to_vec())),
        STDIO_CH_STDOUT => Ok(StdioFrame::Stdout(rest.to_vec())),
        STDIO_CH_STDERR => Ok(StdioFrame::Stderr(rest.to_vec())),
        STDIO_CH_STDIN_EOF => Ok(StdioFrame::StdinEof),
        STDIO_CH_EXIT => {
            let bytes: [u8; 4] = rest
                .try_into()
                .map_err(|_| StdioFrameError::InvalidExitPayloadLen(rest.len()))?;
            Ok(StdioFrame::Exit(i32::from_be_bytes(bytes)))
        }
        STDIO_CH_ERROR => Ok(StdioFrame::Error(
            String::from_utf8_lossy(rest).into_owned(),
        )),
        other => Err(StdioFrameError::UnknownChannel(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdio_frames_round_trip_cleanly_including_binary_and_negative_exit() {
        let cases = vec![
            StdioFrame::Stdin(b"{\"jsonrpc\":\"2.0\"}\n".to_vec()),
            StdioFrame::Stdout(vec![0x00, 0xFF, b'\r', b'\n', 0x7F]),
            StdioFrame::Stderr(b"warning: cache miss\n".to_vec()),
            StdioFrame::StdinEof,
            StdioFrame::Exit(0),
            StdioFrame::Exit(-15),
            StdioFrame::Error("process killed".to_owned()),
        ];
        for frame in cases {
            let wire = encode_stdio_frame(&frame);
            let decoded = decode_stdio_frame(&wire).expect("decode valid frame");
            assert_eq!(decoded, frame);
        }

        assert_eq!(decode_stdio_frame(&[]), Err(StdioFrameError::EmptyFrame));
        assert_eq!(
            decode_stdio_frame(&[0x7F]),
            Err(StdioFrameError::UnknownChannel(0x7F))
        );
        assert_eq!(
            decode_stdio_frame(&[STDIO_CH_EXIT, 0x00, 0x01]),
            Err(StdioFrameError::InvalidExitPayloadLen(2))
        );
    }
}
