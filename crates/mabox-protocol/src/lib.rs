//! Versioned, length-delimited messages exchanged with the guest agent.

use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};

/// The first wire version supported by the guest agent.
pub const CURRENT_VERSION: u16 = 1;

/// Maximum encoded frame size accepted by either side of the channel.
pub const MAX_FRAME_BYTES: u32 = 1024 * 1024;

/// One request or response exchanged over vsock.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Frame {
    pub version: u16,
    pub request_id: u64,
    pub payload: Payload,
}

impl Frame {
    /// Creates a frame using the current wire version.
    #[must_use]
    pub fn new(request_id: u64, payload: Payload) -> Self {
        Self {
            version: CURRENT_VERSION,
            request_id,
            payload,
        }
    }
}

/// Guest-agent messages needed by the first runtime milestone.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Payload {
    Exec {
        program: String,
        args: Vec<String>,
        cwd: Option<String>,
    },
    Status,
    Renew {
        requested_until_unix_ms: u64,
    },
    PreparePause,
    Accepted,
    ExecOutput {
        stream: OutputStream,
        data: Vec<u8>,
    },
    ExecFinished {
        exit_code: i32,
    },
    StatusReport {
        state: String,
    },
    Renewed {
        effective_until_unix_ms: u64,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Identifies the stream for an execution output message.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputStream {
    Stdout,
    Stderr,
}

/// Writes one frame with a four-byte big-endian length prefix.
///
/// # Errors
///
/// Returns an I/O error when the frame cannot be serialized, exceeds the
/// configured maximum, or the writer rejects the bytes.
pub fn write_frame<W: Write>(writer: &mut W, frame: &Frame) -> io::Result<()> {
    let encoded = serde_json::to_vec(frame).map_err(invalid_data)?;
    let length = u32::try_from(encoded.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame exceeds u32 length limit",
        )
    })?;
    if length > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame exceeds configured maximum",
        ));
    }
    writer.write_all(&length.to_be_bytes())?;
    writer.write_all(&encoded)
}

/// Reads one frame and validates its size and wire version.
///
/// # Errors
///
/// Returns an I/O error when the input is truncated, malformed, too large, or
/// uses an unsupported wire version.
pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Frame> {
    let mut length_bytes = [0; 4];
    reader.read_exact(&mut length_bytes)?;
    let length = u32::from_be_bytes(length_bytes);
    if length > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame exceeds configured maximum",
        ));
    }

    let mut encoded = vec![0; length as usize];
    reader.read_exact(&mut encoded)?;
    let frame: Frame = serde_json::from_slice(&encoded).map_err(invalid_data)?;
    if frame.version != CURRENT_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported guest-agent protocol version",
        ));
    }
    Ok(frame)
}

fn invalid_data(error: impl std::error::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

#[cfg(test)]
mod tests {
    use super::{Frame, OutputStream, Payload, read_frame, write_frame};

    #[test]
    fn round_trips_a_binary_output_frame() {
        let frame = Frame::new(
            7,
            Payload::ExecOutput {
                stream: OutputStream::Stdout,
                data: vec![0, 1, 2, 3],
            },
        );
        let mut encoded = Vec::new();
        write_frame(&mut encoded, &frame).expect("frame should encode");
        let decoded = read_frame(&mut encoded.as_slice()).expect("frame should decode");
        assert_eq!(decoded, frame);
    }

    #[test]
    fn rejects_an_unsupported_version() {
        let mut encoded = Vec::new();
        let frame = Frame {
            version: 99,
            request_id: 1,
            payload: Payload::Status,
        };
        write_frame(&mut encoded, &frame).expect("encoding itself is valid");
        let error = read_frame(&mut encoded.as_slice()).expect_err("version must be rejected");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }
}
