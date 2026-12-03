//! Versioned, length-delimited messages exchanged with the guest agent.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};

/// The first wire version supported by the guest agent.
pub const CURRENT_VERSION: u16 = 1;

/// Maximum encoded frame size accepted by either side of the channel.
///
/// Sized at 4 MiB so up to 512 KiB of raw binary bytes encoded as JSON integer
/// arrays (`FileData` / `WriteFile`) fit comfortably inside one frame.
pub const MAX_FRAME_BYTES: u32 = 4 * 1024 * 1024;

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

/// Directory entry metadata returned by [`Payload::DirEntries`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DirEntry {
    pub name: String,
    pub is_dir: bool,
    pub is_file: bool,
    pub size_bytes: u64,
    pub mode: u32,
}

/// Guest-agent messages exchanged over vsock.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Payload {
    Exec {
        program: String,
        args: Vec<String>,
        cwd: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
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
    ReadFile {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u64>,
    },
    FileData {
        data: Vec<u8>,
        truncated: bool,
    },
    WriteFile {
        path: String,
        data: Vec<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<u32>,
        #[serde(default)]
        create_parents: bool,
    },
    FileWritten {
        bytes: u64,
    },
    StatPath {
        path: String,
    },
    PathStat {
        exists: bool,
        is_dir: bool,
        is_file: bool,
        size_bytes: u64,
        mode: u32,
    },
    ListDir {
        path: String,
    },
    DirEntries {
        entries: Vec<DirEntry>,
    },
    /// Starts a live bidirectional interactive command/shell session whose
    /// `stdin` is fed by subsequent [`Payload::InteractiveInput`] frames until
    /// [`Payload::InteractiveEof`] or transport closure.
    InteractiveStart {
        program: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env: BTreeMap<String, String>,
    },
    /// Writes raw bytes to an active interactive session's `stdin`.
    InteractiveInput {
        data: Vec<u8>,
    },
    /// Closes `stdin` cleanly on an active interactive session.
    InteractiveEof,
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
    let mut buffer = Vec::with_capacity(256);
    buffer.extend_from_slice(&[0_u8; 4]);
    serde_json::to_writer(&mut buffer, frame).map_err(invalid_data)?;
    let payload_len = buffer.len() - 4;
    let length = u32::try_from(payload_len).map_err(|_| {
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
    buffer[..4].copy_from_slice(&length.to_be_bytes());
    writer.write_all(&buffer)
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
    use std::collections::BTreeMap;

    use super::{DirEntry, Frame, OutputStream, Payload, read_frame, write_frame};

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

    #[test]
    fn write_frame_issues_a_single_write_call() {
        struct CountingWriter {
            bytes: Vec<u8>,
            writes: usize,
        }

        impl std::io::Write for CountingWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.writes += 1;
                self.bytes.extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let frame = Frame::new(42, Payload::Status);
        let mut writer = CountingWriter {
            bytes: Vec::new(),
            writes: 0,
        };
        write_frame(&mut writer, &frame).expect("frame should encode");
        assert_eq!(writer.writes, 1);
        let decoded = read_frame(&mut writer.bytes.as_slice()).expect("frame should decode");
        assert_eq!(decoded, frame);
    }

    #[test]
    fn legacy_exec_json_decodes_cleanly_and_omits_defaults_on_encode() {
        let legacy_json = br#"{"version":1,"request_id":5,"payload":{"kind":"exec","program":"/bin/echo","args":["hi"],"cwd":null}}"#;
        let decoded: Frame =
            serde_json::from_slice(legacy_json).expect("legacy exec JSON must decode");
        assert_eq!(
            decoded,
            Frame::new(
                5,
                Payload::Exec {
                    program: "/bin/echo".to_owned(),
                    args: vec!["hi".to_owned()],
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: None,
                },
            )
        );
        let reencoded = serde_json::to_string(&decoded).expect("re-encode");
        assert!(!reencoded.contains("\"env\""));
        assert!(!reencoded.contains("\"timeout_ms\""));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn round_trips_extended_exec_and_all_fs_variants() {
        let mut env = BTreeMap::new();
        env.insert("FOO".to_owned(), "bar".to_owned());
        env.insert("TOKEN".to_owned(), "mabox_secret_abc".to_owned());

        let payloads = vec![
            Payload::Exec {
                program: "/bin/sh".to_owned(),
                args: vec!["-c".to_owned(), "echo $FOO".to_owned()],
                cwd: Some("/workspace".to_owned()),
                env,
                timeout_ms: Some(5_000),
            },
            Payload::ReadFile {
                path: "/workspace/main.rs".to_owned(),
                max_bytes: Some(4096),
            },
            Payload::ReadFile {
                path: "/workspace/default.txt".to_owned(),
                max_bytes: None,
            },
            Payload::FileData {
                data: vec![0, 255, b'a', b'b'],
                truncated: true,
            },
            Payload::WriteFile {
                path: "/workspace/sub/file.bin".to_owned(),
                data: vec![1, 2, 3, 4],
                mode: Some(0o640),
                create_parents: true,
            },
            Payload::FileWritten { bytes: 4 },
            Payload::StatPath {
                path: "/workspace/sub/file.bin".to_owned(),
            },
            Payload::PathStat {
                exists: true,
                is_dir: false,
                is_file: true,
                size_bytes: 4,
                mode: 0o100_640,
            },
            Payload::ListDir {
                path: "/workspace".to_owned(),
            },
            Payload::DirEntries {
                entries: vec![
                    DirEntry {
                        name: "a.txt".to_owned(),
                        is_dir: false,
                        is_file: true,
                        size_bytes: 12,
                        mode: 0o100_644,
                    },
                    DirEntry {
                        name: "sub".to_owned(),
                        is_dir: true,
                        is_file: false,
                        size_bytes: 4096,
                        mode: 0o040_755,
                    },
                ],
            },
            Payload::InteractiveStart {
                program: "/bin/sh".to_owned(),
                args: vec!["-i".to_owned()],
                cwd: Some("/workspace".to_owned()),
                env: BTreeMap::from([("TERM".to_owned(), "xterm-256color".to_owned())]),
            },
            Payload::InteractiveInput {
                data: b"echo hi\n".to_vec(),
            },
            Payload::InteractiveEof,
        ];

        for (idx, payload) in payloads.into_iter().enumerate() {
            let frame = Frame::new(idx as u64 + 1, payload);
            let mut encoded = Vec::new();
            write_frame(&mut encoded, &frame).expect("frame should encode");
            let decoded = read_frame(&mut encoded.as_slice()).expect("frame should decode");
            assert_eq!(decoded, frame);
        }

        // Verify optional fields default cleanly when omitted in WriteFile / ReadFile JSON.
        let minimal_read: Frame = serde_json::from_str(
            r#"{"version":1,"request_id":99,"payload":{"kind":"read_file","path":"/etc/hosts"}}"#,
        )
        .expect("minimal read_file");
        assert_eq!(
            minimal_read.payload,
            Payload::ReadFile {
                path: "/etc/hosts".to_owned(),
                max_bytes: None,
            }
        );

        let minimal_write: Frame = serde_json::from_str(
            r#"{"version":1,"request_id":100,"payload":{"kind":"write_file","path":"/tmp/a","data":[65]}}"#,
        )
        .expect("minimal write_file");
        assert_eq!(
            minimal_write.payload,
            Payload::WriteFile {
                path: "/tmp/a".to_owned(),
                data: vec![65],
                mode: None,
                create_parents: false,
            }
        );
    }
}
