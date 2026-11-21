//! Guest-side command execution for the first mabox runtime milestone.

use std::io::{self, Read, Write};
use std::process::Command;

use mabox_protocol::{Frame, OutputStream, Payload, read_frame, write_frame};

/// Guest agent implementation with bounded command output.
#[derive(Clone, Debug)]
pub struct GuestAgent {
    max_output_bytes: usize,
}

impl Default for GuestAgent {
    fn default() -> Self {
        Self {
            max_output_bytes: 16 * 1024 * 1024,
        }
    }
}

impl GuestAgent {
    /// Creates an agent with a maximum combined stdout and stderr size.
    #[must_use]
    pub fn with_max_output_bytes(max_output_bytes: usize) -> Self {
        Self { max_output_bytes }
    }

    /// Handles one request frame and writes the corresponding response frames.
    ///
    /// The transport is deliberately generic. The production entrypoint can
    /// provide a Linux `AF_VSOCK` stream, while unit tests can use any reader
    /// and writer pair.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when framing fails or the response cannot be sent.
    pub fn serve_one<R: Read, W: Write>(&self, reader: &mut R, writer: &mut W) -> io::Result<()> {
        let request = read_frame(reader)?;
        match request.payload {
            Payload::Exec { program, args, cwd } => {
                self.handle_exec(request.request_id, program, args, cwd, writer)
            }
            Payload::Status => write_frame(
                writer,
                &Frame::new(
                    request.request_id,
                    Payload::StatusReport {
                        state: "running".to_owned(),
                    },
                ),
            ),
            // Lease authority remains in the control plane. The guest agent
            // must not extend its own deadline without a controller decision.
            Payload::Renew { .. } => write_frame(
                writer,
                &Frame::new(
                    request.request_id,
                    Payload::Error {
                        code: "renew_requires_control_plane".to_owned(),
                        message: "lease renewal must be requested through the control plane"
                            .to_owned(),
                    },
                ),
            ),
            // This is an explicit quiesce barrier for a host-side snapshot.
            // The guest command path is already synchronous, so accepting the
            // barrier is the minimum safe semantic until a workload-specific
            // flush hook is added.
            Payload::PreparePause => {
                write_frame(writer, &Frame::new(request.request_id, Payload::Accepted))
            }
            _ => write_frame(
                writer,
                &Frame::new(
                    request.request_id,
                    Payload::Error {
                        code: "invalid_request".to_owned(),
                        message: "the guest agent accepts requests only".to_owned(),
                    },
                ),
            ),
        }
    }

    fn handle_exec<W: Write>(
        &self,
        request_id: u64,
        program: String,
        args: Vec<String>,
        cwd: Option<String>,
        writer: &mut W,
    ) -> io::Result<()> {
        write_frame(writer, &Frame::new(request_id, Payload::Accepted))?;

        let mut command = Command::new(program);
        command.args(args);
        if let Some(cwd) = cwd {
            command.current_dir(cwd);
        }

        let output = match command.output() {
            Ok(output) => output,
            Err(error) => {
                return write_frame(
                    writer,
                    &Frame::new(
                        request_id,
                        Payload::Error {
                            code: "exec_failed".to_owned(),
                            message: error.to_string(),
                        },
                    ),
                );
            }
        };

        let (stdout, stderr) = truncate_output(output.stdout, output.stderr, self.max_output_bytes);
        if !stdout.is_empty() {
            write_frame(
                writer,
                &Frame::new(
                    request_id,
                    Payload::ExecOutput {
                        stream: OutputStream::Stdout,
                        data: stdout,
                    },
                ),
            )?;
        }
        if !stderr.is_empty() {
            write_frame(
                writer,
                &Frame::new(
                    request_id,
                    Payload::ExecOutput {
                        stream: OutputStream::Stderr,
                        data: stderr,
                    },
                ),
            )?;
        }
        write_frame(
            writer,
            &Frame::new(
                request_id,
                Payload::ExecFinished {
                    exit_code: output.status.code().unwrap_or(128),
                },
            ),
        )
    }
}

fn truncate_output(stdout: Vec<u8>, stderr: Vec<u8>, max_bytes: usize) -> (Vec<u8>, Vec<u8>) {
    if max_bytes == 0 {
        return (Vec::new(), Vec::new());
    }

    let stdout_len = stdout.len().min(max_bytes);
    let stderr_budget = max_bytes.saturating_sub(stdout_len);
    let stderr_len = stderr.len().min(stderr_budget);
    (
        stdout.into_iter().take(stdout_len).collect(),
        stderr.into_iter().take(stderr_len).collect(),
    )
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::GuestAgent;
    use mabox_protocol::{Frame, OutputStream, Payload, read_frame, write_frame};

    #[test]
    fn executes_command_and_streams_result_frames() {
        let mut request = Vec::new();
        write_frame(
            &mut request,
            &Frame::new(
                9,
                Payload::Exec {
                    program: "/bin/echo".to_owned(),
                    args: vec!["hello".to_owned()],
                    cwd: None,
                },
            ),
        )
        .expect("request should encode");
        let mut input = Cursor::new(request);
        let mut output = Vec::new();

        GuestAgent::default()
            .serve_one(&mut input, &mut output)
            .expect("guest agent should serve request");

        let mut response = Cursor::new(output);
        assert_eq!(
            read_frame(&mut response)
                .expect("accepted frame should decode")
                .payload,
            Payload::Accepted
        );
        assert_eq!(
            read_frame(&mut response)
                .expect("output frame should decode")
                .payload,
            Payload::ExecOutput {
                stream: OutputStream::Stdout,
                data: b"hello\n".to_vec(),
            }
        );
        assert_eq!(
            read_frame(&mut response)
                .expect("finished frame should decode")
                .payload,
            Payload::ExecFinished { exit_code: 0 }
        );
    }

    #[test]
    fn reports_missing_program_without_panicking() {
        let mut request = Vec::new();
        write_frame(
            &mut request,
            &Frame::new(
                10,
                Payload::Exec {
                    program: "/missing/program".to_owned(),
                    args: Vec::new(),
                    cwd: None,
                },
            ),
        )
        .expect("request should encode");
        let mut input = Cursor::new(request);
        let mut output = Vec::new();
        GuestAgent::default()
            .serve_one(&mut input, &mut output)
            .expect("guest agent should return an error frame");

        let mut response = Cursor::new(output);
        assert_eq!(
            read_frame(&mut response)
                .expect("accepted frame should decode")
                .payload,
            Payload::Accepted
        );
        assert!(matches!(
            read_frame(&mut response).expect("error frame should decode").payload,
            Payload::Error { code, .. } if code == "exec_failed"
        ));
    }

    #[test]
    fn bounds_combined_output() {
        let mut request = Vec::new();
        write_frame(
            &mut request,
            &Frame::new(
                11,
                Payload::Exec {
                    program: "/bin/sh".to_owned(),
                    args: vec!["-c".to_owned(), "printf 123456789".to_owned()],
                    cwd: None,
                },
            ),
        )
        .expect("request should encode");
        let mut input = Cursor::new(request);
        let mut output = Vec::new();
        GuestAgent::with_max_output_bytes(4)
            .serve_one(&mut input, &mut output)
            .expect("guest agent should serve request");

        let mut response = Cursor::new(output);
        let _ = read_frame(&mut response).expect("accepted frame should decode");
        let output_frame = read_frame(&mut response).expect("output frame should decode");
        assert_eq!(
            output_frame.payload,
            Payload::ExecOutput {
                stream: OutputStream::Stdout,
                data: b"1234".to_vec(),
            }
        );
    }

    #[test]
    fn reports_running_status_and_accepts_prepare_pause() {
        for (request_id, payload, expected) in [
            (
                21,
                Payload::Status,
                Payload::StatusReport {
                    state: "running".to_owned(),
                },
            ),
            (22, Payload::PreparePause, Payload::Accepted),
        ] {
            let mut request = Vec::new();
            write_frame(&mut request, &Frame::new(request_id, payload)).expect("request");
            let mut input = Cursor::new(request);
            let mut output = Vec::new();
            GuestAgent::default()
                .serve_one(&mut input, &mut output)
                .expect("lifecycle request");
            assert_eq!(
                read_frame(&mut Cursor::new(output))
                    .expect("lifecycle response")
                    .payload,
                expected
            );
        }
    }

    #[test]
    fn refuses_guest_owned_lease_renewal() {
        let mut request = Vec::new();
        write_frame(
            &mut request,
            &Frame::new(
                23,
                Payload::Renew {
                    requested_until_unix_ms: 99_000,
                },
            ),
        )
        .expect("request");
        let mut input = Cursor::new(request);
        let mut output = Vec::new();
        GuestAgent::default()
            .serve_one(&mut input, &mut output)
            .expect("renewal response");
        assert!(matches!(
            read_frame(&mut Cursor::new(output))
                .expect("renewal response frame")
                .payload,
            Payload::Error { code, .. } if code == "renew_requires_control_plane"
        ));
    }
}
