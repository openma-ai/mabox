#[cfg(unix)]
use std::env;
use std::io;
#[cfg(unix)]
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
#[cfg(target_os = "linux")]
use std::path::Path;
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::thread;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use mabox_guest_agent::GuestAgent;
#[cfg(unix)]
use mabox_protocol::{
    GUEST_AGENT_VSOCK_PORT, GUEST_INGRESS_VSOCK_PORT, GUEST_PTY_VSOCK_PORT, HOST_PROXY_VSOCK_PORT,
    PtyFrame, PtyOpenRequest, read_pty_frame_opt, write_pty_frame,
};
#[cfg(unix)]
use portable_pty::{CommandBuilder, PtySize, native_pty_system};
#[cfg(unix)]
use vsock::{VMADDR_CID_ANY, VMADDR_CID_HOST, VsockAddr, VsockListener, VsockStream};

const DEFAULT_GUEST_PROXY_ADDR: &str = "127.0.0.1:8118";

#[cfg_attr(not(unix), allow(dead_code))]
fn should_run_pid1_bootstrap(pid: u32, args: &[String]) -> bool {
    pid == 1 || args.iter().any(|arg| arg == "--init")
}

#[cfg(target_os = "linux")]
fn mount_pseudo_fs(source: &str, target: &str, fstype: &str, flags: nix::mount::MsFlags) {
    let _ = std::fs::create_dir_all(target);
    if let Err(err) = nix::mount::mount(
        Some(source),
        target,
        Some(fstype),
        flags,
        Option::<&str>::None,
    ) && err != nix::errno::Errno::EBUSY
    {
        eprintln!("mabox guest-agent PID 1 mount {target} ({fstype}) warning: {err}");
    }
}

#[cfg(target_os = "linux")]
fn bring_up_loopback() {
    for bin in ["/sbin/ip", "/usr/sbin/ip", "/bin/ip"] {
        if Path::new(bin).is_file()
            && let Ok(status) = Command::new(bin)
                .args(["link", "set", "lo", "up"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
            && status.success()
        {
            return;
        }
    }
    for bin in ["/sbin/ifconfig", "/bin/ifconfig", "/usr/sbin/ifconfig"] {
        if Path::new(bin).is_file()
            && let Ok(status) = Command::new(bin)
                .args(["lo", "up"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
            && status.success()
        {
            return;
        }
    }
}

/// Performs zero-shell-fork Linux PID 1 guest bootstrap shared by both cloud
/// Firecracker (`init=/usr/local/bin/mabox-guest-agent`) and local Apple VZ
/// (`init=/sbin/mabox-init` -> symlink to `mabox-guest-agent`).
#[cfg(unix)]
fn bootstrap_pid1_if_needed() -> bool {
    let args: Vec<String> = env::args().skip(1).collect();
    let pid = std::process::id();
    if !should_run_pid1_bootstrap(pid, &args) {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        use nix::mount::MsFlags;

        let base_flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
        mount_pseudo_fs("proc", "/proc", "proc", base_flags);
        mount_pseudo_fs("sysfs", "/sys", "sysfs", base_flags);
        mount_pseudo_fs("devtmpfs", "/dev", "devtmpfs", MsFlags::MS_NOSUID);
        mount_pseudo_fs(
            "devpts",
            "/dev/pts",
            "devpts",
            MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
        );
        mount_pseudo_fs(
            "tmpfs",
            "/dev/shm",
            "tmpfs",
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        );
        mount_pseudo_fs(
            "tmpfs",
            "/tmp",
            "tmpfs",
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        );
        mount_pseudo_fs(
            "tmpfs",
            "/run",
            "tmpfs",
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        );
        for dir in ["/etc/mabox", "/mnt/mabox_stage", "/workspace"] {
            let _ = std::fs::create_dir_all(dir);
        }
        bring_up_loopback();
    }
    pid == 1
}

#[cfg(unix)]
fn spawn_pid1_orphan_reaper(agent: GuestAgent) {
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_secs(1));
            let _ = agent.try_reap_orphans();
        }
    });
}

#[cfg_attr(not(unix), allow(dead_code))]
fn resolve_proxy_addr(env_value: Option<&str>) -> Option<String> {
    match env_value {
        None => Some(DEFAULT_GUEST_PROXY_ADDR.to_owned()),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed == "0" {
                None
            } else {
                Some(trimmed.to_owned())
            }
        }
    }
}

#[cfg(unix)]
fn splice_tcp_and_vsock(tcp: TcpStream, vsock_stream: VsockStream) {
    let _ = tcp.set_nodelay(true);
    let Ok(mut tcp_reader) = tcp.try_clone() else {
        return;
    };
    let mut tcp_writer = tcp;
    let Ok(mut vsock_reader) = vsock_stream.try_clone() else {
        return;
    };
    let mut vsock_writer = vsock_stream;

    let local_to_host = thread::spawn(move || {
        let _ = io::copy(&mut tcp_reader, &mut vsock_writer);
        let _ = vsock_writer.shutdown(Shutdown::Write);
    });
    let host_to_local = thread::spawn(move || {
        let _ = io::copy(&mut vsock_reader, &mut tcp_writer);
        let _ = tcp_writer.shutdown(Shutdown::Write);
    });

    let _ = local_to_host.join();
    let _ = host_to_local.join();
}

#[cfg(unix)]
fn spawn_proxy_forwarder() {
    let env_val = env::var("MABOX_GUEST_PROXY_ADDR").ok();
    let Some(bind_addr) = resolve_proxy_addr(env_val.as_deref()) else {
        return;
    };
    thread::spawn(move || {
        let Ok(listener) = TcpListener::bind(&bind_addr) else {
            return;
        };
        for incoming in listener.incoming() {
            let Ok(tcp) = incoming else {
                continue;
            };
            thread::spawn(move || {
                let host_addr = VsockAddr::new(VMADDR_CID_HOST, HOST_PROXY_VSOCK_PORT);
                if let Ok(vsock_stream) = VsockStream::connect(&host_addr) {
                    splice_tcp_and_vsock(tcp, vsock_stream);
                }
            });
        }
    });
}

#[cfg(unix)]
fn spawn_ingress_listener() {
    thread::spawn(move || {
        let Ok(listener) =
            VsockListener::bind(&VsockAddr::new(VMADDR_CID_ANY, GUEST_INGRESS_VSOCK_PORT))
        else {
            return;
        };
        for incoming in listener.incoming() {
            let Ok(mut vsock_stream) = incoming else {
                continue;
            };
            thread::spawn(move || {
                let mut port_bytes = [0_u8; 2];
                if vsock_stream.read_exact(&mut port_bytes).is_err() {
                    return;
                }
                let target_port = u16::from_be_bytes(port_bytes);
                if target_port == 0 {
                    return;
                }
                if let Ok(tcp) = TcpStream::connect((Ipv4Addr::LOCALHOST, target_port)) {
                    splice_tcp_and_vsock(tcp, vsock_stream);
                }
            });
        }
    });
}

#[cfg(unix)]
#[allow(clippy::too_many_lines)]
fn handle_pty_connection(stream: VsockStream, agent: &GuestAgent) {
    let Ok(writer_stream) = stream.try_clone() else {
        return;
    };
    let writer = Arc::new(Mutex::new(writer_stream));
    let mut reader = BufReader::new(stream);

    let mut open_line = String::new();
    match reader.read_line(&mut open_line) {
        Ok(0) | Err(_) => return,
        Ok(_) => {}
    }
    let req: PtyOpenRequest = match serde_json::from_str(open_line.trim()) {
        Ok(req) => req,
        Err(err) => {
            if let Ok(mut w) = writer.lock() {
                let _ = write_pty_frame(
                    &mut *w,
                    &PtyFrame::Error(format!("invalid PTY open request: {err}")),
                );
            }
            return;
        }
    };
    if req.program.trim().is_empty() {
        if let Ok(mut w) = writer.lock() {
            let _ = write_pty_frame(
                &mut *w,
                &PtyFrame::Error("PTY program cannot be empty".to_owned()),
            );
        }
        return;
    }

    let cols = req.cols.clamp(1, 1000);
    let rows = req.rows.clamp(1, 1000);
    let pty_system = native_pty_system();
    let pair = match pty_system.openpty(PtySize {
        rows,
        cols,
        pixel_width: 0,
        pixel_height: 0,
    }) {
        Ok(pair) => pair,
        Err(err) => {
            if let Ok(mut w) = writer.lock() {
                let _ =
                    write_pty_frame(&mut *w, &PtyFrame::Error(format!("openpty failed: {err}")));
            }
            return;
        }
    };

    let mut cmd = CommandBuilder::new(&req.program);
    cmd.args(&req.args);
    if let Some(cwd) = &req.cwd {
        cmd.cwd(cwd);
    }
    if !req.env.contains_key("TERM") {
        cmd.env("TERM", "xterm-256color");
    }
    if !req.env.contains_key("PATH") {
        cmd.env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        );
    }
    for (k, v) in &req.env {
        cmd.env(k, v);
    }

    let (mut child, _tracked_guard) = match agent
        .spawn_tracked(|| pair.slave.spawn_command(cmd), |child| child.process_id())
    {
        Ok(pair) => pair,
        Err(err) => {
            if let Ok(mut w) = writer.lock() {
                let _ = write_pty_frame(&mut *w, &PtyFrame::Error(format!("spawn failed: {err}")));
            }
            return;
        }
    };
    drop(pair.slave);

    let Ok(mut pty_reader) = pair.master.try_clone_reader() else {
        let _ = child.kill();
        let _ = child.wait();
        return;
    };
    let Ok(pty_writer) = pair.master.take_writer() else {
        let _ = child.kill();
        let _ = child.wait();
        return;
    };
    let master = pair.master;

    let out_writer = Arc::clone(&writer);
    let output_thread = thread::spawn(move || {
        let mut buf = [0_u8; 8192];
        loop {
            match pty_reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let Ok(mut w) = out_writer.lock() else {
                        break;
                    };
                    if write_pty_frame(&mut *w, &PtyFrame::Data(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let child_exited = Arc::new(AtomicBool::new(false));
    let child_exited_input = Arc::clone(&child_exited);
    let mut killer = child.clone_killer();
    let input_thread = thread::spawn(move || {
        let mut pty_writer = Some(pty_writer);
        while let Ok(Some(frame)) = read_pty_frame_opt(&mut reader) {
            match frame {
                PtyFrame::Data(bytes) => {
                    if let Some(writer) = pty_writer.as_mut()
                        && (writer.write_all(&bytes).is_err() || writer.flush().is_err())
                    {
                        pty_writer = None;
                    }
                }
                PtyFrame::Resize { cols, rows } => {
                    let _ = master.resize(PtySize {
                        rows: rows.clamp(1, 1000),
                        cols: cols.clamp(1, 1000),
                        pixel_width: 0,
                        pixel_height: 0,
                    });
                }
                PtyFrame::Eof => {
                    // Close stdin without killing the PTY child so it can finish
                    // flushing output and exit cleanly; transport EOF still
                    // terminates the child if the client disconnects.
                    pty_writer = None;
                }
                PtyFrame::Exit(_) | PtyFrame::Error(_) => break,
            }
        }
        if !child_exited_input.load(Ordering::Acquire) {
            let _ = killer.kill();
        }
    });

    let exit_code = match child.wait() {
        Ok(status) => i32::try_from(status.exit_code()).unwrap_or(1),
        Err(_) => 1,
    };
    child_exited.store(true, Ordering::Release);
    let _ = output_thread.join();
    if let Ok(mut w) = writer.lock() {
        let _ = write_pty_frame(&mut *w, &PtyFrame::Exit(exit_code));
        let _ = w.shutdown(Shutdown::Both);
    }
    drop(input_thread);
}

#[cfg(unix)]
fn spawn_pty_listener(agent: GuestAgent) {
    thread::spawn(move || {
        let Ok(listener) =
            VsockListener::bind(&VsockAddr::new(VMADDR_CID_ANY, GUEST_PTY_VSOCK_PORT))
        else {
            return;
        };
        for incoming in listener.incoming() {
            let Ok(vsock_stream) = incoming else {
                continue;
            };
            let agent = agent.clone();
            thread::spawn(move || handle_pty_connection(vsock_stream, &agent));
        }
    });
}

#[cfg(unix)]
fn main() -> io::Result<()> {
    let is_pid1 = bootstrap_pid1_if_needed();
    let listener = VsockListener::bind(&VsockAddr::new(VMADDR_CID_ANY, GUEST_AGENT_VSOCK_PORT))?;
    let agent = GuestAgent::default();
    spawn_proxy_forwarder();
    spawn_ingress_listener();
    spawn_pty_listener(agent.clone());

    if is_pid1 {
        spawn_pid1_orphan_reaper(agent.clone());
    }
    for connection in listener.incoming() {
        let reader_stream = match connection {
            Ok(stream) => stream,
            Err(error) => {
                eprintln!("mabox guest-agent accept failed: {error}");
                continue;
            }
        };
        let mut writer = match reader_stream.try_clone() {
            Ok(stream) => stream,
            Err(error) => {
                eprintln!("mabox guest-agent stream clone failed: {error}");
                continue;
            }
        };
        let reader = BufReader::new(reader_stream);
        let agent = agent.clone();
        thread::spawn(move || {
            if let Err(error) = agent.serve_stream(reader, &mut writer) {
                eprintln!("mabox guest-agent connection failed: {error}");
            }
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn main() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "mabox-guest-agent runs inside a Linux microVM guest and requires AF_VSOCK",
    ))
}

#[cfg(test)]
mod tests {
    use super::{DEFAULT_GUEST_PROXY_ADDR, resolve_proxy_addr, should_run_pid1_bootstrap};

    #[test]
    fn proxy_addr_resolution_supports_default_override_and_disable() {
        assert_eq!(
            resolve_proxy_addr(None).as_deref(),
            Some(DEFAULT_GUEST_PROXY_ADDR)
        );
        assert_eq!(
            resolve_proxy_addr(Some("127.0.0.1:9999")).as_deref(),
            Some("127.0.0.1:9999")
        );
        assert_eq!(resolve_proxy_addr(Some("")), None);
        assert_eq!(resolve_proxy_addr(Some("   ")), None);
        assert_eq!(resolve_proxy_addr(Some("0")), None);
    }

    #[test]
    fn pid1_bootstrap_triggers_for_pid1_or_init_flag() {
        assert!(should_run_pid1_bootstrap(1, &[]));
        assert!(should_run_pid1_bootstrap(42, &["--init".to_owned()]));
        assert!(!should_run_pid1_bootstrap(42, &[]));
    }
}
