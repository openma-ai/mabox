#[cfg(unix)]
use std::env;
use std::io;
#[cfg(unix)]
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::process::{CommandExt, ExitStatusExt};
#[cfg(target_os = "linux")]
use std::path::Path;
#[cfg(unix)]
use std::process::{Command, Stdio};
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
    GUEST_AGENT_VSOCK_PORT, GUEST_INGRESS_VSOCK_PORT, GUEST_PIPE_VSOCK_PORT, GUEST_PTY_VSOCK_PORT,
    HOST_PROXY_VSOCK_PORT, PipeFrame, PipeOpenRequest, PtyFrame, PtyOpenRequest,
    read_pipe_frame_opt, read_pty_frame_opt, write_pipe_frame, write_pty_frame,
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
    mount_pseudo_fs_with_data(source, target, fstype, flags, None);
}

#[cfg(target_os = "linux")]
fn mount_pseudo_fs_with_data(
    source: &str,
    target: &str,
    fstype: &str,
    flags: nix::mount::MsFlags,
    data: Option<&str>,
) {
    let _ = std::fs::create_dir_all(target);
    if let Err(err) = nix::mount::mount(Some(source), target, Some(fstype), flags, data)
        && err != nix::errno::Errno::EBUSY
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

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Clone, Debug, Eq, PartialEq)]
enum GuestBootMount {
    Tmpfs {
        mount_path: String,
        read_only: bool,
    },
    Blk {
        device: String,
        mount_path: String,
        mode: GuestBlkMode,
    },
    VaultBind {
        source_path: String,
        target_path: String,
    },
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GuestBlkMode {
    ReadOnly,
    ReadWrite,
    Ephemeral,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Clone, Debug, Eq, PartialEq)]
struct GuestNetDirective {
    guest_cidr: String,
    gateway: String,
    dns_servers: Vec<String>,
    mtu: u16,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct GuestBootDirectives {
    grow_root: bool,
    mounts: Vec<GuestBootMount>,
    net: Option<GuestNetDirective>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_guest_net_directive(spec: &str) -> Option<GuestNetDirective> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 4 {
        return None;
    }
    let (guest_cidr, gateway, dns_csv, mtu_raw) = (parts[0], parts[1], parts[2], parts[3]);
    let (ip_str, prefix_str) = guest_cidr.split_once('/')?;
    let _: std::net::Ipv4Addr = ip_str.parse().ok()?;
    let prefix: u8 = prefix_str.parse().ok()?;
    if prefix == 0 || prefix > 32 {
        return None;
    }
    let _: std::net::Ipv4Addr = gateway.parse().ok()?;
    let mtu: u16 = mtu_raw.parse().ok()?;
    if !(576..=9000).contains(&mtu) {
        return None;
    }
    let mut dns_servers = Vec::new();
    for entry in dns_csv.split(',').filter(|s| !s.is_empty()) {
        let _: std::net::Ipv4Addr = entry.parse().ok()?;
        dns_servers.push(entry.to_owned());
    }
    Some(GuestNetDirective {
        guest_cidr: guest_cidr.to_owned(),
        gateway: gateway.to_owned(),
        dns_servers,
        mtu,
    })
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_guest_boot_directives(cmdline: &str) -> GuestBootDirectives {
    let mut out = GuestBootDirectives::default();
    for token in cmdline.split_whitespace() {
        if token == "mabox.grow_root=1" {
            out.grow_root = true;
            continue;
        }
        if let Some(spec) = token.strip_prefix("mabox.net=") {
            if let Some(net) = parse_guest_net_directive(spec) {
                out.net = Some(net);
            }
            continue;
        }
        if let Some(spec) = token.strip_prefix("mabox.mount=") {
            let parts: Vec<&str> = spec.split(':').collect();
            match parts.as_slice() {
                ["tmpfs", mount_path, mode] if mount_path.starts_with('/') => {
                    out.mounts.push(GuestBootMount::Tmpfs {
                        mount_path: (*mount_path).to_owned(),
                        read_only: *mode == "ro",
                    });
                }
                ["blk", device, mount_path, mode]
                    if device.starts_with('/') && mount_path.starts_with('/') =>
                {
                    let parsed_mode = match *mode {
                        "ro" => GuestBlkMode::ReadOnly,
                        "ephemeral" => GuestBlkMode::Ephemeral,
                        _ => GuestBlkMode::ReadWrite,
                    };
                    out.mounts.push(GuestBootMount::Blk {
                        device: (*device).to_owned(),
                        mount_path: (*mount_path).to_owned(),
                        mode: parsed_mode,
                    });
                }
                _ => {}
            }
            continue;
        }
        if let Some(spec) = token.strip_prefix("mabox.vault=")
            && let Some((src, dst)) = spec.split_once(':')
            && src.starts_with('/')
            && dst.starts_with('/')
        {
            out.mounts.push(GuestBootMount::VaultBind {
                source_path: src.to_owned(),
                target_path: dst.to_owned(),
            });
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn grow_root_ext4_online() {
    for bin in ["/sbin/resize2fs", "/usr/sbin/resize2fs", "/bin/resize2fs"] {
        if Path::new(bin).is_file() {
            match Command::new(bin)
                .arg("/dev/vda")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .output()
            {
                Ok(out) if out.status.success() => return,
                Ok(out) => {
                    eprintln!(
                        "mabox guest-agent PID 1 online resize2fs /dev/vda warning ({:?}): {}",
                        out.status.code(),
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                    return;
                }
                Err(err) => {
                    eprintln!("mabox guest-agent PID 1 resize2fs spawn warning: {err}");
                    return;
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn mount_guest_blk_directive(idx: usize, device: &str, mount_path: &str, mode: GuestBlkMode) {
    use nix::mount::MsFlags;

    match mode {
        GuestBlkMode::ReadOnly => {
            let _ = std::fs::create_dir_all(mount_path);
            if let Err(err) = nix::mount::mount(
                Some(device),
                mount_path,
                Some("ext4"),
                MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
                Option::<&str>::None,
            ) && err != nix::errno::Errno::EBUSY
            {
                eprintln!(
                    "mabox guest-agent PID 1 blk ro mount {device} -> {mount_path} warning: {err}"
                );
            }
        }
        GuestBlkMode::ReadWrite => {
            let _ = std::fs::create_dir_all(mount_path);
            if let Err(err) = nix::mount::mount(
                Some(device),
                mount_path,
                Some("ext4"),
                MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
                Option::<&str>::None,
            ) && err != nix::errno::Errno::EBUSY
            {
                eprintln!(
                    "mabox guest-agent PID 1 blk rw mount {device} -> {mount_path} warning: {err}"
                );
            }
        }
        GuestBlkMode::Ephemeral => {
            let lower = format!("/run/mabox-mounts/lower_{idx}");
            let upper = format!("/run/mabox-mounts/upper_{idx}");
            let work = format!("/run/mabox-mounts/work_{idx}");
            for dir in [lower.as_str(), upper.as_str(), work.as_str(), mount_path] {
                let _ = std::fs::create_dir_all(dir);
            }
            if let Err(err) = nix::mount::mount(
                Some(device),
                lower.as_str(),
                Some("ext4"),
                MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
                Option::<&str>::None,
            ) && err != nix::errno::Errno::EBUSY
            {
                eprintln!(
                    "mabox guest-agent PID 1 ephemeral lower mount {device} -> {lower} warning: {err}"
                );
                return;
            }
            let ovl_opts = format!("lowerdir={lower},upperdir={upper},workdir={work}");
            if let Err(err) = nix::mount::mount(
                Some("overlay"),
                mount_path,
                Some("overlay"),
                MsFlags::empty(),
                Some(ovl_opts.as_str()),
            ) && err != nix::errno::Errno::EBUSY
            {
                eprintln!(
                    "mabox guest-agent PID 1 ephemeral overlay mount -> {mount_path} warning: {err}"
                );
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn configure_guest_virtio_net(net: &GuestNetDirective) {
    let ip_bin = ["/sbin/ip", "/usr/sbin/ip", "/bin/ip"]
        .into_iter()
        .find(|bin| Path::new(bin).is_file());
    if let Some(bin) = ip_bin {
        let mtu_str = net.mtu.to_string();
        for args in [
            vec!["link", "set", "dev", "eth0", "mtu", mtu_str.as_str(), "up"],
            vec!["addr", "replace", net.guest_cidr.as_str(), "dev", "eth0"],
            vec![
                "route",
                "replace",
                "default",
                "via",
                net.gateway.as_str(),
                "dev",
                "eth0",
            ],
        ] {
            match Command::new(bin)
                .args(&args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .output()
            {
                Ok(out) if out.status.success() => {}
                Ok(out) => {
                    eprintln!(
                        "mabox guest-agent PID 1 `{bin} {}` warning ({:?}): {}",
                        args.join(" "),
                        out.status.code(),
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                }
                Err(err) => {
                    eprintln!("mabox guest-agent PID 1 `{bin}` spawn warning: {err}");
                }
            }
        }
    }
    if !net.dns_servers.is_empty() {
        let mut resolv = String::new();
        for server in &net.dns_servers {
            resolv.push_str("nameserver ");
            resolv.push_str(server);
            resolv.push('\n');
        }
        let _ = std::fs::create_dir_all("/etc");
        if let Err(err) = std::fs::write("/etc/resolv.conf", resolv) {
            eprintln!("mabox guest-agent PID 1 write /etc/resolv.conf warning: {err}");
        }
    }
}

#[cfg(target_os = "linux")]
fn apply_guest_boot_directives() {
    use nix::mount::MsFlags;

    let Ok(cmdline) = std::fs::read_to_string("/proc/cmdline") else {
        return;
    };
    let directives = parse_guest_boot_directives(&cmdline);
    if directives.grow_root {
        grow_root_ext4_online();
    }
    if let Some(net) = &directives.net {
        configure_guest_virtio_net(net);
    }
    for (idx, item) in directives.mounts.iter().enumerate() {
        match item {
            GuestBootMount::Tmpfs {
                mount_path,
                read_only,
            } => {
                let mut flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV;
                if *read_only {
                    flags |= MsFlags::MS_RDONLY;
                }
                mount_pseudo_fs("tmpfs", mount_path, "tmpfs", flags);
            }
            GuestBootMount::Blk {
                device,
                mount_path,
                mode,
            } => mount_guest_blk_directive(idx, device, mount_path, *mode),
            GuestBootMount::VaultBind {
                source_path,
                target_path,
            } => {
                if let Some(parent) = Path::new(target_path).parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if !Path::new(target_path).exists() {
                    let _ = std::fs::write(target_path, b"");
                }
                if let Err(err) = nix::mount::mount(
                    Some(source_path.as_str()),
                    target_path.as_str(),
                    Option::<&str>::None,
                    MsFlags::MS_BIND | MsFlags::MS_RDONLY,
                    Option::<&str>::None,
                ) {
                    let _ = std::fs::remove_file(target_path);
                    if let Err(sym_err) = std::os::unix::fs::symlink(source_path, target_path) {
                        eprintln!(
                            "mabox guest-agent PID 1 vault bind {source_path} -> {target_path} warning: mount={err}, symlink={sym_err}"
                        );
                    }
                }
            }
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
        mount_pseudo_fs_with_data(
            "tmpfs",
            "/dev/shm",
            "tmpfs",
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            Some("size=50%,mode=1777"),
        );
        mount_pseudo_fs_with_data(
            "tmpfs",
            "/tmp",
            "tmpfs",
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            Some("mode=1777"),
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
        apply_guest_boot_directives();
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
fn handle_pty_connection(stream: VsockStream) {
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

    let mut child = match pair.slave.spawn_command(cmd) {
        Ok(child) => child,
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
        return;
    };
    let Ok(mut pty_writer) = pair.master.take_writer() else {
        let _ = child.kill();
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

    let mut killer = child.clone_killer();
    let input_thread = thread::spawn(move || {
        while let Ok(Some(frame)) = read_pty_frame_opt(&mut reader) {
            match frame {
                PtyFrame::Data(bytes) => {
                    if pty_writer.write_all(&bytes).is_err() || pty_writer.flush().is_err() {
                        break;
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
                    drop(pty_writer);
                    break;
                }
                PtyFrame::Exit(_) | PtyFrame::Error(_) => break,
            }
        }
        let _ = killer.kill();
    });

    let exit_code = match child.wait() {
        Ok(status) => i32::try_from(status.exit_code()).unwrap_or(1),
        Err(_) => 1,
    };
    let _ = output_thread.join();
    if let Ok(mut w) = writer.lock() {
        let _ = write_pty_frame(&mut *w, &PtyFrame::Exit(exit_code));
        let _ = w.shutdown(Shutdown::Both);
    }
    drop(input_thread);
}

#[cfg(unix)]
fn spawn_pty_listener() {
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
            thread::spawn(move || handle_pty_connection(vsock_stream));
        }
    });
}

#[cfg(unix)]
#[allow(clippy::too_many_lines)]
fn handle_pipe_connection(stream: VsockStream) {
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
    let req: PipeOpenRequest = match serde_json::from_str(open_line.trim()) {
        Ok(req) => req,
        Err(err) => {
            if let Ok(mut w) = writer.lock() {
                let _ = write_pipe_frame(
                    &mut *w,
                    &PipeFrame::Error(format!("invalid pipe open request: {err}")),
                );
            }
            return;
        }
    };
    if req.program.trim().is_empty() {
        if let Ok(mut w) = writer.lock() {
            let _ = write_pipe_frame(
                &mut *w,
                &PipeFrame::Error("pipe program cannot be empty".to_owned()),
            );
        }
        return;
    }

    let mut cmd = Command::new(&req.program);
    cmd.args(&req.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    if let Some(cwd) = req.cwd.as_deref()
        && !cwd.trim().is_empty()
    {
        cmd.current_dir(cwd);
    }
    for (k, v) in &req.env {
        cmd.env(k, v);
    }

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            if let Ok(mut w) = writer.lock() {
                let _ = write_pipe_frame(
                    &mut *w,
                    &PipeFrame::Error(format!("spawn '{}' failed: {err}", req.program)),
                );
            }
            return;
        }
    };

    let child_pid = child.id();
    let Some(child_stdin) = child.stdin.take() else {
        return;
    };
    let Some(mut child_stdout) = child.stdout.take() else {
        return;
    };
    let Some(mut child_stderr) = child.stderr.take() else {
        return;
    };

    let out_writer = Arc::clone(&writer);
    let stdout_thread = thread::spawn(move || {
        let mut buf = [0_u8; 16_384];
        loop {
            match child_stdout.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let Ok(mut w) = out_writer.lock() else {
                        break;
                    };
                    if write_pipe_frame(&mut *w, &PipeFrame::Stdout(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let err_writer = Arc::clone(&writer);
    let stderr_thread = thread::spawn(move || {
        let mut buf = [0_u8; 16_384];
        loop {
            match child_stderr.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let Ok(mut w) = err_writer.lock() else {
                        break;
                    };
                    if write_pipe_frame(&mut *w, &PipeFrame::Stderr(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let send_signal = move |raw_sig: i32| {
        use nix::sys::signal::{Signal, kill, killpg};
        use nix::unistd::Pid;
        let Ok(pid_raw) = i32::try_from(child_pid) else {
            return;
        };
        let sig = Signal::try_from(raw_sig).unwrap_or(Signal::SIGTERM);
        let pid = Pid::from_raw(pid_raw);
        if killpg(pid, sig).is_err() {
            let _ = kill(pid, sig);
        }
    };

    let input_thread = thread::spawn(move || {
        let mut stdin_opt = Some(child_stdin);
        let peer_closed = loop {
            match read_pipe_frame_opt(&mut reader) {
                Ok(Some(PipeFrame::Stdin(bytes))) => {
                    if let Some(stdin) = stdin_opt.as_mut()
                        && (stdin.write_all(&bytes).is_err() || stdin.flush().is_err())
                    {
                        stdin_opt = None;
                    }
                }
                Ok(Some(PipeFrame::Eof)) => {
                    // Close child stdin cleanly without killing the child process.
                    stdin_opt = None;
                }
                Ok(Some(PipeFrame::Signal(sig))) => {
                    send_signal(sig);
                }
                Ok(Some(PipeFrame::Stdout(_) | PipeFrame::Stderr(_) | PipeFrame::Exit(_) | PipeFrame::Error(_))) => {}
                Ok(None) | Err(_) => break true,
            }
        };
        drop(stdin_opt);
        if peer_closed {
            send_signal(15);
        }
    });

    let exit_code = match child.wait() {
        Ok(status) => status
            .code()
            .unwrap_or_else(|| status.signal().map_or(1, |sig| 128 + sig)),
        Err(_) => 1,
    };
    let _ = stdout_thread.join();
    let _ = stderr_thread.join();
    if let Ok(mut w) = writer.lock() {
        let _ = write_pipe_frame(&mut *w, &PipeFrame::Exit(exit_code));
        let _ = w.shutdown(Shutdown::Both);
    }
    drop(input_thread);
}

#[cfg(unix)]
fn spawn_pipe_listener() {
    thread::spawn(move || {
        let Ok(listener) =
            VsockListener::bind(&VsockAddr::new(VMADDR_CID_ANY, GUEST_PIPE_VSOCK_PORT))
        else {
            return;
        };
        for incoming in listener.incoming() {
            let Ok(vsock_stream) = incoming else {
                continue;
            };
            thread::spawn(move || handle_pipe_connection(vsock_stream));
        }
    });
}

#[cfg(unix)]
fn main() -> io::Result<()> {
    let is_pid1 = bootstrap_pid1_if_needed();
    let listener = VsockListener::bind(&VsockAddr::new(VMADDR_CID_ANY, GUEST_AGENT_VSOCK_PORT))?;
    spawn_proxy_forwarder();
    spawn_ingress_listener();
    spawn_pty_listener();
    spawn_pipe_listener();

    let agent = GuestAgent::default();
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
    use super::{
        DEFAULT_GUEST_PROXY_ADDR, GuestBlkMode, GuestBootMount, GuestNetDirective,
        parse_guest_boot_directives, resolve_proxy_addr, should_run_pid1_bootstrap,
    };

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

    #[test]
    fn parse_guest_boot_directives_decodes_grow_mounts_and_vaults() {
        let cmdline = "console=ttyS0 root=/dev/vda rw mabox.grow_root=1 \
            mabox.mount=tmpfs:/scratch:rw \
            mabox.mount=blk:/dev/vdb:/workspace:ephemeral \
            mabox.mount=blk:/dev/vdc:/data:rw \
            mabox.mount=blk:/dev/vdd:/run/mabox-vaults:ro \
            mabox.vault=/run/mabox-vaults/s0:/run/secrets/api-key \
            mabox.net=172.16.0.6/30:172.16.0.5:1.1.1.1,8.8.8.8:1500 \
            mabox.mount=invalid:relative:rw";
        let parsed = parse_guest_boot_directives(cmdline);
        assert!(parsed.grow_root);
        assert_eq!(
            parsed.net,
            Some(GuestNetDirective {
                guest_cidr: "172.16.0.6/30".into(),
                gateway: "172.16.0.5".into(),
                dns_servers: vec!["1.1.1.1".into(), "8.8.8.8".into()],
                mtu: 1500,
            })
        );
        // Invalid mabox.net directives are safely ignored.
        assert_eq!(
            parse_guest_boot_directives("mabox.net=bad:gw:1.1.1.1:1500").net,
            None
        );
        assert_eq!(
            parse_guest_boot_directives("mabox.net=172.16.0.6/30:172.16.0.5:1.1.1.1:99999").net,
            None
        );
        assert_eq!(
            parsed.mounts,
            vec![
                GuestBootMount::Tmpfs {
                    mount_path: "/scratch".into(),
                    read_only: false,
                },
                GuestBootMount::Blk {
                    device: "/dev/vdb".into(),
                    mount_path: "/workspace".into(),
                    mode: GuestBlkMode::Ephemeral,
                },
                GuestBootMount::Blk {
                    device: "/dev/vdc".into(),
                    mount_path: "/data".into(),
                    mode: GuestBlkMode::ReadWrite,
                },
                GuestBootMount::Blk {
                    device: "/dev/vdd".into(),
                    mount_path: "/run/mabox-vaults".into(),
                    mode: GuestBlkMode::ReadOnly,
                },
                GuestBootMount::VaultBind {
                    source_path: "/run/mabox-vaults/s0".into(),
                    target_path: "/run/secrets/api-key".into(),
                },
            ]
        );
    }
}
