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
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::thread;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use std::collections::HashSet;
#[cfg(unix)]
use mabox_guest_agent::{GuestAgent, GuestMeshPeerRoute};
#[cfg(target_os = "linux")]
use mabox_protocol::GUEST_VFS_VSOCK_PORT;
#[cfg(unix)]
use mabox_protocol::{
    GUEST_AGENT_VSOCK_PORT, GUEST_INGRESS_VSOCK_PORT, GUEST_PIPE_VSOCK_PORT, GUEST_PTY_VSOCK_PORT,
    HOST_MESH_VSOCK_PORT, HOST_PROXY_VSOCK_PORT, PipeFrame, PipeOpenRequest, PtyFrame,
    PtyOpenRequest, read_pipe_frame_opt, read_pty_frame_opt, write_pipe_frame, write_pty_frame,
};
#[cfg(unix)]
use portable_pty::{CommandBuilder, PtySize, native_pty_system};
#[cfg(unix)]
use vsock::{VMADDR_CID_ANY, VMADDR_CID_HOST, VsockAddr, VsockListener, VsockStream};

const DEFAULT_GUEST_PROXY_ADDR: &str = "127.0.0.1:8118";
#[cfg(unix)]
const MAX_PTY_OPEN_LINE_BYTES: usize = 16 * 1024;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const CGROUP2_MOUNT_POINT: &str = "/sys/fs/cgroup";
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const CGROUP2_MOUNT_OPTION_CANDIDATES: &[Option<&str>] = &[
    Some("nsdelegate,memory_recursiveprot"),
    Some("nsdelegate"),
    None,
];

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Clone, Debug, Eq, PartialEq)]
enum CgroupMountOutcome {
    Mounted,
    AlreadyMounted,
    RetryWithSimplerOptions(String),
    Fatal(String),
}

/// Parses `/sys/fs/cgroup/cgroup.controllers` into an ordered, deduplicated list
/// of valid Linux cgroup v2 controller names (`[a-z0-9_]+`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_cgroup_v2_controllers(raw: &str) -> Vec<String> {
    let mut controllers = Vec::new();
    for token in raw.split_whitespace() {
        let valid = !token.is_empty()
            && token
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if valid && !controllers.iter().any(|seen| seen == token) {
            controllers.push(token.to_owned());
        }
    }
    controllers
}

/// Formats controller names for writing to `cgroup.subtree_control` (e.g. `"+cpu +io +memory +pids"`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn format_cgroup_v2_subtree_control(controllers: &[String]) -> String {
    controllers
        .iter()
        .map(|ctrl| format!("+{ctrl}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Enables `controllers` on `cgroup.subtree_control` using a single batch write
/// fast path, falling back to per-controller `+{ctrl}` writes if any individual
/// controller is rejected by the kernel so supported controllers (`cpu`, `memory`,
/// `pids`, `io`, `cpuset`) are still delegated to nested container runtimes.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn enable_cgroup_v2_subtree_controllers_with<F, E>(
    controllers: &[String],
    mut write_subtree: F,
) -> Vec<String>
where
    F: FnMut(&str) -> Result<(), E>,
{
    if controllers.is_empty() {
        return Vec::new();
    }
    let batch = format_cgroup_v2_subtree_control(controllers);
    if write_subtree(&batch).is_ok() {
        return controllers.to_vec();
    }
    let mut enabled = Vec::with_capacity(controllers.len());
    for ctrl in controllers {
        let directive = format!("+{ctrl}");
        if write_subtree(&directive).is_ok() {
            enabled.push(ctrl.clone());
        }
    }
    enabled
}

/// Reads `<cgroup_root>/cgroup.controllers` and delegates all supported
/// controllers into `<cgroup_root>/cgroup.subtree_control`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn enable_cgroup_v2_subtree_controllers(cgroup_root: &std::path::Path) -> Vec<String> {
    let Ok(raw) = std::fs::read_to_string(cgroup_root.join("cgroup.controllers")) else {
        return Vec::new();
    };
    let controllers = parse_cgroup_v2_controllers(&raw);
    let subtree_path = cgroup_root.join("cgroup.subtree_control");
    enable_cgroup_v2_subtree_controllers_with(&controllers, |payload| {
        std::fs::write(&subtree_path, payload.as_bytes())
    })
}

/// Mounts the unified Linux `cgroup2` hierarchy at `cgroup_root` with delegation
/// options (gracefully degrading mount options for older kernels and treating
/// `EBUSY` as idempotent success), then enables available subtree controllers
/// for nested container runtimes (`dockerd` / `containerd` / `runc`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn mount_cgroup_v2_hierarchy_with<F>(
    cgroup_root: &std::path::Path,
    mut mount_fn: F,
) -> Result<Vec<String>, String>
where
    F: FnMut(&std::path::Path, Option<&str>) -> CgroupMountOutcome,
{
    let _ = std::fs::create_dir_all(cgroup_root);
    let mut last_err = None;
    let mut mounted = false;
    for &opts in CGROUP2_MOUNT_OPTION_CANDIDATES {
        match mount_fn(cgroup_root, opts) {
            CgroupMountOutcome::Mounted | CgroupMountOutcome::AlreadyMounted => {
                mounted = true;
                break;
            }
            CgroupMountOutcome::RetryWithSimplerOptions(err) => {
                last_err = Some(err);
            }
            CgroupMountOutcome::Fatal(err) => {
                return Err(err);
            }
        }
    }
    if !mounted {
        return Err(last_err.unwrap_or_else(|| "cgroup2 mount options exhausted".to_owned()));
    }
    Ok(enable_cgroup_v2_subtree_controllers(cgroup_root))
}

#[cfg(target_os = "linux")]
fn mount_cgroup_v2_hierarchy() {
    use nix::mount::MsFlags;

    let flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    let root = Path::new(CGROUP2_MOUNT_POINT);
    if let Err(err) = mount_cgroup_v2_hierarchy_with(root, |target, opts| {
        match nix::mount::mount(Some("cgroup2"), target, Some("cgroup2"), flags, opts) {
            Ok(()) => CgroupMountOutcome::Mounted,
            Err(nix::errno::Errno::EBUSY) => CgroupMountOutcome::AlreadyMounted,
            Err(nix::errno::Errno::EINVAL) => {
                CgroupMountOutcome::RetryWithSimplerOptions(nix::errno::Errno::EINVAL.to_string())
            }
            Err(other) => CgroupMountOutcome::Fatal(other.to_string()),
        }
    }) {
        eprintln!("mabox guest-agent PID 1 mount {CGROUP2_MOUNT_POINT} (cgroup2) warning: {err}");
    }
}

#[cfg(target_os = "linux")]
fn ensure_std_dev_symlinks() {
    for (link, target) in [
        ("/dev/fd", "/proc/self/fd"),
        ("/dev/stdin", "/proc/self/fd/0"),
        ("/dev/stdout", "/proc/self/fd/1"),
        ("/dev/stderr", "/proc/self/fd/2"),
    ] {
        if !Path::new(link).exists() {
            let _ = std::os::unix::fs::symlink(target, link);
        }
    }
}

#[cfg(target_os = "linux")]
fn enable_guest_container_sysctls() {
    // Enable IPv4 forwarding inside the single-tenant guest VM so bridged
    // container runtimes (`docker0` / user bridges -> `eth0`) route cleanly.
    let ip_forward = Path::new("/proc/sys/net/ipv4/ip_forward");
    if ip_forward.is_file() {
        let _ = std::fs::write(ip_forward, b"1\n");
    }
}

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
    /// Read-only `virtio-pmem` persistent-memory device mounted with `ext4`
    /// `dax=always` (Route A, falls back cleanly to plain `ro` if non-DAX kernel).
    Pmem {
        device: String,
        mount_path: String,
        ephemeral: bool,
    },
    VaultBind {
        source_path: String,
        target_path: String,
    },
    BindReadOnly {
        source_path: String,
        target_path: String,
    },
    Vfs {
        mount_id: u32,
        mount_path: String,
        read_only: bool,
    },
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GuestBlkMode {
    ReadOnly,
    ReadWrite,
    /// Persistent `RPO=0` volume (`rwsync`): standard ext4 write barriers /
    /// journal commits (never `barrier=0,commit=60`) so `fsync()` is crash-safe.
    PersistentReadWrite,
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
                        "rwsync" => GuestBlkMode::PersistentReadWrite,
                        "ephemeral" => GuestBlkMode::Ephemeral,
                        _ => GuestBlkMode::ReadWrite,
                    };
                    out.mounts.push(GuestBootMount::Blk {
                        device: (*device).to_owned(),
                        mount_path: (*mount_path).to_owned(),
                        mode: parsed_mode,
                    });
                }
                ["pmem", device, mount_path, mode]
                    if device.starts_with('/')
                        && mount_path.starts_with('/')
                        && matches!(*mode, "ro" | "ephemeral") =>
                {
                    out.mounts.push(GuestBootMount::Pmem {
                        device: (*device).to_owned(),
                        mount_path: (*mount_path).to_owned(),
                        ephemeral: *mode == "ephemeral",
                    });
                }
                ["vfs", id_raw, mount_path, mode] if mount_path.starts_with('/') => {
                    if let Ok(mount_id) = id_raw.parse::<u32>() {
                        out.mounts.push(GuestBootMount::Vfs {
                            mount_id,
                            mount_path: (*mount_path).to_owned(),
                            read_only: *mode == "ro",
                        });
                    }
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
            continue;
        }
        if let Some(spec) = token.strip_prefix("mabox.bind=")
            && let Some((src, dst)) = spec.split_once(':')
            && src.starts_with('/')
            && dst.starts_with('/')
            && !src.contains("..")
            && !dst.contains("..")
        {
            out.mounts.push(GuestBootMount::BindReadOnly {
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

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn detect_block_fs_type(device: &str) -> &'static str {
    use std::io::Read;
    let Ok(mut file) = std::fs::File::open(device) else {
        return "ext4";
    };
    let mut magic = [0_u8; 4];
    if file.read_exact(&mut magic).is_ok() && &magic == b"XFSB" {
        "xfs"
    } else {
        "ext4"
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_lines)]
fn mount_guest_blk_directive(idx: usize, device: &str, mount_path: &str, mode: GuestBlkMode) {
    use nix::mount::MsFlags;

    let fs_type = detect_block_fs_type(device);
    match mode {
        GuestBlkMode::ReadOnly => {
            let _ = std::fs::create_dir_all(mount_path);
            if let Err(err) = nix::mount::mount(
                Some(device),
                mount_path,
                Some(fs_type),
                MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
                Option::<&str>::None,
            ) && err != nix::errno::Errno::EBUSY
            {
                eprintln!(
                    "mabox guest-agent PID 1 blk ro mount {device} ({fs_type}) -> {mount_path} warning: {err}"
                );
            }
        }
        GuestBlkMode::ReadWrite => {
            let _ = std::fs::create_dir_all(mount_path);
            let rw_flags = if fs_type == "xfs" {
                MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOATIME
            } else {
                MsFlags::MS_NOSUID
                    | MsFlags::MS_NODEV
                    | MsFlags::MS_NOATIME
                    | MsFlags::MS_NODIRATIME
            };
            let mount_res = if fs_type == "xfs" {
                nix::mount::mount(
                    Some(device),
                    mount_path,
                    Some("xfs"),
                    rw_flags,
                    Option::<&str>::None,
                )
            } else {
                nix::mount::mount(
                    Some(device),
                    mount_path,
                    Some("ext4"),
                    rw_flags,
                    Some("barrier=0,commit=60"),
                )
                .or_else(|first_err| {
                    if first_err == nix::errno::Errno::EBUSY {
                        Err(first_err)
                    } else {
                        nix::mount::mount(
                            Some(device),
                            mount_path,
                            Some("ext4"),
                            rw_flags,
                            Option::<&str>::None,
                        )
                    }
                })
            };
            if let Err(err) = mount_res
                && err != nix::errno::Errno::EBUSY
            {
                eprintln!(
                    "mabox guest-agent PID 1 blk rw mount {device} ({fs_type}) -> {mount_path} warning: {err}"
                );
            }
        }
        GuestBlkMode::PersistentReadWrite => {
            let _ = std::fs::create_dir_all(mount_path);
            // Full RPO=0 crash-consistent mount: strict write barriers ON
            // (never `barrier=0` or `nobarrier`).
            let rw_flags = if fs_type == "xfs" {
                MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOATIME
            } else {
                MsFlags::MS_NOSUID
                    | MsFlags::MS_NODEV
                    | MsFlags::MS_NOATIME
                    | MsFlags::MS_NODIRATIME
            };
            if let Err(err) = nix::mount::mount(
                Some(device),
                mount_path,
                Some(fs_type),
                rw_flags,
                Option::<&str>::None,
            ) && err != nix::errno::Errno::EBUSY
            {
                eprintln!(
                    "mabox guest-agent PID 1 blk rwsync mount {device} ({fs_type}) -> {mount_path} warning: {err}"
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
                Some(fs_type),
                MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
                Option::<&str>::None,
            ) && err != nix::errno::Errno::EBUSY
            {
                eprintln!(
                    "mabox guest-agent PID 1 ephemeral lower mount {device} ({fs_type}) -> {lower} warning: {err}"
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
fn mount_guest_pmem_directive(idx: usize, device: &str, mount_path: &str, ephemeral: bool) {
    use nix::mount::MsFlags;

    let ro_flags = MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV;
    let mount_dax_or_ro = |target: &str| -> Result<(), nix::errno::Errno> {
        match nix::mount::mount(
            Some(device),
            target,
            Some("ext4"),
            ro_flags,
            Some("dax=always"),
        ) {
            Ok(()) | Err(nix::errno::Errno::EBUSY) => Ok(()),
            Err(_) => match nix::mount::mount(
                Some(device),
                target,
                Some("ext4"),
                ro_flags,
                Option::<&str>::None,
            ) {
                Ok(()) | Err(nix::errno::Errno::EBUSY) => Ok(()),
                Err(err) => Err(err),
            },
        }
    };

    if !ephemeral {
        let _ = std::fs::create_dir_all(mount_path);
        if let Err(err) = mount_dax_or_ro(mount_path) {
            eprintln!(
                "mabox guest-agent PID 1 pmem ro dax mount {device} -> {mount_path} warning: {err}"
            );
        }
        return;
    }

    let lower = format!("/run/mabox-mounts/pmem_lower_{idx}");
    let upper = format!("/run/mabox-mounts/pmem_upper_{idx}");
    let work = format!("/run/mabox-mounts/pmem_work_{idx}");
    for dir in [lower.as_str(), upper.as_str(), work.as_str(), mount_path] {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Err(err) = mount_dax_or_ro(lower.as_str()) {
        eprintln!(
            "mabox guest-agent PID 1 pmem ephemeral lower mount {device} -> {lower} warning: {err}"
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
            "mabox guest-agent PID 1 pmem ephemeral overlay mount -> {mount_path} warning: {err}"
        );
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
fn bind_mount_file_readonly(
    source_path: &str,
    target_path: &str,
    label: &str,
    skip_if_source_missing: bool,
) {
    use nix::mount::MsFlags;

    if skip_if_source_missing && !Path::new(source_path).exists() {
        return;
    }
    if let Some(parent) = Path::new(target_path).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if !Path::new(target_path).exists() {
        let _ = std::fs::write(target_path, b"");
    }
    // Linux ignores MS_RDONLY on an initial MS_BIND call; enforcing true kernel-level
    // read-only bind mounts requires MS_BIND followed by MS_BIND | MS_REMOUNT | MS_RDONLY.
    match nix::mount::mount(
        Some(source_path),
        target_path,
        Option::<&str>::None,
        MsFlags::MS_BIND,
        Option::<&str>::None,
    ) {
        Ok(()) => {
            if let Err(remount_err) = nix::mount::mount(
                Option::<&str>::None,
                target_path,
                Option::<&str>::None,
                MsFlags::MS_BIND | MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY,
                Option::<&str>::None,
            ) {
                eprintln!(
                    "mabox guest-agent PID 1 {label} ro-remount {source_path} -> {target_path} warning: {remount_err}"
                );
            }
        }
        Err(err) => {
            let _ = std::fs::remove_file(target_path);
            if let Err(sym_err) = std::os::unix::fs::symlink(source_path, target_path) {
                eprintln!(
                    "mabox guest-agent PID 1 {label} {source_path} -> {target_path} warning: mount={err}, symlink={sym_err}"
                );
            }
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
            GuestBootMount::Pmem {
                device,
                mount_path,
                ephemeral,
            } => mount_guest_pmem_directive(idx, device, mount_path, *ephemeral),
            GuestBootMount::VaultBind {
                source_path,
                target_path,
            } => bind_mount_file_readonly(source_path, target_path, "vault bind", false),
            GuestBootMount::BindReadOnly {
                source_path,
                target_path,
            } => bind_mount_file_readonly(source_path, target_path, "ro bind", true),
            GuestBootMount::Vfs { mount_path, .. } => {
                // Pre-create the mountpoint directory so `MountAttach` over vsock
                // port 1028 can mount `fuse.mabox-vfs` immediately upon connect.
                let _ = std::fs::create_dir_all(mount_path);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn rootfs_is_readonly_or_pmem() -> bool {
    if let Ok(cmdline) = std::fs::read_to_string("/proc/cmdline")
        && cmdline
            .split_whitespace()
            .any(|tok| tok.starts_with("root=/dev/pmem") || tok == "ro")
    {
        return true;
    }
    if let Ok(mounts) = std::fs::read_to_string("/proc/mounts") {
        for line in mounts.lines() {
            let mut parts = line.split_whitespace();
            let _dev = parts.next();
            let mp = parts.next();
            let _fstype = parts.next();
            let opts = parts.next();
            if mp == Some("/")
                && opts.is_some_and(|o| {
                    o.split(',')
                        .any(|flag| flag == "ro" || flag.starts_with("dax"))
                })
            {
                return true;
            }
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn tune_guest_runtime_for_throughput() {
    use nix::mount::MsFlags;

    // NEVER remount a read-only `virtio-pmem` DAX rootfs as read-write!
    // Firecracker's `virtio_pmem` driver does not call `set_disk_ro()`, so an
    // rw remount succeeds at the VFS layer and causes a ~44x KVM EPT write-fault
    // storm whenever user code (e.g. Python `__pycache__`) attempts a write.
    if rootfs_is_readonly_or_pmem() {
        let _ = nix::mount::mount(
            Option::<&str>::None,
            "/",
            Option::<&str>::None,
            MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY | MsFlags::MS_NOATIME | MsFlags::MS_NODIRATIME,
            Option::<&str>::None,
        );
        return;
    }

    // Best-effort remount `/` with noatime/nodiratime + relaxed ext4 commit interval
    // to eliminate atime writes and frequent journal flushes during `pnpm`/`cargo` bursts.
    // Note: keep guest THP at kernel default (`madvise`); live GCP c4-lssd benchmarks
    // showed forcing `always` adds ~2.5-3% overhead on short-lived Node/turbo worker forks.
    let remount_flags = MsFlags::MS_REMOUNT | MsFlags::MS_NOATIME | MsFlags::MS_NODIRATIME;
    if nix::mount::mount(
        Option::<&str>::None,
        "/",
        Option::<&str>::None,
        remount_flags,
        Some("commit=60"),
    )
    .is_err()
    {
        let _ = nix::mount::mount(
            Option::<&str>::None,
            "/",
            Option::<&str>::None,
            remount_flags,
            Option::<&str>::None,
        );
    }
    // Match systemd PID 1 shared root mount propagation so nested container
    // bind mounts (`:shared` / `:rshared`) work inside Firecracker L3 VMs.
    let _ = nix::mount::mount(
        Option::<&str>::None,
        "/",
        Option::<&str>::None,
        MsFlags::MS_REC | MsFlags::MS_SHARED,
        Option::<&str>::None,
    );
}

/// Ensures `tmp_dir` exists on a writable rootfs with `01777` permissions so large build/package
/// workloads (e.g. `bun install`, `cargo`, Docker layers) can use rootfs disk space instead of
/// hitting `ENOSPC` on a RAM-capped 50% `tmpfs`. Returns `true` only when `tmp_dir` is NOT
/// writable (e.g. read-only rootfs), signaling PID 1 bootstrap to fall back to mounting `tmpfs`.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn prepare_tmp_dir_or_need_tmpfs(tmp_dir: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    if std::fs::create_dir_all(tmp_dir).is_err() {
        return true;
    }
    let probe = tmp_dir.join(".mabox-rw-probe");
    match std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            let _ = std::fs::set_permissions(tmp_dir, std::fs::Permissions::from_mode(0o1777));
            false
        }
        Err(_) => true,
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
        mount_cgroup_v2_hierarchy();
        tune_guest_runtime_for_throughput();
        mount_pseudo_fs("devtmpfs", "/dev", "devtmpfs", MsFlags::MS_NOSUID);
        ensure_std_dev_symlinks();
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
        if prepare_tmp_dir_or_need_tmpfs(Path::new("/tmp")) {
            mount_pseudo_fs_with_data(
                "tmpfs",
                "/tmp",
                "tmpfs",
                MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
                Some("mode=1777"),
            );
        }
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
        enable_guest_container_sysctls();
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
fn read_bounded_pty_open_line<R: BufRead>(reader: &mut R) -> Result<Option<String>, String> {
    let mut open_buf = Vec::new();
    let max_read = u64::try_from(MAX_PTY_OPEN_LINE_BYTES + 1).unwrap_or(u64::MAX);
    match reader
        .by_ref()
        .take(max_read)
        .read_until(b'\n', &mut open_buf)
    {
        Ok(0) => Ok(None),
        Ok(n) if n > MAX_PTY_OPEN_LINE_BYTES || !open_buf.ends_with(b"\n") => Err(format!(
            "PTY open request exceeded {MAX_PTY_OPEN_LINE_BYTES} bytes or missed newline"
        )),
        Ok(_) => String::from_utf8(open_buf)
            .map(Some)
            .map_err(|err| format!("invalid UTF-8 in PTY open request: {err}")),
        Err(err) => Err(format!("failed to read PTY open request: {err}")),
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_lines)]
fn handle_pty_connection(stream: VsockStream, agent: &GuestAgent) {
    let Ok(writer_stream) = stream.try_clone() else {
        return;
    };
    let writer = Arc::new(Mutex::new(writer_stream));
    let mut reader = BufReader::new(stream);

    let open_line = match read_bounded_pty_open_line(&mut reader) {
        Ok(Some(line)) => line,
        Ok(None) => return,
        Err(err) => {
            if let Ok(mut w) = writer.lock() {
                let _ = write_pty_frame(&mut *w, &PtyFrame::Error(err));
            }
            return;
        }
    };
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

    let (merged_env, resolved_cwd) = agent.effective_exec_env_and_cwd(&req.env, req.cwd.as_deref());
    let spawn_program = GuestAgent::resolve_program_in_path(&req.program, &merged_env);
    let mut cmd = CommandBuilder::new(&spawn_program);
    cmd.args(&req.args);
    if let Some(cwd) = resolved_cwd {
        cmd.cwd(cwd);
    }
    if !merged_env.contains_key("TERM") {
        cmd.env("TERM", "xterm-256color");
    }
    if !merged_env.contains_key("PATH") {
        cmd.env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        );
    }
    for (k, v) in &merged_env {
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

#[cfg(target_os = "linux")]
fn spawn_vfs_bridge_listener() {
    use mabox_guest_agent::vfs_bridge::{GuestVfsBridge, LinuxDevFuseMounter};

    thread::spawn(move || {
        let Ok(listener) =
            VsockListener::bind(&VsockAddr::new(VMADDR_CID_ANY, GUEST_VFS_VSOCK_PORT))
        else {
            return;
        };
        // One shared bridge instance outlives individual vsock connections so
        // `/dev/fuse` descriptors survive Pause/Resume/Fork/Restore reconnects.
        let bridge = Arc::new(GuestVfsBridge::new(Arc::new(LinuxDevFuseMounter)));
        for incoming in listener.incoming() {
            let Ok(reader_stream) = incoming else {
                continue;
            };
            let Ok(writer_stream) = reader_stream.try_clone() else {
                continue;
            };
            if let Err(err) = bridge.serve_connection(reader_stream, writer_stream) {
                eprintln!("mabox guest-agent VFS vsock connection ended: {err}");
            }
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
                Ok(Some(
                    PipeFrame::Stdout(_)
                    | PipeFrame::Stderr(_)
                    | PipeFrame::Exit(_)
                    | PipeFrame::Error(_),
                )) => {}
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
fn spawn_mesh_peer_forwarders(
    bound: &Arc<Mutex<HashSet<(Ipv4Addr, u16)>>>,
    routes: &[GuestMeshPeerRoute],
) {
    for route in routes {
        let key = (route.loopback_ip, route.port);
        {
            let mut guard = bound
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !guard.insert(key) {
                continue;
            }
        }
        let target_host = route.service_name.clone();
        let target_port = route.port;
        let bind_ip = route.loopback_ip;
        thread::spawn(move || {
            let Ok(listener) = TcpListener::bind((bind_ip, target_port)) else {
                return;
            };
            for incoming in listener.incoming() {
                let Ok(tcp) = incoming else {
                    continue;
                };
                let host = target_host.clone();
                thread::spawn(move || {
                    let host_addr = VsockAddr::new(VMADDR_CID_HOST, HOST_MESH_VSOCK_PORT);
                    let Ok(mut vsock_stream) = VsockStream::connect(&host_addr) else {
                        return;
                    };
                    let dial_line = format!("DIAL {host} {target_port}\n");
                    if vsock_stream.write_all(dial_line.as_bytes()).is_err()
                        || vsock_stream.flush().is_err()
                    {
                        return;
                    }
                    let mut reply = Vec::with_capacity(64);
                    let mut b = [0_u8; 1];
                    loop {
                        match vsock_stream.read(&mut b) {
                            Ok(1) => {
                                if b[0] == b'\n' {
                                    break;
                                }
                                reply.push(b[0]);
                                if reply.len() > 256 {
                                    return;
                                }
                            }
                            _ => return,
                        }
                    }
                    if reply.starts_with(b"OK") {
                        splice_tcp_and_vsock(tcp, vsock_stream);
                    }
                });
            }
        });
    }
}

#[cfg(unix)]
fn main() -> io::Result<()> {
    let is_pid1 = bootstrap_pid1_if_needed();
    let listener = VsockListener::bind(&VsockAddr::new(VMADDR_CID_ANY, GUEST_AGENT_VSOCK_PORT))?;
    let bound_mesh_listeners: Arc<Mutex<HashSet<(Ipv4Addr, u16)>>> =
        Arc::new(Mutex::new(HashSet::new()));
    let mesh_hook_state = Arc::clone(&bound_mesh_listeners);
    let agent = GuestAgent::default().with_mesh_route_hook(move |routes| {
        spawn_mesh_peer_forwarders(&mesh_hook_state, routes);
    });
    spawn_proxy_forwarder();
    spawn_ingress_listener();
    spawn_pty_listener(agent.clone());
    spawn_pipe_listener();
    #[cfg(target_os = "linux")]
    spawn_vfs_bridge_listener();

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
        CGROUP2_MOUNT_OPTION_CANDIDATES, CgroupMountOutcome, DEFAULT_GUEST_PROXY_ADDR,
        GuestBlkMode, GuestBootMount, GuestNetDirective, enable_cgroup_v2_subtree_controllers,
        enable_cgroup_v2_subtree_controllers_with, format_cgroup_v2_subtree_control,
        mount_cgroup_v2_hierarchy_with, parse_cgroup_v2_controllers, parse_guest_boot_directives,
        resolve_proxy_addr, should_run_pid1_bootstrap,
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

    #[cfg(unix)]
    #[test]
    fn prepare_tmp_dir_prefers_writable_rootfs_and_falls_back_when_unwritable() {
        use std::os::unix::fs::PermissionsExt;

        let base = std::env::temp_dir().join(format!("mabox-tmp-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let writable = base.join("rw-tmp");
        assert!(!super::prepare_tmp_dir_or_need_tmpfs(&writable));
        let mode = std::fs::metadata(&writable)
            .expect("writable tmp dir metadata")
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o1777);
        assert!(!writable.join(".mabox-rw-probe").exists());

        // Passing a file path as tmp_dir simulates an unwritable/non-directory target -> needs tmpfs.
        let file_blocker = base.join("not-a-dir");
        std::fs::write(&file_blocker, b"x").expect("write blocker file");
        assert!(super::prepare_tmp_dir_or_need_tmpfs(&file_blocker));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn parse_guest_boot_directives_decodes_grow_mounts_and_vaults() {
        let cmdline = "console=ttyS0 root=/dev/vda rw mabox.grow_root=1 \
            mabox.mount=tmpfs:/scratch:rw \
            mabox.mount=blk:/dev/vdb:/workspace:ephemeral \
            mabox.mount=blk:/dev/vdc:/data:rw \
            mabox.mount=blk:/dev/vdd:/run/mabox-vaults:ro \
            mabox.mount=blk:/dev/vde:/mnt/bench-volume:rwsync \
            mabox.mount=pmem:/dev/pmem0:/data:ro \
            mabox.mount=pmem:/dev/pmem1:/workspace-dax:ephemeral \
            mabox.mount=pmem:/dev/pmem2:/bad-rw:rw \
            mabox.mount=vfs:1:/mnt/oss:ro \
            mabox.mount=vfs:2:/mnt/skills:rw \
            mabox.vault=/run/mabox-vaults/s0:/run/secrets/api-key \
            mabox.bind=/.mabox/harness/bin/codex:/usr/local/bin/codex \
            mabox.bind=/.mabox/harness/../escape:/usr/bin/bad \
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
                GuestBootMount::Blk {
                    device: "/dev/vde".into(),
                    mount_path: "/mnt/bench-volume".into(),
                    mode: GuestBlkMode::PersistentReadWrite,
                },
                GuestBootMount::Pmem {
                    device: "/dev/pmem0".into(),
                    mount_path: "/data".into(),
                    ephemeral: false,
                },
                GuestBootMount::Pmem {
                    device: "/dev/pmem1".into(),
                    mount_path: "/workspace-dax".into(),
                    ephemeral: true,
                },
                GuestBootMount::Vfs {
                    mount_id: 1,
                    mount_path: "/mnt/oss".into(),
                    read_only: true,
                },
                GuestBootMount::Vfs {
                    mount_id: 2,
                    mount_path: "/mnt/skills".into(),
                    read_only: false,
                },
                GuestBootMount::VaultBind {
                    source_path: "/run/mabox-vaults/s0".into(),
                    target_path: "/run/secrets/api-key".into(),
                },
                GuestBootMount::BindReadOnly {
                    source_path: "/.mabox/harness/bin/codex".into(),
                    target_path: "/usr/local/bin/codex".into(),
                },
            ]
        );
    }

    #[test]
    fn detects_xfs_and_ext4_block_superblocks() {
        let dir =
            std::env::temp_dir().join(format!("mabox-guest-fs-detect-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let xfs_file = dir.join("vol.xfs");
        let ext4_file = dir.join("vol.ext4");
        std::fs::write(&xfs_file, b"XFSB\x00\x00\x10\x00").expect("write xfs magic");
        std::fs::write(&ext4_file, b"\x00\x00\x00\x00ext4").expect("write ext4 bytes");

        assert_eq!(
            super::detect_block_fs_type(xfs_file.to_str().unwrap()),
            "xfs"
        );
        assert_eq!(
            super::detect_block_fs_type(ext4_file.to_str().unwrap()),
            "ext4"
        );
        assert_eq!(
            super::detect_block_fs_type(dir.join("missing").to_str().unwrap()),
            "ext4"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn pty_open_line_is_bounded_to_16_kib() {
        let mut ok_reader = std::io::Cursor::new(b"{\"program\":\"/bin/sh\"}\nrest".to_vec());
        let line = super::read_bounded_pty_open_line(&mut ok_reader)
            .expect("valid open line")
            .expect("non-eof");
        assert_eq!(line, "{\"program\":\"/bin/sh\"}\n");

        let oversized = vec![b'a'; super::MAX_PTY_OPEN_LINE_BYTES + 128];
        let mut bad_reader = std::io::Cursor::new(oversized);
        assert!(super::read_bounded_pty_open_line(&mut bad_reader).is_err());
    }

    #[test]
    fn cgroup_v2_controller_parsing_deduplicates_and_formats_subtree_directives() {
        let parsed = parse_cgroup_v2_controllers(
            "  cpuset cpu io memory hugetlb pids cpu rdma ../escape BAD-NAME misc \n",
        );
        assert_eq!(
            parsed,
            vec![
                "cpuset", "cpu", "io", "memory", "hugetlb", "pids", "rdma", "misc"
            ]
        );
        assert_eq!(
            format_cgroup_v2_subtree_control(&parsed),
            "+cpuset +cpu +io +memory +hugetlb +pids +rdma +misc"
        );
        assert_eq!(
            parse_cgroup_v2_controllers("   \n\t "),
            Vec::<String>::new()
        );
    }

    #[test]
    fn cgroup_v2_subtree_delegation_handles_batch_fast_path_and_partial_fallback() {
        let controllers = parse_cgroup_v2_controllers("cpuset cpu io memory hugetlb pids");

        // Fast path: single batch write enables all controllers in one syscall.
        let mut writes = Vec::new();
        let enabled = enable_cgroup_v2_subtree_controllers_with(&controllers, |payload| {
            writes.push(payload.to_owned());
            Ok::<(), &'static str>(())
        });
        assert_eq!(enabled, controllers);
        assert_eq!(writes, vec!["+cpuset +cpu +io +memory +hugetlb +pids"]);

        // Partial fallback: if batch fails (e.g. hugetlb unsupported), each supported
        // controller is still delegated individually so dockerd/runc nesting works.
        let mut fallback_writes = Vec::new();
        let enabled_partial = enable_cgroup_v2_subtree_controllers_with(&controllers, |payload| {
            fallback_writes.push(payload.to_owned());
            if payload.contains("hugetlb") {
                Err("EINVAL")
            } else {
                Ok(())
            }
        });
        assert_eq!(
            enabled_partial,
            vec!["cpuset", "cpu", "io", "memory", "pids"]
        );
        assert_eq!(fallback_writes.len(), 1 + controllers.len());
    }

    #[test]
    fn cgroup_v2_mount_helper_degrades_options_handles_ebusy_and_delegates_controllers() {
        let base = std::env::temp_dir().join(format!(
            "mabox-cgroup2-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("mkdir mock cgroup root");
        std::fs::write(
            base.join("cgroup.controllers"),
            b"cpuset cpu io memory pids\n",
        )
        .expect("write mock cgroup.controllers");

        // 1. Degrades from nsdelegate,memory_recursiveprot (EINVAL) to nsdelegate (Mounted)
        //    and writes `+cpuset +cpu +io +memory +pids` into cgroup.subtree_control.
        let mut tried_opts = Vec::new();
        let enabled = mount_cgroup_v2_hierarchy_with(&base, |_target, opts| {
            tried_opts.push(opts.map(str::to_owned));
            if opts == Some("nsdelegate,memory_recursiveprot") {
                CgroupMountOutcome::RetryWithSimplerOptions("EINVAL".to_owned())
            } else {
                CgroupMountOutcome::Mounted
            }
        })
        .expect("mount with option fallback must succeed");
        assert_eq!(
            tried_opts,
            vec![
                CGROUP2_MOUNT_OPTION_CANDIDATES[0].map(str::to_owned),
                CGROUP2_MOUNT_OPTION_CANDIDATES[1].map(str::to_owned),
            ]
        );
        assert_eq!(enabled, vec!["cpuset", "cpu", "io", "memory", "pids"]);
        assert_eq!(
            std::fs::read_to_string(base.join("cgroup.subtree_control")).expect("read subtree"),
            "+cpuset +cpu +io +memory +pids"
        );

        // 2. Idempotent EBUSY (already mounted) still delegates subtree controllers cleanly.
        let _ = std::fs::remove_file(base.join("cgroup.subtree_control"));
        let enabled_ebusy = mount_cgroup_v2_hierarchy_with(&base, |_target, _opts| {
            CgroupMountOutcome::AlreadyMounted
        })
        .expect("EBUSY must be treated as idempotent success");
        assert_eq!(enabled_ebusy, vec!["cpuset", "cpu", "io", "memory", "pids"]);
        assert_eq!(
            enable_cgroup_v2_subtree_controllers(&base),
            vec!["cpuset", "cpu", "io", "memory", "pids"]
        );

        // 3. Fatal mount error propagates without hanging.
        let fatal = mount_cgroup_v2_hierarchy_with(&base, |_target, _opts| {
            CgroupMountOutcome::Fatal("EPERM".to_owned())
        });
        assert_eq!(fatal.unwrap_err(), "EPERM");

        let _ = std::fs::remove_dir_all(&base);
    }
}
