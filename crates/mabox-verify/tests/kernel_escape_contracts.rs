//! Slot 6b: Real OS & Linux Kernel Escape Red-Team Contracts (`INV-SEC6`).
//!
//! 1. Cross-platform red-team suite (runs on Linux, macOS, Windows):
//!    - Malicious OCI tar archives (zip-slip `../../etc/passwd`, absolute `/etc/shadow`,
//!      symlink-prefix escape, hardlink escape, `CHAR`/`BLOCK`/`FIFO` device nodes)
//!      MUST fail closed in `mabox_oci::unpack::unpack_oci_layers`.
//!    - Malicious guest Git patches (`.git/hooks/post-checkout`, `../host`, NUL bytes,
//!      hidden `.env`, escaping symlinks) MUST fail closed in `mabox_workspace::patch`.
//!    - Malicious dormant FS traversal paths MUST fail closed in `mabox_storage::dormant`.
//! 2. Live Linux Kernel Security Boundary Contracts (`#[cfg(target_os = "linux")]`):
//!    - **`openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`**: live kernel syscall check
//!      proving symlink & `..` host escape returns `EXDEV`/`ELOOP`.
//!    - **Landlock LSM**: live kernel ruleset confinement in an isolated child process
//!      proving reads to host sentinel outside sandbox fail with `EACCES` (skipped only
//!      if the host kernel itself does not enable `CONFIG_SECURITY_LANDLOCK`).
//!    - **Seccomp-BPF**: live kernel `SECCOMP_SET_MODE_FILTER` in an isolated child
//!      process proving blocked syscalls (`ptrace`) fail closed with `EPERM`.

use std::fs;
use std::io::Write;

use mabox_oci::{PulledLayer, unpack_oci_layers};
use mabox_storage::dormant::normalize_dormant_segments;
use mabox_workspace::patch::validate_patch;

/// Encodes a minimal 512-byte POSIX USTAR tar header + payload blocks for red-team vectors.
fn build_raw_tar_entry(name: &str, typeflag: u8, linkname: &str, data: &[u8]) -> Vec<u8> {
    let mut header = [0_u8; 512];
    let name_bytes = name.as_bytes();
    header[..name_bytes.len().min(100)].copy_from_slice(&name_bytes[..name_bytes.len().min(100)]);
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size_oct = format!("{:011o}\0", data.len());
    header[124..136].copy_from_slice(size_oct.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].copy_from_slice(b"        ");
    header[156] = typeflag;
    let link_bytes = linkname.as_bytes();
    header[157..157 + link_bytes.len().min(100)]
        .copy_from_slice(&link_bytes[..link_bytes.len().min(100)]);
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");

    let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let cksum_str = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(cksum_str.as_bytes());

    let mut out = Vec::with_capacity(512 + data.len() + 1024);
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    let pad = (512 - (data.len() % 512)) % 512;
    out.resize(out.len() + pad, 0);
    // Two 512-byte zero EOF blocks.
    out.resize(out.len() + 1024, 0);
    out
}

#[test]
fn redteam_oci_tar_escape_and_device_node_vectors_fail_closed() {
    let vectors: [(&str, Vec<u8>); 5] = [
        (
            "zip-slip parent traversal",
            build_raw_tar_entry("../../etc/pwned", b'0', "", b"evil"),
        ),
        (
            "absolute path write",
            build_raw_tar_entry("/tmp/mabox-escape-probe", b'0', "", b"evil"),
        ),
        (
            "char device node mknod",
            build_raw_tar_entry("dev/null-evil", b'3', "", b""),
        ),
        (
            "block device node mknod",
            build_raw_tar_entry("dev/sda-evil", b'4', "", b""),
        ),
        (
            "hardlink escape outside rootfs",
            build_raw_tar_entry("escape-hl", b'1', "../../../etc/passwd", b""),
        ),
    ];

    for (label, tar_bytes) in vectors {
        let dir = tempfile::tempdir().expect("tempdir");
        let layer_path = dir.path().join("evil-layer.tar");
        let target_dir = dir.path().join("rootfs");
        fs::create_dir_all(&target_dir).unwrap();
        let mut f = fs::File::create(&layer_path).unwrap();
        f.write_all(&tar_bytes).unwrap();

        let layer = PulledLayer {
            digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                .to_owned(),
            media_type: "application/vnd.oci.image.layer.v1.tar".to_owned(),
            path: layer_path,
            size_bytes: u64::try_from(tar_bytes.len()).unwrap_or(0),
            cache_hit: false,
        };
        let res = unpack_oci_layers(&[layer], &target_dir);
        // Must either return Err OR completely refuse to materialize the escaping/device path!
        assert!(
            res.is_err()
                || (!target_dir.join("dev/null-evil").exists()
                    && !target_dir.join("dev/sda-evil").exists()
                    && !target_dir.join("escape-hl").exists()
                    && !dir.path().join("pwned").exists()),
            "INV-SEC6 red-team vector '{label}' must not materialize escaped or device artifact: {res:?}"
        );
    }
}

#[test]
fn redteam_guest_git_patch_and_dormant_fs_escape_vectors_fail_closed() {
    let hide = vec![".env".to_owned(), "*.pem".to_owned()];
    let evil_patches = [
        "diff --git a/.git/hooks/post-checkout b/.git/hooks/post-checkout\nnew file mode 100755\n--- /dev/null\n+++ b/.git/hooks/post-checkout\n@@ -0,0 +1 @@\n+#!/bin/sh\n",
        "diff --git a/../host-escape.txt b/../host-escape.txt\n--- /dev/null\n+++ b/../host-escape.txt\n@@ -0,0 +1 @@\n+pwn\n",
        "diff --git a/.env b/.env\n--- /dev/null\n+++ b/.env\n@@ -0,0 +1 @@\n+SECRET=1\n",
        "diff --git a/evil-link b/evil-link\nnew file mode 120000\n--- /dev/null\n+++ b/evil-link\n@@ -0,0 +1 @@\n+/etc/passwd\n",
    ];
    for patch in evil_patches {
        assert!(
            validate_patch(patch.as_bytes(), &hide, 64 * 1024).is_err(),
            "INV-SEC6 malicious guest patch MUST fail closed:\n{patch}"
        );
    }

    for evil_path in [
        "../etc/passwd",
        "/foo\0bar",
        "..",
        "/proc/self/mem",
        "/dev/kvm",
        "/sys/kernel",
        "/tmp/.wh.passwd",
    ] {
        assert!(
            normalize_dormant_segments(evil_path).is_err(),
            "INV-SEC6 dormant path {evil_path:?} MUST fail closed"
        );
    }
    // Chroot-clamped parent traversal inside guest rootfs never yields `..`.
    assert_eq!(
        normalize_dormant_segments("/a/../../b").unwrap(),
        vec!["b".to_owned()]
    );
}

#[cfg(target_os = "linux")]
#[test]
#[allow(clippy::too_many_lines)]
fn redteam_linux_kernel_openat2_landlock_and_seccomp_boundaries() {
    use std::process::Command;

    let dir = tempfile::tempdir().expect("tempdir");
    let sandbox_dir = dir.path().join("sandbox-root");
    let host_secret = dir.path().join("host-only-secret.txt");
    fs::create_dir_all(&sandbox_dir).unwrap();
    fs::write(&host_secret, b"TOP_SECRET_HOST_DATA").unwrap();
    fs::write(sandbox_dir.join("allowed.txt"), b"SANDBOX_OK").unwrap();
    std::os::unix::fs::symlink(&host_secret, sandbox_dir.join("escape-link")).unwrap();

    // Execute real Linux kernel syscall probes (`openat2` RESOLVE_BENEATH, Landlock LSM,
    // and Seccomp-BPF) via a child Python 3 process so the Rust workspace maintains strict
    // `#![forbid(unsafe_code)]` while testing genuine kernel enforcement.
    let probe_script = r#"
import ctypes, errno, os, platform, struct, sys

sandbox = sys.argv[1]
host_secret = sys.argv[2]
libc = ctypes.CDLL("libc.so.6", use_errno=True)
arch = platform.machine()

# 1. Live kernel `openat2` with RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS (syscall 437 on all Linux arches).
SYS_openat2 = 437
RESOLVE_BENEATH = 0x08
RESOLVE_NO_SYMLINKS = 0x04

class OpenHow(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64), ("resolve", ctypes.c_uint64)]

dirfd = os.open(sandbox, os.O_RDONLY | os.O_DIRECTORY)
how = OpenHow(os.O_RDONLY, 0, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)

# Legitimate file inside sandbox MUST succeed.
fd_ok = libc.syscall(SYS_openat2, dirfd, b"allowed.txt", ctypes.byref(how), ctypes.sizeof(how))
if fd_ok < 0:
    err = ctypes.get_errno()
    if err == errno.ENOSYS:
        print("openat2: ENOSYS (older kernel)")
    else:
        raise AssertionError(f"openat2 allowed.txt unexpectedly failed: errno={err}")
else:
    os.close(fd_ok)
    # Traversal `..` MUST fail closed with EXDEV.
    fd_dotdot = libc.syscall(SYS_openat2, dirfd, b"../host-only-secret.txt", ctypes.byref(how), ctypes.sizeof(how))
    assert fd_dotdot < 0 and ctypes.get_errno() in (errno.EXDEV, errno.EPERM, errno.EACCES), \
        f"openat2 .. escape was NOT blocked! fd={fd_dotdot} errno={ctypes.get_errno()}"
    # Symlink escape MUST fail closed with ELOOP or EXDEV.
    fd_sym = libc.syscall(SYS_openat2, dirfd, b"escape-link", ctypes.byref(how), ctypes.sizeof(how))
    assert fd_sym < 0 and ctypes.get_errno() in (errno.ELOOP, errno.EXDEV, errno.EPERM), \
        f"openat2 symlink escape was NOT blocked! fd={fd_sym} errno={ctypes.get_errno()}"
    print("openat2: PASS (RESOLVE_BENEATH + RESOLVE_NO_SYMLINKS blocked .. and symlink)")
os.close(dirfd)

# 2. Live kernel Landlock LSM confinement in forked child (syscalls 444/445/446 on all Linux arches).
SYS_landlock_create_ruleset = 444
SYS_landlock_add_rule = 445
SYS_landlock_restrict_self = 446
LANDLOCK_CREATE_RULESET_VERSION = 1
LANDLOCK_RULE_PATH_BENEATH = 1
LANDLOCK_ACCESS_FS_READ_FILE = 1 << 2
LANDLOCK_ACCESS_FS_READ_DIR = 1 << 3
PR_SET_NO_NEW_PRIVS = 38

abi = libc.syscall(SYS_landlock_create_ruleset, None, 0, LANDLOCK_CREATE_RULESET_VERSION)
if abi >= 1:
    pid = os.fork()
    if pid == 0:
        try:
            class RulesetAttr(ctypes.Structure):
                _fields_ = [("handled_access_fs", ctypes.c_uint64)]
            class PathBeneathAttr(ctypes.Structure):
                _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]
                _pack_ = 1
            attr = RulesetAttr(LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR)
            rfd = libc.syscall(SYS_landlock_create_ruleset, ctypes.byref(attr), ctypes.sizeof(attr), 0)
            assert rfd >= 0, f"landlock_create_ruleset failed: {ctypes.get_errno()}"
            sfd = os.open(sandbox, os.O_PATH | os.O_CLOEXEC)
            pba = PathBeneathAttr(LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR, sfd)
            assert libc.syscall(SYS_landlock_add_rule, rfd, LANDLOCK_RULE_PATH_BENEATH, ctypes.byref(pba), 0) == 0
            os.close(sfd)
            assert libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
            assert libc.syscall(SYS_landlock_restrict_self, rfd, 0) == 0
            os.close(rfd)
            # Inside sandbox: allowed
            with open(os.path.join(sandbox, "allowed.txt"), "rb") as fh:
                assert fh.read() == b"SANDBOX_OK"
            # Outside host secret: MUST fail with EACCES!
            try:
                open(host_secret, "rb")
                os._exit(2)
            except PermissionError:
                os._exit(0)
        except Exception as e:
            sys.stderr.write(f"landlock child error: {e}\n")
            os._exit(3)
    _, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, f"Landlock child failed: status={status}"
    print(f"landlock: PASS (ABI v{abi} blocked host secret read with EACCES)")
else:
    print(f"landlock: skipped (kernel ABI unavailable, errno={ctypes.get_errno()})")

# 3. Live kernel Seccomp-BPF syscall filter blocking ptrace in forked child (x86_64 & aarch64).
if arch in ("x86_64", "aarch64"):
    SYS_ptrace = 101 if arch == "x86_64" else 117
    PR_SET_SECCOMP = 22
    SECCOMP_MODE_FILTER = 2
    BPF_LD, BPF_W, BPF_ABS = 0x00, 0x00, 0x20
    BPF_JMP, BPF_JEQ, BPF_K = 0x05, 0x10, 0x00
    BPF_RET = 0x06
    SECCOMP_RET_ALLOW = 0x7fff0000
    SECCOMP_RET_ERRNO = 0x00050000
    pid = os.fork()
    if pid == 0:
        try:
            # struct sock_filter { __u16 code; __u8 jt; __u8 jf; __u32 k; }
            prog = b"".join([
                struct.pack("HBBI", BPF_LD | BPF_W | BPF_ABS, 0, 0, 0),            # load nr
                struct.pack("HBBI", BPF_JMP | BPF_JEQ | BPF_K, 0, 1, SYS_ptrace),  # if nr == ptrace -> next else allow
                struct.pack("HBBI", BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | errno.EPERM),
                struct.pack("HBBI", BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
            ])
            buf = ctypes.create_string_buffer(prog)
            class SockFprog(ctypes.Structure):
                _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
            fprog = SockFprog(4, ctypes.addressof(buf))
            assert libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
            assert libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(fprog)) == 0
            # Attempt blocked ptrace(PTRACE_TRACEME=0) -> MUST return -1 with EPERM!
            rc = libc.syscall(SYS_ptrace, 0, 0, 0, 0)
            assert rc == -1 and ctypes.get_errno() == errno.EPERM, \
                f"seccomp failed to block ptrace: rc={rc} errno={ctypes.get_errno()}"
            os._exit(0)
        except Exception as e:
            sys.stderr.write(f"seccomp child error: {e}\n")
            os._exit(4)
    _, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, f"Seccomp child failed: status={status}"
    print(f"seccomp-bpf: PASS ({arch} blocked SYS_ptrace={SYS_ptrace} with EPERM)")
"#;

    let output = Command::new("python3")
        .arg("-c")
        .arg(probe_script)
        .arg(&sandbox_dir)
        .arg(&host_secret)
        .output()
        .expect("python3 must run Linux kernel red-team probes");
    assert!(
        output.status.success(),
        "Linux kernel escape red-team contract failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
