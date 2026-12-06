# ADR-015: Host-Managed VFS (`mabox-vfs`) and Guest-Side FUSE (`GuestFuse`)

- **Status**: Implemented (Phase 1–3)
- **Date**: 2026-12-05
- **Prerequisites**: [ADR-014: Abstract Isolation Tiers and Serverless Services](./ADR-014-abstract-isolation-tiers-and-serverless-services.md)

---

## 1. Context & Design Positioning

Agent workloads running on Mabox require two distinct categories of storage that must **never** be conflated:

| Workload Category | Mabox Primitive | Semantics & Properties |
|---|---|---|
| **Agent workspace & heavy random-write POSIX** (`git`, `sqlite`, `npm`, `cargo`, `/tmp`, `/run`) | Sandbox local rootfs (block-level CoW `ext4` + `Checkpoint` / `RestoreMode::Disk`) | 100% native random-write POSIX at kernel block speed |
| **External cloud object storage** (arbitrary S3 / Aliyun OSS / Cloudflare R2 / GCS / MinIO, user uploads, Memory stores, Outputs) | **`MountKind::ObjectStore`** (host-managed `crates/mabox-vfs`) | **No in-place random writes**; default read-only with explicit user-controlled write switches; zero-disk streaming Multipart uploads; zero credentials inside sandboxes; unified across Dormant/L1/L2/L3 |
| **OCI images & artifacts** (model weights, toolchains, Skills, benchmark repos) | **`MountKind::OciImage`** (host-managed `crates/mabox-vfs` + `mabox-oci`) | Default read-only (optional `ephemeral_cow`); eStargz/`zstd:chunked` TOC lazy pull & standard layer Peer CAS reuse |
| **User-run FUSE inside sandboxes** (`AppImage`/`squashfuse`, `fuse-overlayfs`, `sshfs`, custom FUSE) | **`RuntimeCapability::GuestFuse`** | Native on L3 (`Firecracker`/`AppleVz`), Sentry virtual FUSE on L2 (`gVisor`), fail-closed denied on multi-tenant L1 (`crun`) with automatic upward upgrade to L2/L3 |

---

## 2. Architecture Overview

```mermaid
flowchart TB
    subgraph CP["mabox-control"]
        API["MountSpec: ObjectStore / OciImage / VirtualFs<br/>flush(fence) · diff · rollback · invalidate · hot-mount"]
        CAP["RuntimeCapability::GuestFuse<br/>L3 native · L2 Sentry · L1 fail-closed auto-upgrade"]
    end

    subgraph HOST["mabox-node Host (crates/mabox-vfs)"]
        ENG["MaboxVfsEngine<br/>Virtual Inode Table · Permission Switches · Hard Quotas (statfs) · Fence Gate"]
        RCACHE["Tenant-Isolated Shared Read Cache<br/>Metadata + Negative Dcache + NVMe 256 KiB Chunk Cache"]
        WPIPE["Streaming Write Pipeline<br/>Sequential Multipart (8-16 MiB Host Buffer)<br/>+ Optional BarrierSync Staging & Commit Guard"]
        SSRF["Fail-Closed Outbound Guard<br/>Post-DNS IP Filter · Blocks Loopback/RFC1918/Metadata · Allowlist"]

        OSS["ObjectStoreBackend<br/>S3 / Aliyun OSS / R2 / GCS / MinIO"]
        OCI["OciVfsBackend (reuses mabox-oci)<br/>Lazy TOC + Peer CAS + Mandatory HEAD Auth"]

        ENG --> RCACHE --> SSRF
        ENG --> WPIPE --> SSRF
        SSRF --> OSS
        SSRF --> OCI
    end

    API --> ENG

    subgraph TRANS["Cross-Tier Zero-Privilege Transports (0 FUSE & 0 Credentials Inside Sandbox)"]
        DORM["Dormant (0 compute)<br/>In-process DormantFsHandler prefix router"]
        L1["L1 crun<br/>Host /dev/fuse + Linux 6.9+ Passthrough -> unprivileged bind mount"]
        L2["L2 gVisor<br/>Phase 1: Host FUSE + gofer<br/>Phase 2: Direct lisafs UDS (0 FUSE)"]
        L3FC["L3 Firecracker<br/>FUSE-over-vsock (:1028) stateless bridge"]
        L3VZ["L3 Apple VZ<br/>Native virtio-fs"]
    end

    ENG --> DORM
    ENG --> L1
    ENG --> L2
    ENG --> L3FC
    ENG --> L3VZ
```

---

## 3. Write Semantics & Agent Safety Model

Following battle-tested object-store filesystem principles (AWS Mountpoint for S3, Modal `CloudBucketMount`), Mabox **never silently drops or ignores writes by filename heuristics**. Instead, the filesystem remains 100% honest and protects buckets through explicit default-deny switches, hard quotas, and transactional barriers.

### 3.1 Explicit Default-Deny Permissions (`ObjectStorePermissions`)

```rust
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ObjectStorePermissions {
    /// Allows creating new files (sequential streaming write only).
    /// When all flags are false and `max_append_bytes == 0`, the mount is strictly read-only (`-EROFS`).
    #[serde(default)]
    pub allow_create: bool,
    /// Allows `O_TRUNC` full-file replacement of existing objects (in-place random write remains forbidden).
    #[serde(default)]
    pub allow_overwrite: bool,
    /// Allows `unlink` / `rmdir` of pre-existing bucket objects (default `false` blocks `rm -rf`).
    #[serde(default)]
    pub allow_delete: bool,
    /// Maximum existing file size eligible for `O_APPEND` (`0` = disabled by default).
    /// Users may enable small-file append (e.g. `4 MiB`) so `echo >> notes.md` succeeds
    /// while large objects still return `-EOPNOTSUPP`.
    #[serde(default)]
    pub max_append_bytes: u64,
}
```

- **In-place random writes strictly forbidden**: `O_RDWR` seek+write into the middle of an existing object always returns **`-EOPNOTSUPP`**, eliminating sparse dirty-block bitsets, read-merge amplification, 5 MiB `UploadPartCopy` stitching, and provider-specific append conflicts.
- **Agent-friendly atomic-save `rename(src, dst)`**:
  - Replacing an existing `dst` requires `allow_overwrite == true` (otherwise `-EACCES`).
  - Moving a **session-created temporary file** (`open(.tmp) -> write -> close -> rename(.tmp, dst)`) onto `dst` is permitted when `allow_create == true` (and `allow_overwrite == true` if `dst` exists) **without requiring `allow_delete == true`**. In `BarrierSync` this is a zero-OSS local staging swap; in `WriteThrough` it executes `CopyObject(If-Match)` + `DeleteObject(src)`.
  - Renaming a **pre-existing bucket object** removes its original key and therefore requires `allow_delete == true`.
  - Non-empty directory `rename` returns **`-EOPNOTSUPP`** (aligned with AWS Mountpoint for S3).
- **Zero-disk streaming sequential writes**: New or truncated objects stream through an **8 MiB sliding host buffer** directly into S3/OSS Multipart Upload, keeping host disk footprint near zero even for 50+ GB outputs.
- **Non-persistent POSIX special files**: Creating Unix domain sockets (`S_IFSOCK`), FIFOs (`S_IFIFO`), or device nodes returns **`-EOPNOTSUPP`**.
- **System path hard guard**: Control plane rejects mounting `ObjectStore`, `OciImage`, or `VirtualFs` onto `/`, `/tmp`, `/run`, `/proc`, `/sys`, `/dev`, `/etc`, `/usr`, `/bin`, `/lib`, `/sbin`, `/lib64`, or `/boot`.

### 3.2 Dual Sync Modes (`VfsSyncMode`)

| Mode | Durability Timing | Primary Use Cases |
|---|---|---|
| **`WriteThrough` (default)** | Streams directly to OSS; `close()` / `fsync()` awaits remote ACK and surfaces network errors as **`-EIO`** and stale fence errors as **`-EACCES`** | Output buckets, standard cloud mount semantics |
| **`BarrierSync`** | Isolates writes in host staging without mutating remote OSS until `POST .../flush(fence_token)`; supports `GET .../diff`, `POST .../rollback`, and **Commit Guard** (`max_deletes_per_flush`, `max_overwrites_per_flush` — tripping rejects the entire batch); automatically flushes on sandbox `Pause`/`Destroy` | OpenMA Memory Stores, reviewed/reversible agent writable mounts |

All writes enforce **`If-Match: <base_etag>`** optimistic concurrency by default (opt-out available only for legacy S3-compatible gateways lacking conditional writes) and support optional **`soft_delete_prefix`** server-side trash copy prior to deletion for non-versioned buckets.

### 3.3 Hard Quotas (Mapped to POSIX `statfs` / `df`)

| Quota Field | Default | Error on Exceed | Purpose |
|---|---|---|---|
| `max_staging_bytes` | `2 GiB` | `-ENOSPC` | Caps uncommitted staging / buffered write bytes; released on `flush` or upload completion |
| `max_dirty_files` | `10_000` | `-EDQUOT` | Prevents runaway small-file creation storms |
| `max_inodes` | `100_000` | `-ENOSPC` | Bounds host `InodeTable` memory footprint |
| `max_pending_uploads` / `max_uploads_per_minute` | `16` / configurable | Backpressure -> `-EDQUOT` | Prevents host OOM and remote OSS 429 throttling |

---

## 4. Arbitrary BYOC Object Storage & OCI Mount Security

### 4.1 `ObjectStoreBackend`
- Zero-config by default across AWS S3, Aliyun OSS, Cloudflare R2, GCS, and `MinIO` / `RustFS` / Ceph RGW: only `endpoint` and `bucket` are required (no redundant `provider` enum); `region` and `addressing_style` (`auto | virtual_host | path`) auto-detect from `endpoint` while remaining overridable for custom-domain proxies and VPC `SigV4` gateways.
- Deployment-dependent boundaries (`cache_ttl_ms` with `0` = always revalidate, `quotas`, `commit_guard`, `soft_delete_prefix`, `use_if_match`) default to safe zero-config values and remain overridable without forcing arbitrary presets.
- **Fail-Closed SSRF Guard**: Enforces HTTPS by default, forbids embedded userinfo and private redirects, and resolves DNS to reject Loopback, RFC1918, CGNAT, Link-Local (`169.254.0.0/16`), IPv6 ULA (`fc00::/7`), and IPv4-mapped IPv6 equivalents. Private MinIO or VPC OSS endpoints require explicit operator opt-in via `MABOX_VFS_ALLOWED_PRIVATE_ENDPOINTS`.
- **Tenant-Isolated Read Cache**: NVMe 256 KiB chunk cache keys strictly hash `(tenant_id, endpoint_hash, bucket, key, etag, chunk_idx)` and require backend auth verification before serving private cached chunks, paired with metadata + negative dentry caching and `READDIRPLUS`.
- **Wild-Bucket Compatibility**: Synthesizes virtual directories from `CommonPrefixes`, paginates large `ListObjectsV2` responses, rejects >1023-byte keys early with `-ENAMETOOLONG`, and resolves file/directory key collisions deterministically ("directory wins" + warning log).

### 4.2 `OciVfsBackend`
- Reuses [crates/mabox-oci](../../crates/mabox-oci/src/lib.rs) for layer unpacking and Peer CAS cluster sharing, with lazy TOC support for eStargz/`zstd:chunked`/SOCI images.
- Only `image_ref` is required: digest pinning uses standard OCI `@sha256:...` syntax inside `image_ref` (no redundant `pinned_digest` field), while `sub_path`, `ephemeral_cow`, `registry_auth_ref`, and `max_unpacked_bytes` (default `4 GiB`, overridable for large ML/CUDA images) remain optional overrides alongside mandatory tenant `HEAD` manifest authorization, SUID/SGID stripping, device-node rejection, and SSRF protection.

---

## 5. Cross-Tier Transports & `RuntimeCapability::GuestFuse`

### 5.1 Host-Managed Frontends
- **Dormant**: Hooks into [dormant_fs.rs](../../crates/mabox-node/src/dormant_fs.rs) via a longest-prefix mount router (in-process, 0 vCPU / 0 RAM / 0 FUSE).
- **L1 `crun`**: Pure-Rust host `/dev/fuse` (ABI 7.38+, zero `libfuse` C dependency) + Linux 6.9+ `FUSE_PASSTHROUGH` exposed into the container via unprivileged bind mounts (`nosuid,nodev`).
- **L2 `gVisor`**: Phase 1 binds host FUSE directories through `gofer`; Phase 2 upgrades to a direct `lisafs` UDS server (zero FUSE hops).
- **L3 `Firecracker`** (Phase 2): Stateless `FUSE-over-vsock` bridge on port `1028` inside [mabox-guest-agent](../../crates/mabox-guest-agent/src/main.rs) with `QuiesceReq` pause/resume reconnect and O(1) Fork CoW `InodeTable`.
- **L3 `Apple VZ`**: Reuses [vz.rs](../../crates/mabox-node/src/vz.rs) native `virtio-fs`.

### 5.2 Container-Side User FUSE (`RuntimeCapability::GuestFuse`)
Added to [isolation.rs](../../crates/mabox-core/src/isolation.rs):
- **L3 `Firecracker` / `AppleVz`**: Advertised by default (native guest kernel FUSE).
- **L2 `gVisor`**: Advertised by default (Sentry user-space virtual `/dev/fuse`).
- **L1 `crun`**: **Denied by default (fail-closed)** so multi-tenant requests auto-upgrade to L2/L3; opt-in only for trusted single-tenant pools via `MABOX_CRUN_ALLOW_USERNS_FUSE=true` with isolated `user` namespace.
- **L0 `Isolate`**: Not supported.

---

## 6. Phased Rollout

- **Phase 1 (Current)**: Core/control mount & `GuestFuse` contracts, control-plane mount lifecycle HTTP/data-RPC APIs (`flush`, `diff`, `rollback`, `invalidate`, hot `attach`/`detach`), `crates/mabox-vfs` (pure-Rust FUSE ABI 7.38+, virtual inode table, SSRF guard, tenant-isolated read cache, streaming Multipart `ObjectStoreBackend`, `BarrierSync` + Commit Guard, host `/dev/fuse` + Linux 6.9+ Passthrough), and integration with **Dormant + L1 `crun` + L2 `gVisor`**.
- **Phase 2**: `GUEST_VFS_VSOCK_PORT = 1028` protocol & `mabox-guest-agent` `FUSE-over-vsock` bridge with `Quiesce`/reconnect/O(1) Fork, Firecracker `vfs_state.json`, and `OciVfsBackend` with eStargz/`zstd:chunked` lazy TOC + `HEAD` auth.
- **Phase 3**: Direct `gVisor` `lisafs` UDS server, `VirtualFs` plugin protocol, and OpenMA adapter integration.
