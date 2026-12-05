//! Host-managed virtual filesystem engine (`mabox-vfs`, ADR-015).
//!
//! Provides:
//! - [`OutboundEndpointPolicy`] & [`validate_outbound_endpoint`]: fail-closed
//!   SSRF guard for arbitrary BYOC OSS / S3 / R2 / GCS / `MinIO` endpoints
//! - [`TenantReadCache`]: tenant-isolated 256 KiB `NVMe` chunk + metadata +
//!   negative-dentry cache with mandatory authorization gating
//! - [`VfsObjectStore`], [`S3ObjectStore`], and [`InMemoryObjectStore`]
//! - [`MaboxVfsEngine`]: virtual inode table, explicit default-deny
//!   [`mabox_control::ObjectStorePermissions`], zero-random-write streaming
//!   Multipart uploads, user-controlled `max_append_bytes`, agent atomic-save
//!   `rename`, `WriteThrough` & `BarrierSync` (`diff`/`rollback`/`flush`/Commit
//!   Guard/`soft_delete_prefix`), and 4 hard quotas mapped to `statfs`
//! - [`FuseSession`]: pure-Rust Linux FUSE ABI 7.38+ / 7.40 binary dispatcher
//! - [`HostFuseMount`]: host `/dev/fuse` mounter + Linux 6.9+ `FUSE_PASSTHROUGH`
//! - [`SandboxVfsManager`]: per-sandbox mount registry and longest-prefix router.

pub mod backend;
pub mod cache;
pub mod engine;
pub mod error;
pub mod fuse_abi;
pub mod host_fuse;
pub mod manager;
pub mod s3_backend;
pub mod ssrf;

pub use backend::{
    InMemoryObjectStore, InMemoryStoreStats, ListPage, MultipartUploadHandle, ObjectMeta,
    UploadedPart, VfsObjectStore,
};
pub use cache::{
    CachedMetadata, DEFAULT_CACHE_CHUNK_BYTES, DEFAULT_CACHE_MAX_DISK_BYTES, TenantChunkKey,
    TenantReadCache, VfsCacheConfig, hash_endpoint,
};
pub use engine::{
    DEFAULT_STREAMING_PART_BYTES, MaboxVfsEngine, OpenFileResult, OpenFlags, ROOT_INO,
    STATFS_BLOCK_SIZE, VfsAttr, VfsDirEntry, VfsEngineOptions, VfsStatFs,
};
pub use error::{VfsError, posix_errno};
pub use fuse_abi::{
    FUSE_IN_HEADER_LEN, FUSE_KERNEL_MINOR_VERSION, FUSE_KERNEL_VERSION, FUSE_MAX_READAHEAD_BYTES,
    FUSE_MAX_WRITE_BYTES, FUSE_MIN_MINOR_VERSION, FUSE_OUT_HEADER_LEN, FuseInHeader,
    FuseNegotiatedCaps, FuseSession, PassthroughBinder, encode_error_reply, encode_ok_reply,
    init_flags, opcode, open_flags,
};
pub use host_fuse::{HostFuseCapabilities, HostFuseMount, probe_host_fuse_capabilities};
pub use manager::{PreparedHostVfsBind, SandboxVfsManager};
pub use s3_backend::{ResolvedObjectCredentials, S3ObjectStore, resolve_use_path_style};
pub use ssrf::{
    OutboundEndpointPolicy, ValidatedEndpoint, is_forbidden_ip, validate_outbound_endpoint,
    validate_outbound_endpoint_with_resolver,
};
