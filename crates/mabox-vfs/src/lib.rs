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
//! - [`HostVsockVfsBridge`] & [`VfsStateFile`]: Firecracker/VZ `FUSE-over-vsock:1028`,
//!   Pause/Resume quiesce & reconnect, O(1) `CoW` fork, and `vfs_state.json`
//! - [`OciVfsBackend`]: lazy `eStargz`/`SOCI` TOC & shared CAS OCI image mounts
//!   with mandatory tenant `HEAD` authorization and hardening
//! - [`LisafsSession`] & [`LisafsUnixServer`]: direct `gVisor` `lisafs` UDS server
//! - [`VirtualFsPlugin`] & [`VirtualFsObjectStoreAdapter`]: extensible virtual FS plugins
//! - [`SandboxVfsManager`]: per-sandbox mount registry and longest-prefix router.

pub mod backend;
pub mod cache;
pub mod engine;
pub mod error;
pub mod exchange;
pub mod fuse_abi;
pub mod host_fuse;
pub mod lisafs;
pub mod local_posix;
pub mod manager;
pub mod oci_backend;
pub mod pmem_slab;
pub mod s3_backend;
pub mod ssrf;
pub mod virtual_fs;
pub mod vsock_bridge;

pub use backend::{
    InMemoryObjectStore, InMemoryStoreStats, ListPage, MultipartUploadHandle, ObjectMeta,
    UploadedPart, VfsObjectStore,
};
pub use cache::{
    CachedMetadata, DEFAULT_CACHE_CHUNK_BYTES, DEFAULT_CACHE_MAX_DISK_BYTES,
    DEFAULT_MAX_METADATA_ENTRIES, MIN_CACHE_CHUNK_BYTES, PeerCacheStatsSnapshot, PeerChunkFetcher,
    PeerMetadataFetcher, TenantChunkKey, TenantReadCache, VfsCacheConfig, hash_endpoint,
};
pub use engine::{
    DEFAULT_LIST_PAGE_KEYS, DEFAULT_STREAMING_PART_BYTES, MaboxVfsEngine, OpenDirCursor,
    OpenFileResult, OpenFlags, ROOT_INO, STATFS_BLOCK_SIZE, StreamDirEntry, VfsAttr, VfsDirEntry,
    VfsEngineOptions, VfsEngineSnapshot, VfsInodeSnapshotEntry, VfsStatFs, synthetic_readdir_ino,
};
pub use error::{VfsError, posix_errno};
pub use exchange::{
    DEFAULT_EXCHANGE_PARTITION_KEY, ExchangeSinkTarget, ExchangeSinkVirtualFsPlugin,
    SealedPackRangeReader, SealedPackVirtualFsPlugin, exchange_sink_engine_config,
    sealed_pack_engine_config,
};
pub use fuse_abi::{
    FUSE_IN_HEADER_LEN, FUSE_KERNEL_MINOR_VERSION, FUSE_KERNEL_VERSION, FUSE_MAX_READAHEAD_BYTES,
    FUSE_MAX_WRITE_BYTES, FUSE_MIN_MINOR_VERSION, FUSE_OUT_HEADER_LEN, FuseInHeader,
    FuseNegotiatedCaps, FuseSession, FuseSessionStats, PassthroughBinder, encode_error_reply,
    encode_ok_reply, init_flags, opcode, open_flags,
};
pub use host_fuse::{
    HostFuseCapabilities, HostFuseMount, evaluate_host_fuse_capabilities,
    parse_kernel_release_supports_fuse_passthrough, parse_proc_status_has_cap_sys_admin,
    probe_host_fuse_capabilities,
};
pub use lisafs::{
    LISAFS_HEADER_LEN, LisafsMessage, LisafsSession, LisafsUnixServer, MAX_LISAFS_MESSAGE_BYTES,
    msg_id as lisafs_msg_id, read_lisafs_message_opt, write_lisafs_message,
};
pub use local_posix::{
    LocalPosixBackend, LocalPosixFuseSession, sanitize_workspace_rel_path,
    validate_posix_child_name,
};
pub use mabox_control::{NvmeCacheDomain, SharedNvmeCacheBudget};
pub use manager::{PreparedHostVfsBind, PreparedLisafsMount, SandboxVfsManager};
pub use oci_backend::{
    ESTARGZ_FOOTER_LEN, ESTARGZ_FOOTER_MAGIC, EstargzToc, EstargzTocEntry, FileLazyLayerReader,
    InMemoryLazyLayerReader, LazyLayerReader, OciManifestAuthorizer, OciVfsBackend,
    RegistryHeadAuthorizer, encode_estargz_footer, normalize_oci_sub_path, oci_mount_engine_config,
    parse_estargz_footer, resolve_oci_registry_auth, scan_and_harden_unpacked_dir, strip_suid_sgid,
    validate_oci_registry_ssrf, validate_pinned_digest,
};
pub use pmem_slab::{HostPmemChunkSlab, HostPmemSlabConfig, PmemSlabLeaseGrant, PmemSlabStats};
pub use s3_backend::{
    ResolvedObjectCredentials, S3ObjectStore, infer_region_from_host, resolve_use_path_style,
};
pub use ssrf::{
    OutboundEndpointPolicy, ValidatedEndpoint, is_forbidden_ip, validate_outbound_endpoint,
    validate_outbound_endpoint_with_resolver,
};
pub use virtual_fs::{
    MemoryVirtualFsPlugin, VirtualFsEntryMeta, VirtualFsObjectStoreAdapter, VirtualFsPlugin,
    virtual_fs_engine_config,
};
pub use vsock_bridge::{HostVsockVfsBridge, VfsStateFile, VfsStateMountEntry};
