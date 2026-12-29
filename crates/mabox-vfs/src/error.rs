//! Typed error taxonomy for `mabox-vfs` with deterministic POSIX `errno` and
//! HTTP status code mappings.

use std::fmt;
use std::io;

/// POSIX `errno` constants (Linux/POSIX canonical values used by FUSE wire replies).
pub mod posix_errno {
    pub const ENOENT: i32 = 2;
    pub const EIO: i32 = 5;
    pub const ENXIO: i32 = 6;
    pub const EBADF: i32 = 9;
    pub const EAGAIN: i32 = 11;
    pub const EACCES: i32 = 13;
    pub const EBUSY: i32 = 16;
    pub const EEXIST: i32 = 17;
    pub const ENOTDIR: i32 = 20;
    pub const EISDIR: i32 = 21;
    pub const EINVAL: i32 = 22;
    pub const ENOSPC: i32 = 28;
    pub const EROFS: i32 = 30;
    pub const ENAMETOOLONG: i32 = 36;
    pub const ENOSYS: i32 = 38;
    pub const ENOTEMPTY: i32 = 39;
    pub const EPROTO: i32 = 71;
    pub const EOPNOTSUPP: i32 = 95;
    pub const EDQUOT: i32 = 122;
}

/// Errors produced by `mabox-vfs` backends, security guards, quotas, and FUSE bridges.
#[derive(Debug)]
pub enum VfsError {
    NotFound(String),
    PermissionDenied(String),
    ReadOnlyFs(String),
    NotSupported(String),
    AlreadyExists(String),
    NotADirectory(String),
    IsADirectory(String),
    DirectoryNotEmpty(String),
    NameTooLong(String),
    NoSpace(String),
    DiskQuota(String),
    InvalidInput(String),
    StaleFence { expected: u64, actual: u64 },
    PreconditionFailed(String),
    CommitGuardTripped(String),
    SsrfBlocked(String),
    BackendIo(String),
    UnsupportedPlatform(String),
    Io(io::Error),
}

impl VfsError {
    /// Maps this error to a canonical Linux/POSIX positive `errno` value
    /// (FUSE wire headers negate this value).
    #[must_use]
    pub fn errno(&self) -> i32 {
        match self {
            Self::NotFound(_) => posix_errno::ENOENT,
            Self::PermissionDenied(_)
            | Self::StaleFence { .. }
            | Self::CommitGuardTripped(_)
            | Self::SsrfBlocked(_) => posix_errno::EACCES,
            Self::ReadOnlyFs(_) => posix_errno::EROFS,
            Self::NotSupported(_) | Self::UnsupportedPlatform(_) => posix_errno::EOPNOTSUPP,
            Self::AlreadyExists(_) => posix_errno::EEXIST,
            Self::NotADirectory(_) => posix_errno::ENOTDIR,
            Self::IsADirectory(_) => posix_errno::EISDIR,
            Self::DirectoryNotEmpty(_) => posix_errno::ENOTEMPTY,
            Self::NameTooLong(_) => posix_errno::ENAMETOOLONG,
            Self::NoSpace(_) => posix_errno::ENOSPC,
            Self::DiskQuota(_) => posix_errno::EDQUOT,
            Self::InvalidInput(_) => posix_errno::EINVAL,
            Self::PreconditionFailed(_) | Self::BackendIo(_) => posix_errno::EIO,
            Self::Io(err) => match err.kind() {
                io::ErrorKind::NotFound => posix_errno::ENOENT,
                io::ErrorKind::PermissionDenied => posix_errno::EACCES,
                io::ErrorKind::AlreadyExists => posix_errno::EEXIST,
                io::ErrorKind::InvalidInput => posix_errno::EINVAL,
                io::ErrorKind::Unsupported => posix_errno::EOPNOTSUPP,
                _ => posix_errno::EIO,
            },
        }
    }

    /// Maps this error to an HTTP status code for control-plane mount RPC responses.
    #[must_use]
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::NotFound(_) => 404,
            Self::PermissionDenied(_)
            | Self::ReadOnlyFs(_)
            | Self::SsrfBlocked(_)
            | Self::CommitGuardTripped(_) => 403,
            Self::StaleFence { .. } | Self::AlreadyExists(_) | Self::DirectoryNotEmpty(_) => 409,
            Self::PreconditionFailed(_) => 412,
            Self::NoSpace(_) | Self::DiskQuota(_) => 507,
            Self::NotSupported(_) | Self::UnsupportedPlatform(_) => 501,
            Self::NotADirectory(_)
            | Self::IsADirectory(_)
            | Self::NameTooLong(_)
            | Self::InvalidInput(_) => 400,
            Self::BackendIo(_) | Self::Io(_) => 502,
        }
    }
}

impl fmt::Display for VfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::PermissionDenied(msg) => write!(f, "permission denied: {msg}"),
            Self::ReadOnlyFs(msg) => write!(f, "read-only filesystem: {msg}"),
            Self::NotSupported(msg) => write!(f, "operation not supported: {msg}"),
            Self::AlreadyExists(msg) => write!(f, "already exists: {msg}"),
            Self::NotADirectory(msg) => write!(f, "not a directory: {msg}"),
            Self::IsADirectory(msg) => write!(f, "is a directory: {msg}"),
            Self::DirectoryNotEmpty(msg) => write!(f, "directory not empty: {msg}"),
            Self::NameTooLong(msg) => write!(f, "object key name too long: {msg}"),
            Self::NoSpace(msg) => write!(f, "no space left on mount quota: {msg}"),
            Self::DiskQuota(msg) => write!(f, "mount quota exceeded: {msg}"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::StaleFence { expected, actual } => {
                write!(
                    f,
                    "E_STALE_FENCE: expected fence_token={expected}, got {actual}"
                )
            }
            Self::PreconditionFailed(msg) => write!(f, "ETag precondition failed: {msg}"),
            Self::CommitGuardTripped(msg) => write!(f, "commit guard tripped: {msg}"),
            Self::SsrfBlocked(msg) => write!(f, "outbound SSRF policy blocked endpoint: {msg}"),
            Self::BackendIo(msg) => write!(f, "remote object store I/O error: {msg}"),
            Self::UnsupportedPlatform(msg) => write!(f, "unsupported platform: {msg}"),
            Self::Io(err) => write!(f, "local I/O error: {err}"),
        }
    }
}

impl std::error::Error for VfsError {}

impl From<io::Error> for VfsError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}
