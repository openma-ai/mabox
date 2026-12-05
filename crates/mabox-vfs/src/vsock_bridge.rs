//! Host-side `FUSE-over-vsock` multiplexed server (`GUEST_VFS_VSOCK_PORT = 1028`),
//! Pause/Resume `QuiesceReq` + `PostRestoreHandshake` reconnect, O(1) `CoW` Fork,
//! and `vfs_state.json` checkpoint serialization (ADR-015 Phase 2).

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use mabox_protocol::{VfsVsockFrame, read_vfs_vsock_frame_opt, write_vfs_vsock_frame};
use serde::{Deserialize, Serialize};

use crate::VfsError;
use crate::backend::VfsObjectStore;
use crate::cache::TenantReadCache;
use crate::engine::{MaboxVfsEngine, VfsEngineSnapshot};
use crate::fuse_abi::FuseSession;

/// Persisted `vfs_state.json` sidecar written alongside Firecracker snapshots
/// so cross-node restores reconstruct identical virtual inode tables.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VfsStateFile {
    pub version: u32,
    pub sandbox_id: String,
    pub generation: u64,
    pub fence_token: u64,
    pub mounts: Vec<VfsStateMountEntry>,
}

/// One persisted mount inside [`VfsStateFile`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VfsStateMountEntry {
    pub mount_id: u32,
    pub snapshot: VfsEngineSnapshot,
}

impl VfsStateFile {
    /// Current `vfs_state.json` schema version.
    pub const CURRENT_VERSION: u32 = 1;

    /// Atomically persists this state file as JSON at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::Io`] or [`VfsError::InvalidInput`] on write failure.
    pub fn save_to_path(&self, path: &Path) -> Result<(), VfsError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|err| VfsError::InvalidInput(format!("encode vfs_state.json: {err}")))?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, bytes)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Loads a persisted `vfs_state.json` from `path`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::Io`] or [`VfsError::InvalidInput`] if unreadable or malformed.
    pub fn load_from_path(path: &Path) -> Result<Self, VfsError> {
        let bytes = fs::read(path)?;
        serde_json::from_slice(&bytes)
            .map_err(|err| VfsError::InvalidInput(format!("decode vfs_state.json: {err}")))
    }
}

struct RegisteredVsockMount {
    engine: Arc<MaboxVfsEngine>,
    session: Arc<FuseSession>,
}

/// Host-side multiplexed `FUSE-over-vsock` dispatcher for one Firecracker microVM.
///
/// Serves multiple mounts (`mount_id -> FuseSession`) over a single vsock stream
/// (`port 1028`), supports Pause/Resume quiescing & reconnect without dropping
/// open guest file descriptors, and produces O(1) `CoW` forks or `vfs_state.json`
/// snapshots for cross-node restore.
pub struct HostVsockVfsBridge {
    sandbox_id: String,
    mounts: Mutex<HashMap<u32, RegisteredVsockMount>>,
}

impl std::fmt::Debug for HostVsockVfsBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self
            .mounts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("HostVsockVfsBridge")
            .field("sandbox_id", &self.sandbox_id)
            .field("mount_count", &count)
            .finish()
    }
}

impl HostVsockVfsBridge {
    /// Creates an empty host `FUSE-over-vsock` bridge for `sandbox_id`.
    #[must_use]
    pub fn new(sandbox_id: impl Into<String>) -> Self {
        Self {
            sandbox_id: sandbox_id.into(),
            mounts: Mutex::new(HashMap::new()),
        }
    }

    /// Registers `engine` under numeric `mount_id` (matching the guest bridge's mount id).
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::AlreadyExists`] if `mount_id` is already registered.
    pub fn register_mount(
        &self,
        mount_id: u32,
        engine: Arc<MaboxVfsEngine>,
    ) -> Result<(), VfsError> {
        let mut guard = self.mounts.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.contains_key(&mount_id) {
            return Err(VfsError::AlreadyExists(format!(
                "vsock mount_id {mount_id} already registered on {}",
                self.sandbox_id
            )));
        }
        let session = Arc::new(FuseSession::new(Arc::clone(&engine), None));
        guard.insert(mount_id, RegisteredVsockMount { engine, session });
        Ok(())
    }

    /// Removes a mount from this bridge.
    pub fn unregister_mount(&self, mount_id: u32) -> Option<Arc<MaboxVfsEngine>> {
        self.mounts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&mount_id)
            .map(|m| m.engine)
    }

    /// Lists all active numeric mount IDs sorted ascending.
    #[must_use]
    pub fn active_mount_ids(&self) -> Vec<u32> {
        let mut ids: Vec<u32> = self
            .mounts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .copied()
            .collect();
        ids.sort_unstable();
        ids
    }

    /// Dispatches a single incoming [`VfsVsockFrame::FuseRequest`] through the
    /// matching [`FuseSession`] and returns the corresponding [`VfsVsockFrame::FuseResponse`]
    /// (`None` for fire-and-forget opcodes like `FUSE_FORGET`).
    #[must_use]
    pub fn dispatch_fuse_request(&self, mount_id: u32, raw_fuse: &[u8]) -> Option<VfsVsockFrame> {
        let session = {
            let guard = self.mounts.lock().unwrap_or_else(PoisonError::into_inner);
            guard.get(&mount_id).map(|m| Arc::clone(&m.session))
        };
        let Some(session) = session else {
            let unique = crate::fuse_abi::FuseInHeader::decode(raw_fuse).map_or(0, |h| h.unique);
            return Some(VfsVsockFrame::FuseResponse {
                mount_id,
                raw_fuse: crate::fuse_abi::encode_error_reply(unique, crate::posix_errno::ENOENT),
            });
        };
        session
            .handle_frame(raw_fuse)
            .map(|resp| VfsVsockFrame::FuseResponse {
                mount_id,
                raw_fuse: resp,
            })
    }

    /// Runs the blocking `FUSE-over-vsock` request/response loop over any
    /// bidirectional stream until EOF.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::Io`] on stream I/O failure.
    pub fn serve_stream<R: Read, W: Write>(
        &self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<(), VfsError> {
        while let Some(frame) = read_vfs_vsock_frame_opt(reader)? {
            match frame {
                VfsVsockFrame::FuseRequest { mount_id, raw_fuse } => {
                    if let Some(reply) = self.dispatch_fuse_request(mount_id, &raw_fuse) {
                        write_vfs_vsock_frame(writer, &reply)?;
                    }
                }
                VfsVsockFrame::MountAttachAck { .. }
                | VfsVsockFrame::MountDetachAck { .. }
                | VfsVsockFrame::QuiesceAck { .. }
                | VfsVsockFrame::PostRestoreAck { .. }
                | VfsVsockFrame::FuseResponse { .. }
                | VfsVsockFrame::MountAttach { .. }
                | VfsVsockFrame::MountDetach { .. }
                | VfsVsockFrame::QuiesceReq { .. }
                | VfsVsockFrame::PostRestoreHandshake { .. } => {}
            }
        }
        Ok(())
    }

    /// Sends a [`VfsVsockFrame::QuiesceReq`] to the guest bridge and awaits
    /// [`VfsVsockFrame::QuiesceAck`], servicing any trailing in-flight
    /// [`VfsVsockFrame::FuseRequest`] frames before Pause/Snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::Io`] or [`VfsError::BackendIo`] if the guest stream drops unexpectedly.
    pub fn request_quiesce<R: Read, W: Write>(
        &self,
        reader: &mut R,
        writer: &mut W,
        fence_token: u64,
    ) -> Result<(u32, Vec<u32>), VfsError> {
        write_vfs_vsock_frame(writer, &VfsVsockFrame::QuiesceReq { fence_token })?;
        while let Some(frame) = read_vfs_vsock_frame_opt(reader)? {
            match frame {
                VfsVsockFrame::FuseRequest { mount_id, raw_fuse } => {
                    if let Some(reply) = self.dispatch_fuse_request(mount_id, &raw_fuse) {
                        write_vfs_vsock_frame(writer, &reply)?;
                    }
                }
                VfsVsockFrame::QuiesceAck {
                    drained_in_flight,
                    active_mounts,
                } => return Ok((drained_in_flight, active_mounts)),
                _ => {}
            }
        }
        Err(VfsError::BackendIo(
            "guest VFS vsock stream closed before QuiesceAck".into(),
        ))
    }

    /// Sends a [`VfsVsockFrame::PostRestoreHandshake`] after Resume/Fork/Restore
    /// and returns `(restored_mounts, missing_mounts)`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::Io`] or [`VfsError::BackendIo`] if the stream closes before ack.
    pub fn send_post_restore_handshake<R: Read, W: Write>(
        &self,
        reader: &mut R,
        writer: &mut W,
        generation: u64,
        fence_token: u64,
    ) -> Result<(Vec<u32>, Vec<u32>), VfsError> {
        let expected_mounts = self.active_mount_ids();
        write_vfs_vsock_frame(
            writer,
            &VfsVsockFrame::PostRestoreHandshake {
                generation,
                fence_token,
                expected_mounts,
            },
        )?;
        while let Some(frame) = read_vfs_vsock_frame_opt(reader)? {
            if let VfsVsockFrame::PostRestoreAck {
                restored_mounts,
                missing_mounts,
            } = frame
            {
                return Ok((restored_mounts, missing_mounts));
            }
        }
        Err(VfsError::BackendIo(
            "guest VFS vsock stream closed before PostRestoreAck".into(),
        ))
    }

    /// Produces a serializable [`VfsStateFile`] (`vfs_state.json`) for checkpoint/restore.
    #[must_use]
    pub fn snapshot_state_file(&self, generation: u64, fence_token: u64) -> VfsStateFile {
        let guard = self.mounts.lock().unwrap_or_else(PoisonError::into_inner);
        let mut mounts: Vec<VfsStateMountEntry> = guard
            .iter()
            .map(|(&mount_id, entry)| VfsStateMountEntry {
                mount_id,
                snapshot: entry.engine.snapshot_state(),
            })
            .collect();
        mounts.sort_by_key(|m| m.mount_id);
        VfsStateFile {
            version: VfsStateFile::CURRENT_VERSION,
            sandbox_id: self.sandbox_id.clone(),
            generation,
            fence_token,
            mounts,
        }
    }

    /// Creates an O(1) `CoW` forked [`HostVsockVfsBridge`] for a child Firecracker VM
    /// preserving every mount ID and virtual inode number.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::Io`] if child staging directories cannot be initialized.
    pub fn fork_cow(
        &self,
        child_sandbox_id: impl Into<String>,
        child_staging_root: &Path,
        child_fence_token: u64,
    ) -> Result<Self, VfsError> {
        let child_id = child_sandbox_id.into();
        let forked = Self::new(child_id);
        let entries: Vec<(u32, Arc<MaboxVfsEngine>)> = {
            let guard = self.mounts.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .iter()
                .map(|(&id, m)| (id, Arc::clone(&m.engine)))
                .collect()
        };
        for (mount_id, parent_engine) in entries {
            let stage_dir = child_staging_root.join(parent_engine.mount_name());
            let child_engine = Arc::new(parent_engine.fork_cow(stage_dir, child_fence_token)?);
            forked.register_mount(mount_id, child_engine)?;
        }
        Ok(forked)
    }

    /// Restores a [`HostVsockVfsBridge`] from a persisted [`VfsStateFile`] using
    /// caller-constructed backends per mount name.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError`] if any mount backend fails to construct or restore.
    pub fn restore_from_state_file<F>(
        state_file: VfsStateFile,
        staging_root: &Path,
        cache: &Arc<TenantReadCache>,
        mut build_backend: F,
    ) -> Result<Self, VfsError>
    where
        F: FnMut(&VfsEngineSnapshot) -> Result<Arc<dyn VfsObjectStore>, VfsError>,
    {
        let bridge = Self::new(state_file.sandbox_id);
        for entry in state_file.mounts {
            let backend = build_backend(&entry.snapshot)?;
            let stage_dir = staging_root.join(&entry.snapshot.mount_name);
            let engine = Arc::new(MaboxVfsEngine::restore_from_snapshot(
                entry.snapshot,
                stage_dir,
                backend,
                Arc::clone(cache),
            )?);
            bridge.register_mount(entry.mount_id, engine)?;
        }
        Ok(bridge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::InMemoryObjectStore;
    use crate::cache::VfsCacheConfig;
    use crate::engine::{ROOT_INO, VfsEngineOptions};
    use crate::fuse_abi::{FUSE_IN_HEADER_LEN, FUSE_OUT_HEADER_LEN, opcode};
    use mabox_control::ObjectStoreMountConfig;

    fn make_fuse_req(op: u32, unique: u64, nodeid: u64, payload: &[u8]) -> Vec<u8> {
        let len = u32::try_from(FUSE_IN_HEADER_LEN + payload.len()).unwrap();
        let mut buf = Vec::with_capacity(len as usize);
        buf.extend_from_slice(&len.to_ne_bytes());
        buf.extend_from_slice(&op.to_ne_bytes());
        buf.extend_from_slice(&unique.to_ne_bytes());
        buf.extend_from_slice(&nodeid.to_ne_bytes());
        buf.extend_from_slice(&0_u32.to_ne_bytes());
        buf.extend_from_slice(&0_u32.to_ne_bytes());
        buf.extend_from_slice(&1_u32.to_ne_bytes());
        buf.extend_from_slice(&0_u16.to_ne_bytes());
        buf.extend_from_slice(&0_u16.to_ne_bytes());
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn vsock_bridge_preserves_open_inodes_across_vfs_state_restore_and_o1_fork() {
        let root = std::env::temp_dir().join(format!("mabox-vfs-vsock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let store = Arc::new(InMemoryObjectStore::new("https://oss.example.com", "b1"));
        store.seed_object("model.bin", b"weights-v1".to_vec());
        let cache =
            Arc::new(TenantReadCache::new(VfsCacheConfig::new(root.join("cache"))).unwrap());
        let cfg = ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".into(),
            bucket: "b1".into(),
            ..ObjectStoreMountConfig::default()
        };
        let opts =
            VfsEngineOptions::new("models", "t1", "/mnt/models", root.join("stage-1"), 5, cfg);
        let engine =
            Arc::new(MaboxVfsEngine::new(opts, store.clone(), Arc::clone(&cache)).unwrap());

        let bridge = HostVsockVfsBridge::new("sb-parent");
        bridge.register_mount(1, engine).unwrap();

        // 1) Guest looks up `model.bin` over vsock -> gets `ino`.
        let lookup_req = make_fuse_req(opcode::FUSE_LOOKUP, 10, ROOT_INO, b"model.bin\0");
        let Some(VfsVsockFrame::FuseResponse { raw_fuse, .. }) =
            bridge.dispatch_fuse_request(1, &lookup_req)
        else {
            panic!("expected FuseResponse");
        };
        let ino = u64::from_ne_bytes(
            raw_fuse[FUSE_OUT_HEADER_LEN..FUSE_OUT_HEADER_LEN + 8]
                .try_into()
                .unwrap(),
        );
        assert!(ino > ROOT_INO);

        // 2) Save `vfs_state.json` and restore on a "different host" -> same `ino` resolves!
        let state_path = root.join("checkpoint").join("vfs_state.json");
        let state_file = bridge.snapshot_state_file(2, 5);
        state_file.save_to_path(&state_path).unwrap();
        let loaded = VfsStateFile::load_from_path(&state_path).unwrap();
        let restored = HostVsockVfsBridge::restore_from_state_file(
            loaded,
            &root.join("stage-restored"),
            &cache,
            |_| Ok(store.clone() as Arc<dyn VfsObjectStore>),
        )
        .unwrap();

        // Guest sends GETATTR with the OLD `ino` after cross-node restore (without re-LOOKUP!).
        let getattr_req = make_fuse_req(opcode::FUSE_GETATTR, 11, ino, &[0_u8; 16]);
        let Some(VfsVsockFrame::FuseResponse {
            raw_fuse: ga_resp, ..
        }) = restored.dispatch_fuse_request(1, &getattr_req)
        else {
            panic!("expected FuseResponse");
        };
        let err_code = i32::from_ne_bytes(ga_resp[4..8].try_into().unwrap());
        assert_eq!(
            err_code, 0,
            "restored inode must resolve cleanly without re-lookup"
        );

        // 3) O(1) CoW Fork preserves the exact same `ino` on child bridge.
        let child = bridge
            .fork_cow("sb-child", &root.join("stage-child"), 6)
            .unwrap();
        let Some(VfsVsockFrame::FuseResponse {
            raw_fuse: child_ga, ..
        }) = child.dispatch_fuse_request(1, &getattr_req)
        else {
            panic!("expected child FuseResponse");
        };
        assert_eq!(i32::from_ne_bytes(child_ga[4..8].try_into().unwrap()), 0);

        let _ = fs::remove_dir_all(&root);
    }
}
