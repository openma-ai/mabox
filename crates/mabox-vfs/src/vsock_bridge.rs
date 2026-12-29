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
use crate::fuse_abi::{FUSE_OUT_HEADER_LEN, FuseInHeader, FuseSession, opcode};
use crate::local_posix::{LocalPosixBackend, LocalPosixFuseSession};
use crate::pmem_slab::HostPmemChunkSlab;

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
    local_posix_mounts: Mutex<HashMap<u32, Arc<LocalPosixFuseSession>>>,
    pmem_slab: Mutex<Option<Arc<HostPmemChunkSlab>>>,
}

impl std::fmt::Debug for HostVsockVfsBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self
            .mounts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
            + self
                .local_posix_mounts
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len();
        let has_pmem_slab = self
            .pmem_slab
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some();
        f.debug_struct("HostVsockVfsBridge")
            .field("sandbox_id", &self.sandbox_id)
            .field("mount_count", &count)
            .field("pmem_slab_attached", &has_pmem_slab)
            .finish_non_exhaustive()
    }
}

impl HostVsockVfsBridge {
    /// Creates an empty host `FUSE-over-vsock` bridge for `sandbox_id`.
    #[must_use]
    pub fn new(sandbox_id: impl Into<String>) -> Self {
        Self {
            sandbox_id: sandbox_id.into(),
            mounts: Mutex::new(HashMap::new()),
            local_posix_mounts: Mutex::new(HashMap::new()),
            pmem_slab: Mutex::new(None),
        }
    }

    /// Attaches a per-TrustDomain read-only `virtio-pmem` Chunk Slab (`Route B`)
    /// so large `FUSE_READ` replies bypass inline vsock payload copies.
    pub fn attach_pmem_slab(&self, slab: Arc<HostPmemChunkSlab>) {
        *self
            .pmem_slab
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(slab);
    }

    /// Returns the attached `virtio-pmem` Chunk Slab if configured.
    #[must_use]
    pub fn pmem_slab(&self) -> Option<Arc<HostPmemChunkSlab>> {
        self.pmem_slab
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Negotiates Route B `PmemSlabEnable` <-> `PmemSlabEnableAck` with the guest
    /// bridge over `vsock:1028`. If the guest declines or lacks `/dev/pmemX`, the
    /// bridge transparently stays on inline `FuseResponse` without failing boot.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::Io`] or [`VfsError::BackendIo`] on stream I/O failure.
    pub fn negotiate_pmem_slab<R: Read, W: Write>(
        &self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<bool, VfsError> {
        let Some(slab) = self.pmem_slab() else {
            return Ok(false);
        };
        let (slot_size_bytes, slot_count) = slab.geometry();
        let next_epoch = slab.stats().slab_epoch.saturating_add(1).max(1);
        write_vfs_vsock_frame(
            writer,
            &VfsVsockFrame::PmemSlabEnable {
                slab_device: slab.guest_device_path().to_owned(),
                slot_size_bytes,
                slot_count,
                slab_epoch: next_epoch,
            },
        )?;
        while let Some(frame) = read_vfs_vsock_frame_opt(reader)? {
            match frame {
                VfsVsockFrame::PmemSlabEnableAck { ok, .. } => {
                    if ok {
                        let _ = slab.mark_enabled();
                        return Ok(true);
                    }
                    return Ok(false);
                }
                VfsVsockFrame::FuseRequest { mount_id, raw_fuse } => {
                    if let Some(reply) = self.dispatch_fuse_request(mount_id, &raw_fuse) {
                        write_vfs_vsock_frame(writer, &reply)?;
                    }
                }
                VfsVsockFrame::PmemSlabRelease {
                    slot_id,
                    slot_gen,
                    slab_epoch,
                } => {
                    let _ = slab.release_lease(slot_id, slot_gen, slab_epoch);
                }
                _ => {}
            }
        }
        Err(VfsError::BackendIo(
            "guest VFS vsock stream closed before PmemSlabEnableAck".into(),
        ))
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
        if self
            .local_posix_mounts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&mount_id)
        {
            return Err(VfsError::AlreadyExists(format!(
                "vsock mount_id {mount_id} already registered as local POSIX on {}",
                self.sandbox_id
            )));
        }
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

    /// Registers a coherent multi-writer [`LocalPosixBackend`] (Issue #144
    /// single-host `SharedPosix` workspace) under `mount_id`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::AlreadyExists`] if `mount_id` is already registered.
    pub fn register_local_posix_mount(
        &self,
        mount_id: u32,
        backend: Arc<LocalPosixBackend>,
        read_only: bool,
    ) -> Result<(), VfsError> {
        if self
            .mounts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&mount_id)
        {
            return Err(VfsError::AlreadyExists(format!(
                "vsock mount_id {mount_id} already registered on {}",
                self.sandbox_id
            )));
        }
        let mut guard = self
            .local_posix_mounts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.contains_key(&mount_id) {
            return Err(VfsError::AlreadyExists(format!(
                "vsock mount_id {mount_id} already registered as local POSIX on {}",
                self.sandbox_id
            )));
        }
        guard.insert(
            mount_id,
            Arc::new(LocalPosixFuseSession::new(backend, read_only)),
        );
        Ok(())
    }

    /// Removes a mount from this bridge.
    pub fn unregister_mount(&self, mount_id: u32) -> Option<Arc<MaboxVfsEngine>> {
        let _ = self
            .local_posix_mounts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&mount_id);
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
        ids.extend(
            self.local_posix_mounts
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .keys()
                .copied(),
        );
        ids.sort_unstable();
        ids
    }

    /// Dispatches a single incoming [`VfsVsockFrame::FuseRequest`] through the
    /// matching [`FuseSession`] or [`LocalPosixFuseSession`] and returns the
    /// corresponding [`VfsVsockFrame::FuseResponse`] (`None` for fire-and-forget
    /// opcodes like `FUSE_FORGET`).
    #[must_use]
    pub fn dispatch_fuse_request(&self, mount_id: u32, raw_fuse: &[u8]) -> Option<VfsVsockFrame> {
        if let Some(local_session) = self
            .local_posix_mounts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&mount_id)
            .cloned()
        {
            let resp = local_session.handle_request(raw_fuse)?;
            return Some(VfsVsockFrame::FuseResponse {
                mount_id,
                raw_fuse: resp,
            });
        }
        let found = {
            let guard = self.mounts.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .get(&mount_id)
                .map(|m| (Arc::clone(&m.session), m.engine.tenant_id().to_owned()))
        };
        let Some((session, tenant_id)) = found else {
            let unique = FuseInHeader::decode(raw_fuse).map_or(0, |h| h.unique);
            return Some(VfsVsockFrame::FuseResponse {
                mount_id,
                raw_fuse: crate::fuse_abi::encode_error_reply(unique, crate::posix_errno::ENOENT),
            });
        };
        let in_hdr = FuseInHeader::decode(raw_fuse);
        let resp = session.handle_frame(raw_fuse)?;

        // Route B zero-copy fast path: for successful FUSE_READ replies above
        // `min_payload_bytes`, write into the per-TrustDomain read-only `pmem`
        // Chunk Slab and transmit only a 32-byte `FuseReadSlabResponse` frame.
        if let Some(hdr) = in_hdr
            && hdr.opcode == opcode::FUSE_READ
            && resp.len() >= FUSE_OUT_HEADER_LEN
            && let Some(slab) = self.pmem_slab()
        {
            let err_code = i32::from_ne_bytes([resp[4], resp[5], resp[6], resp[7]]);
            let payload = &resp[FUSE_OUT_HEADER_LEN..];
            if err_code == 0 && payload.len() >= slab.min_payload_bytes() {
                match slab.try_lease_and_write(&tenant_id, payload) {
                    Ok(lease) => {
                        return Some(VfsVsockFrame::FuseReadSlabResponse {
                            mount_id,
                            fuse_unique: hdr.unique,
                            slot_id: lease.slot_id,
                            slot_gen: lease.slot_gen,
                            slab_epoch: lease.slab_epoch,
                            data_len: lease.data_len,
                        });
                    }
                    Err(mabox_control::fsm::vfs::pmem_slab::PmemSlabError::CrossTrustDomainViolation {
                        ..
                    }) => {
                        // INV-SEC9 fail-closed: never serve or fall back inline on TD mismatch.
                        return Some(VfsVsockFrame::FuseResponse {
                            mount_id,
                            raw_fuse: crate::fuse_abi::encode_error_reply(
                                hdr.unique,
                                crate::posix_errno::EACCES,
                            ),
                        });
                    }
                    Err(_) => {
                        // Slab disabled, exhausted, or oversized: transparently fall back inline.
                    }
                }
            }
        }

        Some(VfsVsockFrame::FuseResponse {
            mount_id,
            raw_fuse: resp,
        })
    }

    /// Runs the blocking `FUSE-over-vsock` request/response loop over any
    /// bidirectional stream until EOF, offloading blocking `FUSE_SETLKW` lock
    /// waits onto background worker threads so a contending guest never stalls
    /// unlock, release, or concurrent I/O frames on the same microVM stream.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::Io`] on stream I/O failure.
    pub fn serve_stream_concurrent<R: Read, W: Write + Send + 'static>(
        self: &Arc<Self>,
        reader: &mut R,
        writer: W,
    ) -> Result<(), VfsError> {
        let shared_writer = Arc::new(Mutex::new(writer));
        while let Some(frame) = read_vfs_vsock_frame_opt(reader)? {
            match frame {
                VfsVsockFrame::FuseRequest { mount_id, raw_fuse } => {
                    let is_blocking_lock = FuseInHeader::decode(&raw_fuse)
                        .is_some_and(|hdr| hdr.opcode == opcode::FUSE_SETLKW);
                    if is_blocking_lock {
                        let bridge = Arc::clone(self);
                        let w = Arc::clone(&shared_writer);
                        let _ = std::thread::Builder::new()
                            .name("mabox-vfs-setlkw".to_owned())
                            .spawn(move || {
                                if let Some(reply) =
                                    bridge.dispatch_fuse_request(mount_id, &raw_fuse)
                                {
                                    let mut guard =
                                        w.lock().unwrap_or_else(PoisonError::into_inner);
                                    let _ = write_vfs_vsock_frame(&mut *guard, &reply);
                                }
                            });
                    } else if let Some(reply) = self.dispatch_fuse_request(mount_id, &raw_fuse) {
                        let mut guard =
                            shared_writer.lock().unwrap_or_else(PoisonError::into_inner);
                        write_vfs_vsock_frame(&mut *guard, &reply)?;
                    }
                }
                VfsVsockFrame::PmemSlabRelease {
                    slot_id,
                    slot_gen,
                    slab_epoch,
                } => {
                    if let Some(slab) = self.pmem_slab() {
                        let _ = slab.release_lease(slot_id, slot_gen, slab_epoch);
                    }
                }
                VfsVsockFrame::MountAttachAck { .. }
                | VfsVsockFrame::MountDetachAck { .. }
                | VfsVsockFrame::QuiesceAck { .. }
                | VfsVsockFrame::PostRestoreAck { .. }
                | VfsVsockFrame::PmemSlabEnable { .. }
                | VfsVsockFrame::PmemSlabEnableAck { .. }
                | VfsVsockFrame::FuseReadSlabResponse { .. }
                | VfsVsockFrame::FuseResponse { .. }
                | VfsVsockFrame::MountAttach { .. }
                | VfsVsockFrame::MountDetach { .. }
                | VfsVsockFrame::QuiesceReq { .. }
                | VfsVsockFrame::PostRestoreHandshake { .. } => {}
            }
        }
        Ok(())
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
                VfsVsockFrame::PmemSlabRelease {
                    slot_id,
                    slot_gen,
                    slab_epoch,
                } => {
                    if let Some(slab) = self.pmem_slab() {
                        let _ = slab.release_lease(slot_id, slot_gen, slab_epoch);
                    }
                }
                VfsVsockFrame::MountAttachAck { .. }
                | VfsVsockFrame::MountDetachAck { .. }
                | VfsVsockFrame::QuiesceAck { .. }
                | VfsVsockFrame::PostRestoreAck { .. }
                | VfsVsockFrame::PmemSlabEnable { .. }
                | VfsVsockFrame::PmemSlabEnableAck { .. }
                | VfsVsockFrame::FuseReadSlabResponse { .. }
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
        if let Some(slab) = self.pmem_slab() {
            let _ = slab.begin_quiesce();
        }
        write_vfs_vsock_frame(writer, &VfsVsockFrame::QuiesceReq { fence_token })?;
        while let Some(frame) = read_vfs_vsock_frame_opt(reader)? {
            match frame {
                VfsVsockFrame::FuseRequest { mount_id, raw_fuse } => {
                    if let Some(reply) = self.dispatch_fuse_request(mount_id, &raw_fuse) {
                        write_vfs_vsock_frame(writer, &reply)?;
                    }
                }
                VfsVsockFrame::PmemSlabRelease {
                    slot_id,
                    slot_gen,
                    slab_epoch,
                } => {
                    if let Some(slab) = self.pmem_slab() {
                        let _ = slab.release_lease(slot_id, slot_gen, slab_epoch);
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
                if let Some(slab) = self.pmem_slab()
                    && let Ok(next_epoch) = slab.post_restore_rebind()
                {
                    let (slot_size_bytes, slot_count) = slab.geometry();
                    let _ = write_vfs_vsock_frame(
                        writer,
                        &VfsVsockFrame::PmemSlabEnable {
                            slab_device: slab.guest_device_path().to_owned(),
                            slot_size_bytes,
                            slot_count,
                            slab_epoch: next_epoch,
                        },
                    );
                }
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

    #[test]
    #[allow(clippy::too_many_lines)]
    fn host_vsock_bridge_serves_zero_copy_pmem_slab_reads_and_enforces_cross_td_isolation() {
        use std::io::Cursor;

        use crate::pmem_slab::{HostPmemChunkSlab, HostPmemSlabConfig};
        use mabox_control::fsm::vfs::pmem_slab::PmemSlabPhase;

        let root = std::env::temp_dir().join(format!(
            "mabox-vsock-pmem-slab-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let payload_a: Vec<u8> = (0..16_384_usize)
            .map(|i| u8::try_from((i * 7 + 3) % 251).unwrap())
            .collect();
        let store_a = Arc::new(InMemoryObjectStore::new("https://oss.example.com", "b1"));
        store_a.seed_object("lake.parquet", payload_a.clone());
        let store_b = Arc::new(InMemoryObjectStore::new("https://oss.example.com", "b1"));
        store_b.seed_object("secret.parquet", vec![0xEE_u8; 16_384]);

        let cache =
            Arc::new(TenantReadCache::new(VfsCacheConfig::new(root.join("cache"))).unwrap());
        let cfg = ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".into(),
            bucket: "b1".into(),
            ..ObjectStoreMountConfig::default()
        };
        let eng_a = Arc::new(
            MaboxVfsEngine::new(
                VfsEngineOptions::new(
                    "lake-a",
                    "tenant-a",
                    "/mnt/a",
                    root.join("stage-a"),
                    5,
                    cfg.clone(),
                ),
                store_a,
                Arc::clone(&cache),
            )
            .unwrap(),
        );
        let eng_b = Arc::new(
            MaboxVfsEngine::new(
                VfsEngineOptions::new("lake-b", "tenant-b", "/mnt/b", root.join("stage-b"), 5, cfg),
                store_b,
                Arc::clone(&cache),
            )
            .unwrap(),
        );

        let slab_file = root.join("vfs_slab.pmem");
        let slab_cfg = HostPmemSlabConfig {
            slot_count: 8,
            ..HostPmemSlabConfig::for_trust_domain("tenant-a", "/dev/pmem0")
        };
        let slab = Arc::new(HostPmemChunkSlab::create(&slab_file, slab_cfg).unwrap());
        let bridge = HostVsockVfsBridge::new("sb-duck");
        bridge.attach_pmem_slab(Arc::clone(&slab));
        bridge.register_mount(1, eng_a).unwrap();
        bridge.register_mount(2, eng_b).unwrap();

        // 1) Negotiate PmemSlabEnable with guest Ack over vsock.
        let mut ack_wire = Vec::new();
        write_vfs_vsock_frame(
            &mut ack_wire,
            &VfsVsockFrame::PmemSlabEnableAck {
                ok: true,
                mapped_bytes: slab.aligned_file_bytes(),
                error: None,
            },
        )
        .unwrap();
        let mut out_wire = Vec::new();
        let enabled = bridge
            .negotiate_pmem_slab(&mut Cursor::new(ack_wire), &mut out_wire)
            .unwrap();
        assert!(enabled);
        assert_eq!(slab.phase(), PmemSlabPhase::Enabled);
        assert_eq!(slab.stats().slab_epoch, 1);

        // 2) Lookup + Open + 16 KiB Read on tenant-a -> zero-copy FuseReadSlabResponse!
        let lookup_a = make_fuse_req(opcode::FUSE_LOOKUP, 10, ROOT_INO, b"lake.parquet\0");
        let Some(VfsVsockFrame::FuseResponse { raw_fuse: l_a, .. }) =
            bridge.dispatch_fuse_request(1, &lookup_a)
        else {
            panic!("expected lookup FuseResponse");
        };
        let ino_a = u64::from_ne_bytes(
            l_a[FUSE_OUT_HEADER_LEN..FUSE_OUT_HEADER_LEN + 8]
                .try_into()
                .unwrap(),
        );
        let open_a = make_fuse_req(opcode::FUSE_OPEN, 11, ino_a, &[0_u8; 8]);
        let Some(VfsVsockFrame::FuseResponse { raw_fuse: o_a, .. }) =
            bridge.dispatch_fuse_request(1, &open_a)
        else {
            panic!("expected open FuseResponse");
        };
        let fh_a = u64::from_ne_bytes(
            o_a[FUSE_OUT_HEADER_LEN..FUSE_OUT_HEADER_LEN + 8]
                .try_into()
                .unwrap(),
        );

        let mut read_big = Vec::new();
        read_big.extend_from_slice(&fh_a.to_ne_bytes());
        read_big.extend_from_slice(&0_u64.to_ne_bytes());
        read_big.extend_from_slice(&16_384_u32.to_ne_bytes());
        let read_req_big = make_fuse_req(opcode::FUSE_READ, 12, ino_a, &read_big);
        let Some(VfsVsockFrame::FuseReadSlabResponse {
            mount_id,
            fuse_unique,
            slot_id,
            slot_gen,
            slab_epoch,
            data_len,
        }) = bridge.dispatch_fuse_request(1, &read_req_big)
        else {
            panic!("expected zero-copy FuseReadSlabResponse for 16 KiB read");
        };
        assert_eq!(mount_id, 1);
        assert_eq!(fuse_unique, 12);
        assert_eq!(slab_epoch, 1);
        assert_eq!(data_len, 16_384);
        assert_eq!(slab.stats().active_leases, 1);

        // Verify exact payload bytes landed in the host slab file at `slot_id * slot_size`.
        let slab_bytes = fs::read(&slab_file).unwrap();
        let (slot_size_bytes, _) = slab.geometry();
        let off = (slot_id as usize) * (slot_size_bytes as usize);
        assert_eq!(&slab_bytes[off..off + 16_384], payload_a.as_slice());

        // Guest sends PmemSlabRelease -> host recycles slot cleanly.
        assert!(slab.release_lease(slot_id, slot_gen, slab_epoch));
        assert_eq!(slab.stats().active_leases, 0);
        assert_eq!(slab.stats().zero_copy_reads_served, 1);

        // 3) Small read (64B < 4 KiB threshold) stays on inline FuseResponse.
        let mut read_small = Vec::new();
        read_small.extend_from_slice(&fh_a.to_ne_bytes());
        read_small.extend_from_slice(&0_u64.to_ne_bytes());
        read_small.extend_from_slice(&64_u32.to_ne_bytes());
        let read_req_small = make_fuse_req(opcode::FUSE_READ, 13, ino_a, &read_small);
        let Some(VfsVsockFrame::FuseResponse {
            raw_fuse: s_resp, ..
        }) = bridge.dispatch_fuse_request(1, &read_req_small)
        else {
            panic!("expected inline FuseResponse for 64B read");
        };
        assert_eq!(&s_resp[FUSE_OUT_HEADER_LEN..], &payload_a[..64]);
        assert_eq!(slab.stats().zero_copy_reads_served, 1);

        // 4) Cross-Trust-Domain read (tenant-b mount on tenant-a slab) MUST fail closed with -EACCES!
        let lookup_b = make_fuse_req(opcode::FUSE_LOOKUP, 20, ROOT_INO, b"secret.parquet\0");
        let Some(VfsVsockFrame::FuseResponse { raw_fuse: l_b, .. }) =
            bridge.dispatch_fuse_request(2, &lookup_b)
        else {
            panic!("expected lookup_b");
        };
        let ino_b = u64::from_ne_bytes(
            l_b[FUSE_OUT_HEADER_LEN..FUSE_OUT_HEADER_LEN + 8]
                .try_into()
                .unwrap(),
        );
        let open_b = make_fuse_req(opcode::FUSE_OPEN, 21, ino_b, &[0_u8; 8]);
        let Some(VfsVsockFrame::FuseResponse { raw_fuse: o_b, .. }) =
            bridge.dispatch_fuse_request(2, &open_b)
        else {
            panic!("expected open_b");
        };
        let fh_b = u64::from_ne_bytes(
            o_b[FUSE_OUT_HEADER_LEN..FUSE_OUT_HEADER_LEN + 8]
                .try_into()
                .unwrap(),
        );
        let mut read_b = Vec::new();
        read_b.extend_from_slice(&fh_b.to_ne_bytes());
        read_b.extend_from_slice(&0_u64.to_ne_bytes());
        read_b.extend_from_slice(&16_384_u32.to_ne_bytes());
        let read_req_b = make_fuse_req(opcode::FUSE_READ, 22, ino_b, &read_b);
        let Some(VfsVsockFrame::FuseResponse {
            raw_fuse: cross_resp,
            ..
        }) = bridge.dispatch_fuse_request(2, &read_req_b)
        else {
            panic!("cross-TD read must return -EACCES FuseResponse");
        };
        let cross_err = i32::from_ne_bytes(cross_resp[4..8].try_into().unwrap());
        assert_eq!(
            cross_err, -13,
            "INV-SEC9: cross-TD slab read must return -EACCES"
        );
        assert_eq!(slab.stats().active_leases, 0);
        assert_eq!(slab.stats().cross_td_rejections, 1);

        // 5) Verify `open_existing` opens the backing file non-destructively (no O_TRUNC!).
        let reopened = HostPmemChunkSlab::open_existing(
            &slab_file,
            HostPmemSlabConfig {
                slot_count: 8,
                ..HostPmemSlabConfig::for_trust_domain("tenant-a", "/dev/pmem0")
            },
        )
        .expect("open_existing must preserve already-mapped slab");
        assert_eq!(reopened.aligned_file_bytes(), slab.aligned_file_bytes());
        let slab_bytes_after = fs::read(&slab_file).unwrap();
        assert_eq!(
            &slab_bytes_after[off..off + 16_384],
            payload_a.as_slice(),
            "open_existing must never truncate backing pages"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn vsock_bridge_snapshot_preserves_pinned_live_inodes_under_max_inodes_pressure() {
        let root = std::env::temp_dir().join(format!(
            "mabox-vsock-snap-pin-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&root);
        let store = Arc::new(InMemoryObjectStore::new(
            "https://oss.example.com",
            "b-snap",
        ));
        for i in 0..10_u32 {
            store.seed_object(format!("f-{i}.txt"), b"data".to_vec());
        }
        let cache =
            Arc::new(TenantReadCache::new(VfsCacheConfig::new(root.join("cache"))).unwrap());
        let cfg = ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".to_owned(),
            bucket: "b-snap".to_owned(),
            quotas: mabox_control::VfsMountQuotas {
                max_inodes: 4,
                ..mabox_control::VfsMountQuotas::default()
            },
            ..ObjectStoreMountConfig::default()
        };
        let engine = MaboxVfsEngine::new(
            VfsEngineOptions::new("b-snap", "tenant-1", "/mnt/b", root.join("stage"), 1, cfg),
            store.clone(),
            Arc::clone(&cache),
        )
        .unwrap();
        let live_attr = engine.lookup(ROOT_INO, "f-0.txt").unwrap();
        engine.inc_nlookup(live_attr.ino, 2);
        let open_attr = engine.lookup(ROOT_INO, "f-1.txt").unwrap();
        assert!(engine.pin_open_handle(open_attr.ino).is_ok());
        let snap = engine.snapshot_state();
        let snap_live = snap.inodes.iter().find(|e| e.ino == live_attr.ino).unwrap();
        assert!(snap_live.pinned);
        assert_eq!(snap_live.nlookup, 2);
        let snap_open = snap.inodes.iter().find(|e| e.ino == open_attr.ino).unwrap();
        assert!(snap_open.pinned);
        assert_eq!(snap_open.nlookup, 0);

        let restored =
            MaboxVfsEngine::restore_from_snapshot(snap, root.join("stage-restored"), store, cache)
                .unwrap();
        let restored_live = restored.inode_pin_state(live_attr.ino).unwrap();
        assert!(restored_live.is_pinned());
        assert_eq!(restored_live.nlookup, 2);
        let restored_open = restored.inode_pin_state(open_attr.ino).unwrap();
        assert!(restored_open.snapshot_pinned);
        assert!(restored_open.is_pinned());
        // Churn remaining non-pinned slots past max_inodes=4: both pinned inodes MUST never be evicted!
        for i in 2..10_u32 {
            let a = restored.lookup(ROOT_INO, &format!("f-{i}.txt")).unwrap();
            restored.inc_nlookup(a.ino, 1);
            restored.forget(a.ino, 1);
        }
        assert_eq!(restored.path_for_inode(live_attr.ino).unwrap(), "f-0.txt");
        assert_eq!(restored.path_for_inode(open_attr.ino).unwrap(), "f-1.txt");
        let _ = fs::remove_dir_all(&root);
    }
}
