//! Host-side per-TrustDomain read-only `virtio-pmem` Chunk Slab (`Route B`,
//! `INV-S26`, `INV-SEC9`, `INV-L13`).
//!
//! Eliminates `FUSE-over-vsock` data-plane serialization & multi-hop memory
//! copies for read payloads (`>= min_payload_bytes`, default 4 KiB) by writing
//! verified read chunks into a 2 MiB-aligned host sparse file exposed to the
//! Firecracker microVM via `PUT /pmem/{id}` (`read_only: true`).
//!
//! All slot transitions, Trust-Domain confinement checks, anti-ABA generation
//! guards, and Pause/Resume epoch fences delegate strictly to the formally
//! verified pure Sans-I/O [`PmemSlabFsm`] in `mabox-core`.

use std::fs::{self, File, OpenOptions};
use std::io;
#[cfg(unix)]
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use mabox_control::fsm::PureStateMachine;
use mabox_control::fsm::vfs::pmem_slab::{
    DEFAULT_PMEM_SLAB_MIN_PAYLOAD_BYTES, DEFAULT_PMEM_SLAB_SLOT_BYTES,
    DEFAULT_PMEM_SLAB_SLOT_COUNT, PmemSlabEffect, PmemSlabError, PmemSlabEvent, PmemSlabFsm,
    PmemSlabPhase, PmemSlabState, align_up_pmem_2mib,
};

/// Configuration for creating a per-TrustDomain [`HostPmemChunkSlab`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostPmemSlabConfig {
    /// Immutable Trust Domain (typically `tenant_id` or `td://<tenant>/<sub_domain>`)
    /// authorized to place data in this slab (`INV-SEC9`).
    pub owner_trust_domain: String,
    /// Guest block device path advertised during negotiation (e.g., `"/dev/pmem0"`).
    pub guest_device_path: String,
    /// Fixed slot size in bytes (default 256 KiB).
    pub slot_size_bytes: u32,
    /// Number of fixed-size slots (default 64 slots = 16 MiB).
    pub slot_count: u32,
    /// Minimum read payload size routed via the slab (smaller reads stay inline).
    pub min_payload_bytes: usize,
}

impl HostPmemSlabConfig {
    /// Creates a production default 16 MiB (64 × 256 KiB) per-TrustDomain slab config.
    #[must_use]
    pub fn for_trust_domain(
        owner_trust_domain: impl Into<String>,
        guest_device_path: impl Into<String>,
    ) -> Self {
        Self {
            owner_trust_domain: owner_trust_domain.into(),
            guest_device_path: guest_device_path.into(),
            slot_size_bytes: DEFAULT_PMEM_SLAB_SLOT_BYTES,
            slot_count: DEFAULT_PMEM_SLAB_SLOT_COUNT,
            min_payload_bytes: DEFAULT_PMEM_SLAB_MIN_PAYLOAD_BYTES,
        }
    }
}

/// Active slot lease returned by [`HostPmemChunkSlab::try_lease_and_write`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PmemSlabLeaseGrant {
    pub slot_id: u32,
    pub slot_gen: u64,
    pub slab_epoch: u64,
    pub data_len: u32,
}

/// Telemetry counters for [`HostPmemChunkSlab`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PmemSlabStats {
    pub slab_epoch: u64,
    pub active_leases: usize,
    pub zero_copy_reads_served: u64,
    pub zero_copy_bytes_served: u64,
    pub inline_fallbacks: u64,
    pub cross_td_rejections: u64,
    pub stale_releases_ignored: u64,
}

struct SlabInner {
    fsm: PmemSlabState,
    file: File,
    zero_copy_reads_served: u64,
    zero_copy_bytes_served: u64,
    inline_fallbacks: u64,
    cross_td_rejections: u64,
    stale_releases_ignored: u64,
}

/// Host-side per-TrustDomain read-only `virtio-pmem` Chunk Slab (`INV-S26`, `INV-SEC9`).
pub struct HostPmemChunkSlab {
    backing_path: PathBuf,
    guest_device_path: String,
    aligned_file_bytes: u64,
    min_payload_bytes: usize,
    inner: Mutex<SlabInner>,
}

impl std::fmt::Debug for HostPmemChunkSlab {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let stats = self.stats();
        f.debug_struct("HostPmemChunkSlab")
            .field("backing_path", &self.backing_path)
            .field("guest_device_path", &self.guest_device_path)
            .field("aligned_file_bytes", &self.aligned_file_bytes)
            .field("min_payload_bytes", &self.min_payload_bytes)
            .field("stats", &stats)
            .finish_non_exhaustive()
    }
}

impl HostPmemChunkSlab {
    /// Creates and 2 MiB-aligns a fresh sparse backing file at `backing_path`
    /// owned exclusively by `config.owner_trust_domain`.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if `owner_trust_domain` is empty, dimensions are
    /// zero, or the sparse backing file cannot be created and aligned.
    pub fn create(backing_path: impl AsRef<Path>, config: HostPmemSlabConfig) -> io::Result<Self> {
        if config.owner_trust_domain.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "owner_trust_domain must be non-empty (INV-SEC9)",
            ));
        }
        if config.slot_count == 0 || config.slot_size_bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pmem slab slot_count and slot_size_bytes must be non-zero",
            ));
        }
        let path = backing_path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let raw_bytes =
            u64::from(config.slot_count).saturating_mul(u64::from(config.slot_size_bytes));
        let aligned_file_bytes = align_up_pmem_2mib(raw_bytes);
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)?;
        file.set_len(aligned_file_bytes)?;

        let fsm = PmemSlabState::new(
            config.owner_trust_domain,
            config.slot_count as usize,
            config.slot_size_bytes,
        );
        debug_assert!(
            PmemSlabFsm::check_invariants(&fsm).is_ok(),
            "initial PmemSlabState must satisfy INV-S26/INV-SEC9"
        );

        Ok(Self {
            backing_path: path,
            guest_device_path: config.guest_device_path,
            aligned_file_bytes,
            min_payload_bytes: config.min_payload_bytes,
            inner: Mutex::new(SlabInner {
                fsm,
                file,
                zero_copy_reads_served: 0,
                zero_copy_bytes_served: 0,
                inline_fallbacks: 0,
                cross_td_rejections: 0,
                stale_releases_ignored: 0,
            }),
        })
    }

    /// Opens an already-created 2 MiB-aligned backing file (e.g. one prepared by
    /// `mabox-node` and already `mmap`'d by Firecracker `PUT /pmem/{id}`) WITHOUT
    /// truncating the file (avoiding `SIGBUS` on active guest KVM mappings).
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if `owner_trust_domain` is empty, dimensions are
    /// zero, or the existing backing file is missing, too small, or misaligned.
    pub fn open_existing(
        backing_path: impl AsRef<Path>,
        config: HostPmemSlabConfig,
    ) -> io::Result<Self> {
        if config.owner_trust_domain.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "owner_trust_domain must be non-empty (INV-SEC9)",
            ));
        }
        if config.slot_count == 0 || config.slot_size_bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pmem slab slot_count and slot_size_bytes must be non-zero",
            ));
        }
        let path = backing_path.as_ref().to_path_buf();
        let required_bytes = align_up_pmem_2mib(
            u64::from(config.slot_count).saturating_mul(u64::from(config.slot_size_bytes)),
        );
        let file = OpenOptions::new().read(true).write(true).open(&path)?;
        let actual_bytes = file.metadata()?.len();
        if actual_bytes < required_bytes
            || actual_bytes % mabox_control::fsm::vfs::pmem_slab::PMEM_ALIGNMENT_BYTES != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "existing pmem slab {} size {} must be >= {} and 2 MiB aligned",
                    path.display(),
                    actual_bytes,
                    required_bytes
                ),
            ));
        }
        let fsm = PmemSlabState::new(
            config.owner_trust_domain,
            config.slot_count as usize,
            config.slot_size_bytes,
        );
        debug_assert!(
            PmemSlabFsm::check_invariants(&fsm).is_ok(),
            "initial PmemSlabState must satisfy INV-S26/INV-SEC9"
        );
        Ok(Self {
            backing_path: path,
            guest_device_path: config.guest_device_path,
            aligned_file_bytes: actual_bytes,
            min_payload_bytes: config.min_payload_bytes,
            inner: Mutex::new(SlabInner {
                fsm,
                file,
                zero_copy_reads_served: 0,
                zero_copy_bytes_served: 0,
                inline_fallbacks: 0,
                cross_td_rejections: 0,
                stale_releases_ignored: 0,
            }),
        })
    }

    /// Host path to the 2 MiB-aligned sparse backing file passed to Firecracker `PUT /pmem/{id}`.
    #[must_use]
    pub fn backing_path(&self) -> &Path {
        &self.backing_path
    }

    /// Guest device path (e.g., `"/dev/pmem0"`).
    #[must_use]
    pub fn guest_device_path(&self) -> &str {
        &self.guest_device_path
    }

    /// Total 2 MiB-aligned backing file size in bytes.
    #[must_use]
    pub const fn aligned_file_bytes(&self) -> u64 {
        self.aligned_file_bytes
    }

    /// Minimum payload byte length routed via the slab.
    #[must_use]
    pub const fn min_payload_bytes(&self) -> usize {
        self.min_payload_bytes
    }

    /// Configured `(slot_size_bytes, slot_count)`.
    #[must_use]
    pub fn geometry(&self) -> (u32, u32) {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        (
            guard.fsm.slot_size_bytes,
            u32::try_from(guard.fsm.slots.len()).unwrap_or(u32::MAX),
        )
    }

    /// Current FSM phase.
    #[must_use]
    pub fn phase(&self) -> PmemSlabPhase {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .fsm
            .phase
    }

    /// Marks the slab `Enabled` (epoch 1) after guest `PmemSlabEnableAck { ok: true }`.
    ///
    /// # Errors
    ///
    /// Returns [`PmemSlabError`] if the FSM rejects enabling.
    pub fn mark_enabled(&self) -> Result<u64, PmemSlabError> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let outcome = PmemSlabFsm::step(&guard.fsm, &PmemSlabEvent::Enable)?;
        debug_assert!(
            PmemSlabFsm::check_invariants(&outcome.state).is_ok(),
            "PmemSlabFsm violated invariant after Enable"
        );
        guard.fsm = outcome.state;
        Ok(guard.fsm.slab_epoch)
    }

    /// Attempts to acquire a free slot strictly for `caller_trust_domain` and
    /// write `payload` into the 2 MiB-aligned backing file at the leased slot offset.
    ///
    /// # Errors
    ///
    /// - Returns [`PmemSlabError::CrossTrustDomainViolation`] on any trust-domain mismatch (`INV-SEC9`) — caller MUST fail closed!
    /// - Returns [`PmemSlabError::SlabExhausted`], [`PmemSlabError::PayloadTooLarge`], or [`PmemSlabError::InvalidPhase`] when caller should seamlessly fall back to inline `FuseResponse`.
    pub fn try_lease_and_write(
        &self,
        caller_trust_domain: &str,
        payload: &[u8],
    ) -> Result<PmemSlabLeaseGrant, PmemSlabError> {
        let Ok(payload_len) = u32::try_from(payload.len()) else {
            return Err(PmemSlabError::PayloadTooLarge {
                payload_len: u32::MAX,
                slot_size_bytes: self.geometry().0,
            });
        };
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let outcome = match PmemSlabFsm::step(
            &guard.fsm,
            &PmemSlabEvent::AcquireLease {
                caller_trust_domain: caller_trust_domain.to_owned(),
                payload_len,
            },
        ) {
            Ok(out) => out,
            Err(err) => {
                if matches!(err, PmemSlabError::CrossTrustDomainViolation { .. }) {
                    guard.cross_td_rejections = guard.cross_td_rejections.saturating_add(1);
                } else {
                    guard.inline_fallbacks = guard.inline_fallbacks.saturating_add(1);
                }
                return Err(err);
            }
        };
        debug_assert!(
            PmemSlabFsm::check_invariants(&outcome.state).is_ok(),
            "PmemSlabFsm violated invariant after AcquireLease"
        );

        let Some(PmemSlabEffect::LeaseGranted {
            slot_id,
            slot_gen,
            slab_epoch,
            byte_offset,
        }) = outcome.effects.first().copied()
        else {
            return Err(PmemSlabError::SlabExhausted);
        };

        // Write payload into the reserved slot BEFORE exposing the lease to the guest.
        if write_all_at_portable(&mut guard.file, payload, byte_offset).is_err() {
            // Host local write failed before any vsock frame was sent -> keep previous FSM state
            // so the slot was never leased to the guest and caller falls back inline cleanly.
            guard.inline_fallbacks = guard.inline_fallbacks.saturating_add(1);
            return Err(PmemSlabError::SlabExhausted);
        }

        // Commit the lease in FSM state (reserve-before-send: once the caller sends
        // FuseReadSlabResponse, ambiguous/cancelled sends keep the slot fenced until
        // guest release or watchdog abort).
        guard.fsm = outcome.state;
        guard.zero_copy_reads_served = guard.zero_copy_reads_served.saturating_add(1);
        guard.zero_copy_bytes_served = guard
            .zero_copy_bytes_served
            .saturating_add(payload.len() as u64);

        Ok(PmemSlabLeaseGrant {
            slot_id,
            slot_gen,
            slab_epoch,
            data_len: payload_len,
        })
    }

    /// Processes a guest [`mabox_protocol::VfsVsockFrame::PmemSlabRelease`].
    /// Stale/mismatched `(slot_id, slot_gen, slab_epoch)` releases are ignored safely (anti-ABA).
    pub fn release_lease(&self, slot_id: u32, slot_gen: u64, slab_epoch: u64) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Ok(outcome) = PmemSlabFsm::step(
            &guard.fsm,
            &PmemSlabEvent::ReleaseLease {
                slot_id,
                slot_gen,
                slab_epoch,
            },
        ) else {
            return false;
        };
        debug_assert!(
            PmemSlabFsm::check_invariants(&outcome.state).is_ok(),
            "PmemSlabFsm violated invariant after ReleaseLease"
        );
        guard.fsm = outcome.state;
        let released = outcome
            .effects
            .iter()
            .any(|e| matches!(e, PmemSlabEffect::LeaseReleased { .. }));
        if !released {
            guard.stale_releases_ignored = guard.stale_releases_ignored.saturating_add(1);
        }
        released
    }

    /// Transitions the slab into `Quiescing` (or directly `Quiesced` when zero leases are active).
    ///
    /// # Errors
    ///
    /// Returns [`PmemSlabError`] if the slab is not in an active phase.
    pub fn begin_quiesce(&self) -> Result<PmemSlabPhase, PmemSlabError> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let outcome = PmemSlabFsm::step(&guard.fsm, &PmemSlabEvent::BeginQuiesce)?;
        debug_assert!(
            PmemSlabFsm::check_invariants(&outcome.state).is_ok(),
            "PmemSlabFsm violated invariant after BeginQuiesce"
        );
        guard.fsm = outcome.state;
        Ok(guard.fsm.phase)
    }

    /// Advances `slab_epoch` strictly monotonically after Firecracker Resume/Fork/Restore.
    ///
    /// # Errors
    ///
    /// Returns [`PmemSlabError`] if the slab was not cleanly `Quiesced`.
    pub fn post_restore_rebind(&self) -> Result<u64, PmemSlabError> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let outcome = PmemSlabFsm::step(&guard.fsm, &PmemSlabEvent::PostRestoreRebind)?;
        debug_assert!(
            PmemSlabFsm::check_invariants(&outcome.state).is_ok(),
            "PmemSlabFsm violated invariant after PostRestoreRebind"
        );
        guard.fsm = outcome.state;
        Ok(guard.fsm.slab_epoch)
    }

    /// Permanently aborts the slab and reclaims all active/fenced leases on unplanned disconnect.
    pub fn watchdog_abort(&self) -> usize {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Ok(outcome) = PmemSlabFsm::step(&guard.fsm, &PmemSlabEvent::WatchdogAbort) else {
            return 0;
        };
        debug_assert!(
            PmemSlabFsm::check_invariants(&outcome.state).is_ok(),
            "PmemSlabFsm violated invariant after WatchdogAbort"
        );
        guard.fsm = outcome.state;
        outcome
            .effects
            .iter()
            .find_map(|e| match *e {
                PmemSlabEffect::AbortedAndReclaimed { reclaimed_slots } => Some(reclaimed_slots),
                _ => None,
            })
            .unwrap_or(0)
    }

    /// Snapshot of current slab telemetry counters.
    #[must_use]
    pub fn stats(&self) -> PmemSlabStats {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        PmemSlabStats {
            slab_epoch: guard.fsm.slab_epoch,
            active_leases: guard.fsm.active_lease_count(),
            zero_copy_reads_served: guard.zero_copy_reads_served,
            zero_copy_bytes_served: guard.zero_copy_bytes_served,
            inline_fallbacks: guard.inline_fallbacks,
            cross_td_rejections: guard.cross_td_rejections,
            stale_releases_ignored: guard.stale_releases_ignored,
        }
    }
}

#[cfg(unix)]
fn write_all_at_portable(file: &mut File, buf: &[u8], offset: u64) -> io::Result<()> {
    file.write_all_at(buf, offset)
}

#[cfg(not(unix))]
fn write_all_at_portable(file: &mut File, buf: &[u8], offset: u64) -> io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_slab_path(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!("mabox-pmem-slab-{name}-{nanos}.pmem"))
    }

    #[test]
    fn host_pmem_slab_enforces_2mib_alignment_trust_domain_and_zero_copy_bytes() {
        let path = temp_slab_path("basic");
        let cfg = HostPmemSlabConfig {
            owner_trust_domain: "td://acme".into(),
            guest_device_path: "/dev/pmem0".into(),
            slot_size_bytes: 8192,
            slot_count: 2,
            min_payload_bytes: 4096,
        };
        let slab = HostPmemChunkSlab::create(&path, cfg).expect("create slab");
        assert_eq!(slab.aligned_file_bytes(), 2 * 1024 * 1024);
        assert_eq!(fs::metadata(&path).expect("meta").len(), 2 * 1024 * 1024);

        let ep = slab.mark_enabled().expect("enable");
        assert_eq!(ep, 1);

        // Cross-TrustDomain attempt MUST fail closed (INV-SEC9).
        let err = slab
            .try_lease_and_write("td://evil", &[0xAB; 4096])
            .expect_err("cross-TD must fail closed");
        assert!(matches!(
            err,
            PmemSlabError::CrossTrustDomainViolation { .. }
        ));
        assert_eq!(slab.stats().cross_td_rejections, 1);

        // Legitimate owner read writes payload at slot 0 offset 0.
        let payload = vec![0x5A_u8; 6144];
        let lease = slab
            .try_lease_and_write("td://acme", &payload)
            .expect("lease slot 0");
        assert_eq!(lease.slot_id, 0);
        assert_eq!(lease.slot_gen, 1);
        assert_eq!(lease.slab_epoch, 1);
        assert_eq!(lease.data_len, 6144);

        // Verify exact bytes in the backing file (what Firecracker maps via DAX).
        let raw = fs::read(&path).expect("read backing");
        assert_eq!(&raw[0..6144], &payload[..]);

        // Stale release ignored; matching release frees slot 0.
        assert!(!slab.release_lease(0, 999, 1));
        assert_eq!(slab.stats().active_leases, 1);
        assert!(slab.release_lease(0, 1, 1));
        assert_eq!(slab.stats().active_leases, 0);

        // Quiesce -> PostRestore advances epoch to 2.
        assert_eq!(
            slab.begin_quiesce().expect("quiesce"),
            PmemSlabPhase::Quiesced
        );
        assert_eq!(slab.post_restore_rebind().expect("rebind"), 2);
        let _ = fs::remove_file(&path);
    }
}
