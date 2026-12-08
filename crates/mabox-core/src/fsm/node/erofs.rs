//! Pure Sans-I/O EROFS rootfs auto-promotion policy, shared kernel EROFS
//! domain lease lifecycle, and Linux `cachefiles` on-demand protocol FSM
//! (`INV-S14`, Issue #91).
//!
//! Zero I/O, zero wall clock, zero RNG, zero async, zero locks, zero
//! `HashMap`/`HashSet`, zero `unsafe`.

use std::collections::{BTreeMap, BTreeSet};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Whether a verified read-only `.erofs` backing (local file, local CAS blob,
/// lazy 256 KiB `RootfsChunkIndex`, or cached OCI EROFS build) is available.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ErofsBackingAvailability {
    /// No EROFS backing is available for the requested image source.
    Unavailable,
    /// A verified EROFS backing is ready for zero-config auto-promotion.
    Available,
}

/// Whether the requested sandbox source is a legacy prebuilt OCI bundle
/// containing `config.json` or requires dynamic bundle generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum GVisorBundleKind {
    Prebuilt,
    Generated,
}

/// Host overlay & lazy VFS fallback preference when EROFS is unavailable.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum HostOverlayPreference {
    /// Host `overlayfs` disabled (`CoW` clone fallback).
    Disabled,
    /// Host `overlayfs` enabled over eager local lowerdir.
    EagerOverlay,
    /// Host `overlayfs` enabled with lazy `mabox-vfs` FUSE lowerdir fallback.
    LazyVfsOverlay,
}

/// Resolved rootfs materialization strategy for L2 `gVisor` (`runsc`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum GVisorRootfsStrategy {
    /// Legacy prebuilt OCI bundle containing `config.json` on disk.
    PrebuiltBundle,
    /// Native in-Sentry EROFS read-only lower rootfs (zero Gofer/LISAFS hops).
    NativeSentryErofs,
    /// Host-managed lazy FUSE `mabox-vfs` lowerdir beneath `overlayfs`.
    HostOverlayWithLazyVfs,
    /// Standard eager host directory (`overlayfs` or `CoW` tree clone).
    HostOverlayOrCow,
}

/// Resolved rootfs materialization strategy for L1 `crun`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CrunRootfsStrategy {
    /// Linux 5.19+ kernel-native `EROFS over fscache (ondemand)` shared
    /// read-only `lowerdir` beneath per-sandbox `OverlayFS` `upperdir`/`workdir`.
    KernelErofsFscacheOverlay,
    /// Fallback to lazy FUSE `mabox-vfs` `lowerdir` beneath `OverlayFS`.
    HostOverlayWithLazyVfs,
    /// Standard eager host directory (`overlayfs` or `CoW` tree clone).
    HostOverlayOrCow,
}

/// Evaluates the Pareto-optimal zero-config rootfs strategy for L2 `gVisor`.
///
/// Priority order:
/// 1. Legacy prebuilt OCI bundle with explicit `config.json`.
/// 2. Native in-Sentry EROFS when `runsc` supports EROFS and an `.erofs`
///    backing is available (strictly dominates Gofer/FUSE on metadata latency).
/// 3. Lazy FUSE `mabox-vfs` lowerdir when `overlayfs` + `prefer_lazy_oci_vfs`.
/// 4. Eager host directory (`overlayfs` / `CoW` clone).
#[must_use]
pub const fn evaluate_gvisor_rootfs_strategy(
    bundle_kind: GVisorBundleKind,
    runsc_supports_erofs: bool,
    erofs_backing: ErofsBackingAvailability,
    overlay_pref: HostOverlayPreference,
) -> GVisorRootfsStrategy {
    if matches!(bundle_kind, GVisorBundleKind::Prebuilt) {
        return GVisorRootfsStrategy::PrebuiltBundle;
    }
    if runsc_supports_erofs && matches!(erofs_backing, ErofsBackingAvailability::Available) {
        return GVisorRootfsStrategy::NativeSentryErofs;
    }
    if matches!(overlay_pref, HostOverlayPreference::LazyVfsOverlay) {
        return GVisorRootfsStrategy::HostOverlayWithLazyVfs;
    }
    GVisorRootfsStrategy::HostOverlayOrCow
}

/// Evaluates the Pareto-optimal zero-config rootfs strategy for L1 `crun`.
///
/// Priority order:
/// 1. Kernel `EROFS over fscache (ondemand)` shared read-only `lowerdir`
///    beneath per-sandbox `OverlayFS` when Linux >= 5.19 + `erofs` +
///    `CONFIG_EROFS_FS_ONDEMAND` + `/dev/cachefiles` are ready and an `.erofs`
///    backing is available.
/// 2. Lazy FUSE `mabox-vfs` lowerdir when `overlayfs` + `prefer_lazy_oci_vfs`.
/// 3. Eager host directory (`overlayfs` / `CoW` clone).
#[must_use]
pub const fn evaluate_crun_rootfs_strategy(
    kernel_erofs_fscache_ready: bool,
    erofs_backing: ErofsBackingAvailability,
    overlay_pref: HostOverlayPreference,
) -> CrunRootfsStrategy {
    let uses_overlay = !matches!(overlay_pref, HostOverlayPreference::Disabled);
    if kernel_erofs_fscache_ready
        && uses_overlay
        && matches!(erofs_backing, ErofsBackingAvailability::Available)
    {
        return CrunRootfsStrategy::KernelErofsFscacheOverlay;
    }
    if matches!(overlay_pref, HostOverlayPreference::LazyVfsOverlay) {
        return CrunRootfsStrategy::HostOverlayWithLazyVfs;
    }
    CrunRootfsStrategy::HostOverlayOrCow
}

// ---------------------------------------------------------------------------
// 1. Shared Read-Only EROFS Lowerdir Domain Lease FSM (L1 crun)
// ---------------------------------------------------------------------------

/// Pure reference-counted lease state for one shared read-only kernel EROFS
/// `lowerdir` mount shared across co-located `crun` containers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ErofsDomainLeaseState {
    /// Number of active sandboxes layering `OverlayFS` over this shared mount.
    pub active_sandboxes: u32,
    /// Whether the shared kernel read-only EROFS mount point is currently mounted.
    pub mounted: bool,
    /// Whether the backing CAS EROFS artifact is pinned against GC.
    pub cas_pinned: bool,
}

impl ErofsDomainLeaseState {
    /// Returns an idle, unmounted, unpinned EROFS domain lease slot.
    #[must_use]
    pub const fn idle() -> Self {
        Self {
            active_sandboxes: 0,
            mounted: false,
            cas_pinned: false,
        }
    }
}

/// Input event for [`ErofsDomainLeaseFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ErofsDomainLeaseEvent {
    /// Fast-path reuse of an already-mounted shared EROFS `lowerdir`.
    AcquireReuse,
    /// Slow-path EROFS mount finished and commits under the manager table lock.
    AcquireCommitted,
    /// One sandbox using this shared EROFS `lowerdir` is destroyed or rolled back.
    ReleaseLease,
    /// Node agent shutdown tears down all remaining leases on this EROFS domain.
    ForceUnmountAll,
}

/// Declarative side-effect emitted by [`ErofsDomainLeaseFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErofsDomainLeaseEffect {
    /// Reuse the existing mounted shared EROFS lowerdir (shared host Page Cache).
    ReuseSharedMount,
    /// Register the newly mounted shared EROFS lowerdir and keep its CAS pin.
    RegisterSharedMount,
    /// Another concurrent launch mounted the domain first: tear down ONLY the
    /// duplicate temporary mount, NEVER unpinning or unmounting the live domain.
    UnmountDuplicateKeepPins,
    /// Final sandbox released (or daemon shutdown): unmount shared EROFS lowerdir
    /// and release its CAS pin.
    UnmountSharedAndUnpinCas,
}

/// Rejection reasons returned by [`ErofsDomainLeaseFsm::step`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErofsDomainLeaseError {
    MountNotActive,
    LeaseOverflow,
}

/// Pure Sans-I/O state machine governing a shared read-only EROFS `fscache`
/// lowerdir mount's refcount, CAS pin lifetime, and unmount safety (`INV-S14`).
pub struct ErofsDomainLeaseFsm;

impl PureStateMachine for ErofsDomainLeaseFsm {
    type State = ErofsDomainLeaseState;
    type Event = ErofsDomainLeaseEvent;
    type Effect = ErofsDomainLeaseEffect;
    type Error = ErofsDomainLeaseError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let mut effects = Vec::new();
        match *event {
            ErofsDomainLeaseEvent::AcquireReuse => {
                if state.active_sandboxes == 0 {
                    return Err(ErofsDomainLeaseError::MountNotActive);
                }
                next.active_sandboxes = state
                    .active_sandboxes
                    .checked_add(1)
                    .ok_or(ErofsDomainLeaseError::LeaseOverflow)?;
                effects.push(ErofsDomainLeaseEffect::ReuseSharedMount);
            }
            ErofsDomainLeaseEvent::AcquireCommitted => {
                if state.active_sandboxes == 0 {
                    next.active_sandboxes = 1;
                    next.mounted = true;
                    next.cas_pinned = true;
                    effects.push(ErofsDomainLeaseEffect::RegisterSharedMount);
                } else {
                    next.active_sandboxes = state
                        .active_sandboxes
                        .checked_add(1)
                        .ok_or(ErofsDomainLeaseError::LeaseOverflow)?;
                    effects.push(ErofsDomainLeaseEffect::UnmountDuplicateKeepPins);
                }
            }
            ErofsDomainLeaseEvent::ReleaseLease => {
                if state.active_sandboxes == 0 {
                    return Err(ErofsDomainLeaseError::MountNotActive);
                }
                next.active_sandboxes = state.active_sandboxes - 1;
                if next.active_sandboxes == 0 {
                    next.mounted = false;
                    next.cas_pinned = false;
                    effects.push(ErofsDomainLeaseEffect::UnmountSharedAndUnpinCas);
                }
            }
            ErofsDomainLeaseEvent::ForceUnmountAll => {
                if state.active_sandboxes > 0 {
                    next = ErofsDomainLeaseState::idle();
                    effects.push(ErofsDomainLeaseEffect::UnmountSharedAndUnpinCas);
                }
            }
        }
        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.active_sandboxes > 0 {
            if !state.mounted || !state.cas_pinned {
                return Err("ActiveErofsMountPinnedAndMounted");
            }
        } else if state.mounted || state.cas_pinned {
            return Err("IdleErofsMountUnmountedAndUnpinned");
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 2. Linux `/dev/cachefiles` On-Demand Daemon Protocol FSM (copen/cread/cclose)
// ---------------------------------------------------------------------------

/// Lifecycle phase of the Linux `/dev/cachefiles` on-demand daemon session.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CachefilesDaemonPhase {
    /// Device opened or uninitialized; `bind ondemand` has not completed.
    #[default]
    Detached,
    /// Actively serving kernel `OPEN` / `READ` / `CLOSE` messages.
    Bound,
    /// Absorbing terminal state: all pending requests failed and all fds closed.
    Closed,
}

/// Lifecycle state of one kernel-opened `cachefiles` backing object.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CachefilesObjectState {
    /// Kernel sent `CACHEFILES_OP_OPEN`; awaiting daemon `copen` ack/rejection.
    Opening { open_msg_id: u32, anon_fd: u32 },
    /// Daemon acknowledged `copen <msg_id>,<size_bytes>`; ready for `READ` misses.
    Open {
        anon_fd: u32,
        size_bytes: u64,
        hydrated_reads: u32,
    },
}

impl CachefilesObjectState {
    /// Returns the kernel anonymous file descriptor assigned to this object.
    #[must_use]
    pub const fn anon_fd(self) -> u32 {
        match self {
            Self::Opening { anon_fd, .. } | Self::Open { anon_fd, .. } => anon_fd,
        }
    }
}

/// One in-flight `CACHEFILES_OP_READ` cache-miss request awaiting chunk hydration.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct CachefilesPendingRead {
    pub object_id: u32,
    pub offset: u64,
    pub len: u64,
}

/// Pure Sans-I/O protocol state of a Linux `cachefiles` on-demand daemon.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct CachefilesDemandState {
    pub phase: CachefilesDaemonPhase,
    pub objects: BTreeMap<u32, CachefilesObjectState>,
    pub pending_reads: BTreeMap<u32, CachefilesPendingRead>,
}

impl CachefilesDemandState {
    /// Returns a fresh detached daemon state with no objects or pending reads.
    #[must_use]
    pub const fn detached() -> Self {
        Self {
            phase: CachefilesDaemonPhase::Detached,
            objects: BTreeMap::new(),
            pending_reads: BTreeMap::new(),
        }
    }
}

/// Input event for [`CachefilesDemandFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CachefilesDemandEvent {
    /// Daemon sends `dir` / `tag` / `bind ondemand` to `/dev/cachefiles`.
    BindDaemon,
    /// Kernel delivers `CACHEFILES_OP_OPEN` with `(msg_id, object_id, anon_fd)`.
    KernelOpen {
        msg_id: u32,
        object_id: u32,
        anon_fd: u32,
        known_backing: bool,
    },
    /// Backing size resolved; daemon sends `copen <msg_id>,<size_bytes>`.
    CompleteOpen { msg_id: u32, size_bytes: u64 },
    /// Backing open failed; daemon rejects `copen <msg_id>,-ENOENT` and closes `anon_fd`.
    RejectOpen { msg_id: u32 },
    /// Kernel delivers `CACHEFILES_OP_READ` cache miss for `(object_id, offset, len)`.
    KernelRead {
        msg_id: u32,
        object_id: u32,
        offset: u64,
        len: u64,
    },
    /// Chunk fetch + SHA-256 verification + sparse backing write succeeded; send `cread`.
    CompleteRead { msg_id: u32 },
    /// Chunk fetch / digest check / write failed; abort read fail-closed.
    FailRead { msg_id: u32 },
    /// Kernel delivers `CACHEFILES_OP_CLOSE` withdrawing `object_id`.
    KernelClose { object_id: u32 },
    /// Graceful or crash-recovery daemon shutdown: drain every open fd & pending read.
    ShutdownDaemon,
}

/// Declarative side-effect emitted by [`CachefilesDemandFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CachefilesDemandEffect {
    /// Write `dir` / `tag` / `bind ondemand` to `/dev/cachefiles`.
    SendBindOndemand,
    /// Resolve backing size / metadata for the opening object.
    PrepareBacking { msg_id: u32, object_id: u32 },
    /// Reply `copen <msg_id>,<size_bytes>` to `/dev/cachefiles`.
    SendCopenOk { msg_id: u32, size_bytes: u64 },
    /// Reply `copen <msg_id>,-ENOENT` (fail-closed) to `/dev/cachefiles`.
    SendCopenErr { msg_id: u32 },
    /// Pull missing 256 KiB chunks via `RootfsChunkIndex` / CAS and write to `anon_fd`.
    HydrateRange {
        msg_id: u32,
        object_id: u32,
        anon_fd: u32,
        offset: u64,
        len: u64,
    },
    /// Signal read completion (`cread` / `CACHEFILES_IOC_READ_COMPLETE`).
    SendCreadAck {
        msg_id: u32,
        object_id: u32,
        anon_fd: u32,
    },
    /// Signal failed read completion so kernel threads never wedge in D-state.
    SendCreadErr {
        msg_id: u32,
        object_id: u32,
        anon_fd: u32,
    },
    /// Close the kernel-assigned anonymous backing file descriptor.
    CloseAnonFd { object_id: u32, anon_fd: u32 },
    /// Close `/dev/cachefiles` control handle.
    CloseDevice,
}

/// Rejection reasons returned by [`CachefilesDemandFsm::step`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CachefilesDemandError {
    InvalidDaemonPhase,
    DuplicateObjectId,
    DuplicateAnonFd,
    DuplicateMsgId,
    UnknownMsgId,
    UnknownObjectId,
    ObjectNotOpen,
    InvalidReadRange,
    InvalidObjectSize,
}

/// Pure Sans-I/O state machine governing Linux `cachefiles` on-demand protocol
/// (`copen`, `cread`, `cclose`, fail-closed bounds checking, and fd cleanup — `INV-S14`).
pub struct CachefilesDemandFsm;

impl CachefilesDemandFsm {
    fn msg_id_in_use(state: &CachefilesDemandState, msg_id: u32) -> bool {
        if state.pending_reads.contains_key(&msg_id) {
            return true;
        }
        state.objects.values().any(|obj| {
            matches!(
                obj,
                CachefilesObjectState::Opening { open_msg_id, .. } if *open_msg_id == msg_id
            )
        })
    }

    fn find_opening_object_by_msg(
        state: &CachefilesDemandState,
        msg_id: u32,
    ) -> Option<(u32, u32)> {
        state
            .objects
            .iter()
            .find_map(|(&object_id, &obj)| match obj {
                CachefilesObjectState::Opening {
                    open_msg_id,
                    anon_fd,
                } if open_msg_id == msg_id => Some((object_id, anon_fd)),
                _ => None,
            })
    }
}

impl PureStateMachine for CachefilesDemandFsm {
    type State = CachefilesDemandState;
    type Event = CachefilesDemandEvent;
    type Effect = CachefilesDemandEffect;
    type Error = CachefilesDemandError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let mut effects = Vec::new();
        match *event {
            CachefilesDemandEvent::BindDaemon => {
                if state.phase != CachefilesDaemonPhase::Detached {
                    return Err(CachefilesDemandError::InvalidDaemonPhase);
                }
                next.phase = CachefilesDaemonPhase::Bound;
                effects.push(CachefilesDemandEffect::SendBindOndemand);
            }
            CachefilesDemandEvent::KernelOpen {
                msg_id,
                object_id,
                anon_fd,
                known_backing,
            } => {
                if state.phase != CachefilesDaemonPhase::Bound {
                    return Err(CachefilesDemandError::InvalidDaemonPhase);
                }
                if Self::msg_id_in_use(state, msg_id) {
                    return Err(CachefilesDemandError::DuplicateMsgId);
                }
                if state.objects.contains_key(&object_id) {
                    return Err(CachefilesDemandError::DuplicateObjectId);
                }
                if state.objects.values().any(|obj| obj.anon_fd() == anon_fd) {
                    return Err(CachefilesDemandError::DuplicateAnonFd);
                }
                if known_backing {
                    next.objects.insert(
                        object_id,
                        CachefilesObjectState::Opening {
                            open_msg_id: msg_id,
                            anon_fd,
                        },
                    );
                    effects.push(CachefilesDemandEffect::PrepareBacking { msg_id, object_id });
                } else {
                    // Fail closed without leaking the kernel anon_fd or tracking an invalid object.
                    effects.push(CachefilesDemandEffect::SendCopenErr { msg_id });
                    effects.push(CachefilesDemandEffect::CloseAnonFd { object_id, anon_fd });
                }
            }
            CachefilesDemandEvent::CompleteOpen { msg_id, size_bytes } => {
                if state.phase != CachefilesDaemonPhase::Bound {
                    return Err(CachefilesDemandError::InvalidDaemonPhase);
                }
                if size_bytes == 0 {
                    return Err(CachefilesDemandError::InvalidObjectSize);
                }
                let (object_id, anon_fd) = Self::find_opening_object_by_msg(state, msg_id)
                    .ok_or(CachefilesDemandError::UnknownMsgId)?;
                next.objects.insert(
                    object_id,
                    CachefilesObjectState::Open {
                        anon_fd,
                        size_bytes,
                        hydrated_reads: 0,
                    },
                );
                effects.push(CachefilesDemandEffect::SendCopenOk { msg_id, size_bytes });
            }
            CachefilesDemandEvent::RejectOpen { msg_id } => {
                if state.phase != CachefilesDaemonPhase::Bound {
                    return Err(CachefilesDemandError::InvalidDaemonPhase);
                }
                let (object_id, anon_fd) = Self::find_opening_object_by_msg(state, msg_id)
                    .ok_or(CachefilesDemandError::UnknownMsgId)?;
                next.objects.remove(&object_id);
                effects.push(CachefilesDemandEffect::SendCopenErr { msg_id });
                effects.push(CachefilesDemandEffect::CloseAnonFd { object_id, anon_fd });
            }
            CachefilesDemandEvent::KernelRead {
                msg_id,
                object_id,
                offset,
                len,
            } => {
                if state.phase != CachefilesDaemonPhase::Bound {
                    return Err(CachefilesDemandError::InvalidDaemonPhase);
                }
                if Self::msg_id_in_use(state, msg_id) {
                    return Err(CachefilesDemandError::DuplicateMsgId);
                }
                let obj = state
                    .objects
                    .get(&object_id)
                    .copied()
                    .ok_or(CachefilesDemandError::UnknownObjectId)?;
                let CachefilesObjectState::Open {
                    anon_fd,
                    size_bytes,
                    ..
                } = obj
                else {
                    return Err(CachefilesDemandError::ObjectNotOpen);
                };
                let Some(end) = offset.checked_add(len) else {
                    return Err(CachefilesDemandError::InvalidReadRange);
                };
                if len == 0 || end > size_bytes {
                    return Err(CachefilesDemandError::InvalidReadRange);
                }
                next.pending_reads.insert(
                    msg_id,
                    CachefilesPendingRead {
                        object_id,
                        offset,
                        len,
                    },
                );
                effects.push(CachefilesDemandEffect::HydrateRange {
                    msg_id,
                    object_id,
                    anon_fd,
                    offset,
                    len,
                });
            }
            CachefilesDemandEvent::CompleteRead { msg_id } => {
                if state.phase != CachefilesDaemonPhase::Bound {
                    return Err(CachefilesDemandError::InvalidDaemonPhase);
                }
                let req = next
                    .pending_reads
                    .remove(&msg_id)
                    .ok_or(CachefilesDemandError::UnknownMsgId)?;
                let obj = next
                    .objects
                    .get_mut(&req.object_id)
                    .ok_or(CachefilesDemandError::UnknownObjectId)?;
                let CachefilesObjectState::Open {
                    anon_fd,
                    hydrated_reads,
                    ..
                } = obj
                else {
                    return Err(CachefilesDemandError::ObjectNotOpen);
                };
                *hydrated_reads = hydrated_reads.saturating_add(1);
                effects.push(CachefilesDemandEffect::SendCreadAck {
                    msg_id,
                    object_id: req.object_id,
                    anon_fd: *anon_fd,
                });
            }
            CachefilesDemandEvent::FailRead { msg_id } => {
                if state.phase != CachefilesDaemonPhase::Bound {
                    return Err(CachefilesDemandError::InvalidDaemonPhase);
                }
                let req = next
                    .pending_reads
                    .remove(&msg_id)
                    .ok_or(CachefilesDemandError::UnknownMsgId)?;
                let obj = state
                    .objects
                    .get(&req.object_id)
                    .copied()
                    .ok_or(CachefilesDemandError::UnknownObjectId)?;
                effects.push(CachefilesDemandEffect::SendCreadErr {
                    msg_id,
                    object_id: req.object_id,
                    anon_fd: obj.anon_fd(),
                });
            }
            CachefilesDemandEvent::KernelClose { object_id } => {
                if state.phase != CachefilesDaemonPhase::Bound {
                    return Err(CachefilesDemandError::InvalidDaemonPhase);
                }
                let obj = next
                    .objects
                    .remove(&object_id)
                    .ok_or(CachefilesDemandError::UnknownObjectId)?;
                let anon_fd = obj.anon_fd();
                if let CachefilesObjectState::Opening { open_msg_id, .. } = obj {
                    effects.push(CachefilesDemandEffect::SendCopenErr {
                        msg_id: open_msg_id,
                    });
                }
                let orphan_read_ids: Vec<u32> = next
                    .pending_reads
                    .iter()
                    .filter_map(|(&mid, req)| (req.object_id == object_id).then_some(mid))
                    .collect();
                for mid in orphan_read_ids {
                    next.pending_reads.remove(&mid);
                    effects.push(CachefilesDemandEffect::SendCreadErr {
                        msg_id: mid,
                        object_id,
                        anon_fd,
                    });
                }
                effects.push(CachefilesDemandEffect::CloseAnonFd { object_id, anon_fd });
            }
            CachefilesDemandEvent::ShutdownDaemon => {
                if state.phase == CachefilesDaemonPhase::Closed {
                    return Ok(StepOutcome {
                        state: next,
                        effects,
                    });
                }
                let reads = std::mem::take(&mut next.pending_reads);
                for (mid, req) in reads {
                    if let Some(obj) = state.objects.get(&req.object_id) {
                        effects.push(CachefilesDemandEffect::SendCreadErr {
                            msg_id: mid,
                            object_id: req.object_id,
                            anon_fd: obj.anon_fd(),
                        });
                    }
                }
                let objs = std::mem::take(&mut next.objects);
                for (object_id, obj) in objs {
                    if let CachefilesObjectState::Opening { open_msg_id, .. } = obj {
                        effects.push(CachefilesDemandEffect::SendCopenErr {
                            msg_id: open_msg_id,
                        });
                    }
                    effects.push(CachefilesDemandEffect::CloseAnonFd {
                        object_id,
                        anon_fd: obj.anon_fd(),
                    });
                }
                next.phase = CachefilesDaemonPhase::Closed;
                effects.push(CachefilesDemandEffect::CloseDevice);
            }
        }
        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.phase != CachefilesDaemonPhase::Bound {
            if !state.objects.is_empty() || !state.pending_reads.is_empty() {
                return Err("InactiveDaemonHasZeroObjectsOrReads");
            }
            return Ok(());
        }

        let mut seen_fds = BTreeSet::new();
        let mut seen_open_msgs = BTreeSet::new();
        for obj in state.objects.values() {
            if !seen_fds.insert(obj.anon_fd()) {
                return Err("UniqueAnonFdPerObject");
            }
            match *obj {
                CachefilesObjectState::Opening { open_msg_id, .. } => {
                    if !seen_open_msgs.insert(open_msg_id)
                        || state.pending_reads.contains_key(&open_msg_id)
                    {
                        return Err("UniqueInFlightMsgIds");
                    }
                }
                CachefilesObjectState::Open { size_bytes, .. } => {
                    if size_bytes == 0 {
                        return Err("OpenObjectPositiveSize");
                    }
                }
            }
        }

        for req in state.pending_reads.values() {
            let Some(CachefilesObjectState::Open { size_bytes, .. }) =
                state.objects.get(&req.object_id)
            else {
                return Err("PendingReadTargetsOpenObject");
            };
            let valid_bounds = req.len > 0
                && req
                    .offset
                    .checked_add(req.len)
                    .is_some_and(|end| end <= *size_bytes);
            if !valid_bounds {
                return Err("PendingReadWithinObjectBounds");
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    fn exhaustive_bfs_erofs_domain_lease_fsm() {
        let report = bfs_verify::<ErofsDomainLeaseFsm, _>(
            ErofsDomainLeaseState::idle(),
            |state| {
                let mut evs = vec![
                    ErofsDomainLeaseEvent::ReleaseLease,
                    ErofsDomainLeaseEvent::ForceUnmountAll,
                ];
                if state.active_sandboxes < 3 {
                    evs.push(ErofsDomainLeaseEvent::AcquireReuse);
                    evs.push(ErofsDomainLeaseEvent::AcquireCommitted);
                }
                evs
            },
            1_024,
        )
        .expect("ErofsDomainLeaseFsm invariants must hold across all reachable states");

        assert!(!report.truncated);
        assert!(report.states_explored >= 4);
        assert!(report.transitions_checked >= 12);

        // Negative anti-vacuity checks: corrupted states MUST fail check_invariants.
        assert_eq!(
            ErofsDomainLeaseFsm::check_invariants(&ErofsDomainLeaseState {
                active_sandboxes: 1,
                mounted: false,
                cas_pinned: true,
            }),
            Err("ActiveErofsMountPinnedAndMounted")
        );
        assert_eq!(
            ErofsDomainLeaseFsm::check_invariants(&ErofsDomainLeaseState {
                active_sandboxes: 0,
                mounted: true,
                cas_pinned: false,
            }),
            Err("IdleErofsMountUnmountedAndUnpinned")
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exhaustive_bfs_cachefiles_demand_fsm() {
        let report = bfs_verify::<CachefilesDemandFsm, _>(
            CachefilesDemandState::detached(),
            |state| {
                let mut evs = vec![
                    CachefilesDemandEvent::BindDaemon,
                    CachefilesDemandEvent::ShutdownDaemon,
                ];
                if state.phase == CachefilesDaemonPhase::Bound {
                    for object_id in 1..=2_u32 {
                        let anon_fd = 10 + object_id;
                        evs.push(CachefilesDemandEvent::KernelOpen {
                            msg_id: object_id,
                            object_id,
                            anon_fd,
                            known_backing: true,
                        });
                        evs.push(CachefilesDemandEvent::KernelOpen {
                            msg_id: 20 + object_id,
                            object_id,
                            anon_fd,
                            known_backing: false,
                        });
                        evs.push(CachefilesDemandEvent::CompleteOpen {
                            msg_id: object_id,
                            size_bytes: 8192,
                        });
                        evs.push(CachefilesDemandEvent::CompleteOpen {
                            msg_id: object_id,
                            size_bytes: 0,
                        });
                        evs.push(CachefilesDemandEvent::RejectOpen { msg_id: object_id });
                        evs.push(CachefilesDemandEvent::KernelClose { object_id });
                        // Valid & invalid read ranges.
                        let read_msg = 100 + object_id;
                        evs.push(CachefilesDemandEvent::KernelRead {
                            msg_id: read_msg,
                            object_id,
                            offset: 0,
                            len: 4096,
                        });
                        evs.push(CachefilesDemandEvent::KernelRead {
                            msg_id: 200 + object_id,
                            object_id,
                            offset: 4096,
                            len: 8192, // out of bounds -> must fail closed
                        });
                        evs.push(CachefilesDemandEvent::KernelRead {
                            msg_id: 210 + object_id,
                            object_id,
                            offset: u64::MAX,
                            len: 4096, // overflow -> must fail closed
                        });
                        evs.push(CachefilesDemandEvent::CompleteRead { msg_id: read_msg });
                        evs.push(CachefilesDemandEvent::FailRead { msg_id: read_msg });
                    }
                }
                evs
            },
            4_096,
        )
        .expect("CachefilesDemandFsm invariants must hold across all reachable states");

        assert!(report.states_explored >= 16);
        assert!(report.rejected_transitions > 0);

        // Negative anti-vacuity checks: invariant violations must be caught immediately.
        let mut leaked_closed = CachefilesDemandState::detached();
        leaked_closed.phase = CachefilesDaemonPhase::Closed;
        leaked_closed.objects.insert(
            1,
            CachefilesObjectState::Open {
                anon_fd: 11,
                size_bytes: 4096,
                hydrated_reads: 0,
            },
        );
        assert_eq!(
            CachefilesDemandFsm::check_invariants(&leaked_closed),
            Err("InactiveDaemonHasZeroObjectsOrReads")
        );

        let mut dup_fd = CachefilesDemandState::detached();
        dup_fd.phase = CachefilesDaemonPhase::Bound;
        dup_fd.objects.insert(
            1,
            CachefilesObjectState::Open {
                anon_fd: 11,
                size_bytes: 4096,
                hydrated_reads: 0,
            },
        );
        dup_fd.objects.insert(
            2,
            CachefilesObjectState::Open {
                anon_fd: 11,
                size_bytes: 4096,
                hydrated_reads: 0,
            },
        );
        assert_eq!(
            CachefilesDemandFsm::check_invariants(&dup_fd),
            Err("UniqueAnonFdPerObject")
        );

        let mut oob_read = CachefilesDemandState::detached();
        oob_read.phase = CachefilesDaemonPhase::Bound;
        oob_read.objects.insert(
            1,
            CachefilesObjectState::Open {
                anon_fd: 11,
                size_bytes: 4096,
                hydrated_reads: 0,
            },
        );
        oob_read.pending_reads.insert(
            5,
            CachefilesPendingRead {
                object_id: 1,
                offset: 4096,
                len: 4096,
            },
        );
        assert_eq!(
            CachefilesDemandFsm::check_invariants(&oob_read),
            Err("PendingReadWithinObjectBounds")
        );
    }

    #[test]
    fn rootfs_auto_promotion_strategies_obey_pareto_frontier() {
        // L2 gVisor: PrebuiltBundle > NativeSentryErofs > HostOverlayWithLazyVfs > HostOverlayOrCow
        assert_eq!(
            evaluate_gvisor_rootfs_strategy(
                GVisorBundleKind::Prebuilt,
                true,
                ErofsBackingAvailability::Available,
                HostOverlayPreference::LazyVfsOverlay,
            ),
            GVisorRootfsStrategy::PrebuiltBundle
        );
        assert_eq!(
            evaluate_gvisor_rootfs_strategy(
                GVisorBundleKind::Generated,
                true,
                ErofsBackingAvailability::Available,
                HostOverlayPreference::LazyVfsOverlay,
            ),
            GVisorRootfsStrategy::NativeSentryErofs
        );
        assert_eq!(
            evaluate_gvisor_rootfs_strategy(
                GVisorBundleKind::Generated,
                false,
                ErofsBackingAvailability::Available,
                HostOverlayPreference::LazyVfsOverlay,
            ),
            GVisorRootfsStrategy::HostOverlayWithLazyVfs
        );
        assert_eq!(
            evaluate_gvisor_rootfs_strategy(
                GVisorBundleKind::Generated,
                true,
                ErofsBackingAvailability::Unavailable,
                HostOverlayPreference::Disabled,
            ),
            GVisorRootfsStrategy::HostOverlayOrCow
        );

        // L1 crun: KernelErofsFscacheOverlay > HostOverlayWithLazyVfs > HostOverlayOrCow
        assert_eq!(
            evaluate_crun_rootfs_strategy(
                true,
                ErofsBackingAvailability::Available,
                HostOverlayPreference::LazyVfsOverlay,
            ),
            CrunRootfsStrategy::KernelErofsFscacheOverlay
        );
        assert_eq!(
            evaluate_crun_rootfs_strategy(
                false,
                ErofsBackingAvailability::Available,
                HostOverlayPreference::LazyVfsOverlay,
            ),
            CrunRootfsStrategy::HostOverlayWithLazyVfs
        );
        assert_eq!(
            evaluate_crun_rootfs_strategy(
                true,
                ErofsBackingAvailability::Unavailable,
                HostOverlayPreference::EagerOverlay,
            ),
            CrunRootfsStrategy::HostOverlayOrCow
        );
        assert_eq!(
            evaluate_crun_rootfs_strategy(
                true,
                ErofsBackingAvailability::Available,
                HostOverlayPreference::Disabled,
            ),
            CrunRootfsStrategy::HostOverlayOrCow
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn cachefiles_close_and_shutdown_drain_opening_and_pending_reads() {
        let s0 = CachefilesDemandState::detached();
        let s1 = CachefilesDemandFsm::step(&s0, &CachefilesDemandEvent::BindDaemon)
            .expect("bind")
            .state;
        // Unknown backing rejects immediately and closes anon_fd.
        let unk = CachefilesDemandFsm::step(
            &s1,
            &CachefilesDemandEvent::KernelOpen {
                msg_id: 9,
                object_id: 9,
                anon_fd: 99,
                known_backing: false,
            },
        )
        .expect("unknown backing rejected cleanly");
        assert_eq!(
            unk.effects,
            vec![
                CachefilesDemandEffect::SendCopenErr { msg_id: 9 },
                CachefilesDemandEffect::CloseAnonFd {
                    object_id: 9,
                    anon_fd: 99
                }
            ]
        );
        assert!(unk.state.objects.is_empty());

        // Open object 1, complete open, start read 101, then close object 1 mid-read.
        let s2 = CachefilesDemandFsm::step(
            &s1,
            &CachefilesDemandEvent::KernelOpen {
                msg_id: 1,
                object_id: 1,
                anon_fd: 11,
                known_backing: true,
            },
        )
        .expect("open")
        .state;
        let s3 = CachefilesDemandFsm::step(
            &s2,
            &CachefilesDemandEvent::CompleteOpen {
                msg_id: 1,
                size_bytes: 4096,
            },
        )
        .expect("copen")
        .state;
        let s4 = CachefilesDemandFsm::step(
            &s3,
            &CachefilesDemandEvent::KernelRead {
                msg_id: 101,
                object_id: 1,
                offset: 0,
                len: 4096,
            },
        )
        .expect("read")
        .state;
        let closed_obj =
            CachefilesDemandFsm::step(&s4, &CachefilesDemandEvent::KernelClose { object_id: 1 })
                .expect("close mid-read");
        assert_eq!(
            closed_obj.effects,
            vec![
                CachefilesDemandEffect::SendCreadErr {
                    msg_id: 101,
                    object_id: 1,
                    anon_fd: 11
                },
                CachefilesDemandEffect::CloseAnonFd {
                    object_id: 1,
                    anon_fd: 11
                }
            ]
        );
        assert!(closed_obj.state.objects.is_empty());
        assert!(closed_obj.state.pending_reads.is_empty());

        // Shutdown while one object is Opening and another is Open with a pending read.
        let s5 = CachefilesDemandFsm::step(
            &s4,
            &CachefilesDemandEvent::KernelOpen {
                msg_id: 2,
                object_id: 2,
                anon_fd: 12,
                known_backing: true,
            },
        )
        .expect("open 2")
        .state;
        let shut = CachefilesDemandFsm::step(&s5, &CachefilesDemandEvent::ShutdownDaemon)
            .expect("shutdown");
        assert_eq!(shut.state.phase, CachefilesDaemonPhase::Closed);
        assert!(shut.state.objects.is_empty());
        assert!(shut.state.pending_reads.is_empty());
        assert!(
            shut.effects
                .contains(&CachefilesDemandEffect::SendCreadErr {
                    msg_id: 101,
                    object_id: 1,
                    anon_fd: 11
                })
        );
        assert!(
            shut.effects
                .contains(&CachefilesDemandEffect::SendCopenErr { msg_id: 2 })
        );
        assert!(shut.effects.contains(&CachefilesDemandEffect::CloseAnonFd {
            object_id: 1,
            anon_fd: 11
        }));
        assert!(shut.effects.contains(&CachefilesDemandEffect::CloseAnonFd {
            object_id: 2,
            anon_fd: 12
        }));
        assert!(shut.effects.contains(&CachefilesDemandEffect::CloseDevice));
    }

    #[test]
    fn erofs_domain_lease_shared_reuse_and_duplicate_race_safety() {
        let s0 = ErofsDomainLeaseState::idle();
        let o1 = ErofsDomainLeaseFsm::step(&s0, &ErofsDomainLeaseEvent::AcquireCommitted)
            .expect("first mount");
        assert_eq!(
            o1.effects,
            vec![ErofsDomainLeaseEffect::RegisterSharedMount]
        );
        assert_eq!(o1.state.active_sandboxes, 1);

        // Concurrent second mount commits -> must NOT unpin live domain.
        let o2 = ErofsDomainLeaseFsm::step(&o1.state, &ErofsDomainLeaseEvent::AcquireCommitted)
            .expect("concurrent mount");
        assert_eq!(
            o2.effects,
            vec![ErofsDomainLeaseEffect::UnmountDuplicateKeepPins]
        );
        assert_eq!(o2.state.active_sandboxes, 2);

        // Fast-path third sandbox reuses shared mount.
        let o3 = ErofsDomainLeaseFsm::step(&o2.state, &ErofsDomainLeaseEvent::AcquireReuse)
            .expect("reuse");
        assert_eq!(o3.effects, vec![ErofsDomainLeaseEffect::ReuseSharedMount]);
        assert_eq!(o3.state.active_sandboxes, 3);

        // Releasing sandbox 1 & 2 keeps mount live!
        let r1 = ErofsDomainLeaseFsm::step(&o3.state, &ErofsDomainLeaseEvent::ReleaseLease)
            .expect("release 1");
        assert_eq!(r1.effects, Vec::new());
        assert!(r1.state.mounted);
        let r2 = ErofsDomainLeaseFsm::step(&r1.state, &ErofsDomainLeaseEvent::ReleaseLease)
            .expect("release 2");
        assert_eq!(r2.effects, Vec::new());
        assert!(r2.state.mounted);

        // Releasing final sandbox unmounts and unpins CAS!
        let r3 = ErofsDomainLeaseFsm::step(&r2.state, &ErofsDomainLeaseEvent::ReleaseLease)
            .expect("release 3");
        assert_eq!(
            r3.effects,
            vec![ErofsDomainLeaseEffect::UnmountSharedAndUnpinCas]
        );
        assert_eq!(r3.state, ErofsDomainLeaseState::idle());
    }
}
