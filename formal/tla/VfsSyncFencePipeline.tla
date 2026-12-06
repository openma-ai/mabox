------------------------ MODULE VfsSyncFencePipeline ------------------------
(*
 * TLA+ Formal Model 5: Host-Managed VFS Engine (WriteThrough, BarrierSync, Fencing & Cache)
 *
 * Models the implicit state machines spanning:
 *   - crates/mabox-vfs/src/engine.rs      (OpenHandle::Write, finalize_handle, WriteThrough MPU,
 *                                          BarrierSync flush, unlink/rename fencing, update_fence_token)
 *   - crates/mabox-vfs/src/manager.rs     (detach_mount flush-before-unmount)
 *   - crates/mabox-vfs/src/cache.rs       (TenantReadCache authorized_scopes prefix leak)
 *   - crates/mabox-vfs/src/s3_backend.rs  (complete_multipart/copy_object size_bytes=0 cache poison)
 *)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Buggy

ASSUME Buggy \in BOOLEAN

VARIABLES
    \* Open handle state (BarrierSync fsync -> write -> close bug)
    handleState,        \* "Closed" | "Open" | "Finalized"
    postFsyncLost,      \* BOOLEAN witness
    \* WriteThrough MPU race state
    mpuPartInFlight,    \* BOOLEAN (part 1 drained & uploading outside mutex)
    mpuCommittedTrunc,  \* BOOLEAN witness (single PUT committed while part 1 in flight)
    \* BarrierSync flush vs concurrent v2 write
    stagedVer,          \* 0 = none, 1 = v1, 2 = v2
    flushInFlightVer,   \* 0 = none, 1 = flushing v1
    v2SilentlyLost,     \* BOOLEAN witness
    \* Fencing & monotonic token state
    activeFence,        \* 1..3
    fencedOut,          \* BOOLEAN
    fencedRemoteMutated,\* BOOLEAN witness (unlink/rename/mid-flush while fenced)
    \* TenantReadCache prefix authorization
    authedPublicPrefix, \* BOOLEAN
    secretPrefixLeaked, \* BOOLEAN witness
    \* S3 MPU / copy_object metadata cache size
    cachedFileSizeZero  \* BOOLEAN witness (size_bytes=0 after non-empty MPU/rename)

vars == <<
    handleState, postFsyncLost,
    mpuPartInFlight, mpuCommittedTrunc,
    stagedVer, flushInFlightVer, v2SilentlyLost,
    activeFence, fencedOut, fencedRemoteMutated,
    authedPublicPrefix, secretPrefixLeaked,
    cachedFileSizeZero
>>

TypeOK ==
    /\ handleState \in {"Closed", "Open", "Finalized"}
    /\ postFsyncLost \in BOOLEAN
    /\ mpuPartInFlight \in BOOLEAN
    /\ mpuCommittedTrunc \in BOOLEAN
    /\ stagedVer \in 0..2
    /\ flushInFlightVer \in 0..2
    /\ v2SilentlyLost \in BOOLEAN
    /\ activeFence \in 1..3
    /\ fencedOut \in BOOLEAN
    /\ fencedRemoteMutated \in BOOLEAN
    /\ authedPublicPrefix \in BOOLEAN
    /\ secretPrefixLeaked \in BOOLEAN
    /\ cachedFileSizeZero \in BOOLEAN

Init ==
    /\ handleState = "Open"
    /\ postFsyncLost = FALSE
    /\ mpuPartInFlight = FALSE
    /\ mpuCommittedTrunc = FALSE
    /\ stagedVer = 1
    /\ flushInFlightVer = 0
    /\ v2SilentlyLost = FALSE
    /\ activeFence = 2
    /\ fencedOut = FALSE
    /\ fencedRemoteMutated = FALSE
    /\ authedPublicPrefix = TRUE
    /\ secretPrefixLeaked = FALSE
    /\ cachedFileSizeZero = FALSE

\* 1. FUSE_FSYNC / FUSE_FLUSH finalizes handle without removing it, followed by write() + close()
FsyncHandle ==
    /\ handleState = "Open"
    /\ handleState' = "Finalized"
    /\ UNCHANGED <<postFsyncLost, mpuPartInFlight, mpuCommittedTrunc, stagedVer, flushInFlightVer,
                   v2SilentlyLost, activeFence, fencedOut, fencedRemoteMutated,
                   authedPublicPrefix, secretPrefixLeaked, cachedFileSizeZero>>

WriteAfterFsync ==
    /\ handleState = "Finalized"
    /\ IF Buggy
       THEN \* Buggy: write() ignores finalized=true, writes to RAM/MPU, close() discards it!
            /\ postFsyncLost' = TRUE
            /\ handleState' = "Closed"
       ELSE \* Fixed: write() re-arms staging / returns explicit error instead of silent drop
            /\ postFsyncLost' = FALSE
            /\ handleState' = "Open"
    /\ UNCHANGED <<mpuPartInFlight, mpuCommittedTrunc, stagedVer, flushInFlightVer,
                   v2SilentlyLost, activeFence, fencedOut, fencedRemoteMutated,
                   authedPublicPrefix, secretPrefixLeaked, cachedFileSizeZero>>

\* 2. WriteThrough MPU part 1 begins uploading outside mutex, racing with close()
StartMpuPart1 ==
    /\ ~mpuPartInFlight
    /\ ~fencedOut
    /\ mpuPartInFlight' = TRUE
    /\ UNCHANGED <<handleState, postFsyncLost, mpuCommittedTrunc, stagedVer, flushInFlightVer,
                   v2SilentlyLost, activeFence, fencedOut, fencedRemoteMutated,
                   authedPublicPrefix, secretPrefixLeaked, cachedFileSizeZero>>

FinalizeDuringMpuPart1 ==
    /\ mpuPartInFlight = TRUE
    /\ IF Buggy
       THEN \* Buggy: sees writer.multipart == None -> commits truncated single PUT!
            /\ mpuCommittedTrunc' = TRUE
            /\ mpuPartInFlight' = FALSE
       ELSE \* Fixed: per-handle upload serialization waits for in-flight part before finalize
            /\ mpuCommittedTrunc' = FALSE
            /\ mpuPartInFlight' = FALSE
    /\ cachedFileSizeZero' = IF Buggy THEN TRUE ELSE FALSE \* Buggy S3 complete_multipart returns size=0!
    /\ UNCHANGED <<handleState, postFsyncLost, stagedVer, flushInFlightVer, v2SilentlyLost,
                   activeFence, fencedOut, fencedRemoteMutated, authedPublicPrefix,
                   secretPrefixLeaked>>

\* 3. BarrierSync flush(v1) races with concurrent v2 write on same path
StartBarrierFlush ==
    /\ stagedVer = 1
    /\ flushInFlightVer = 0
    /\ ~fencedOut
    /\ flushInFlightVer' = 1
    /\ UNCHANGED <<handleState, postFsyncLost, mpuPartInFlight, mpuCommittedTrunc, stagedVer,
                   v2SilentlyLost, activeFence, fencedOut, fencedRemoteMutated,
                   authedPublicPrefix, secretPrefixLeaked, cachedFileSizeZero>>

ConcurrentWriteV2 ==
    /\ stagedVer = 1
    /\ flushInFlightVer = 1
    /\ stagedVer' = 2
    /\ UNCHANGED <<handleState, postFsyncLost, mpuPartInFlight, mpuCommittedTrunc,
                   flushInFlightVer, v2SilentlyLost, activeFence, fencedOut, fencedRemoteMutated,
                   authedPublicPrefix, secretPrefixLeaked, cachedFileSizeZero>>

FinishBarrierFlush ==
    /\ flushInFlightVer = 1
    /\ flushInFlightVer' = 0
    /\ IF Buggy
       THEN \* Buggy: unconditionally removes staged[path] even if overwritten by v2!
            \* AND ignores fence_out that occurred mid-flush!
            /\ stagedVer' = 0
            /\ v2SilentlyLost' = (v2SilentlyLost \/ stagedVer = 2)
            /\ fencedRemoteMutated' = (fencedRemoteMutated \/ fencedOut)
       ELSE \* Fixed: checks fence_out before each remote op AND only removes staged if version matches!
            /\ stagedVer' = IF stagedVer = 1 /\ ~fencedOut THEN 0 ELSE stagedVer
            /\ v2SilentlyLost' = v2SilentlyLost
            /\ fencedRemoteMutated' = fencedRemoteMutated
    /\ UNCHANGED <<handleState, postFsyncLost, mpuPartInFlight, mpuCommittedTrunc,
                   activeFence, fencedOut, authedPublicPrefix, secretPrefixLeaked,
                   cachedFileSizeZero>>

\* 4. Fence out mount, stale fence downgrade, and unlink/rename while fenced
FenceOutMount ==
    /\ ~fencedOut
    /\ fencedOut' = TRUE
    /\ UNCHANGED <<handleState, postFsyncLost, mpuPartInFlight, mpuCommittedTrunc, stagedVer,
                   flushInFlightVer, v2SilentlyLost, activeFence, fencedRemoteMutated,
                   authedPublicPrefix, secretPrefixLeaked, cachedFileSizeZero>>

StaleUpdateFenceToken ==
    /\ fencedOut = TRUE
    /\ IF Buggy
       THEN \* Buggy: update_fence_token(1) downgrades activeFence (2->1) and clears fencedOut!
            /\ activeFence' = 1
            /\ fencedOut' = FALSE
       ELSE \* Fixed: rejects new_fence_token <= activeFence while fenced
            /\ activeFence' = activeFence
            /\ fencedOut' = fencedOut
    /\ UNCHANGED <<handleState, postFsyncLost, mpuPartInFlight, mpuCommittedTrunc, stagedVer,
                   flushInFlightVer, v2SilentlyLost, fencedRemoteMutated,
                   authedPublicPrefix, secretPrefixLeaked, cachedFileSizeZero>>

UnlinkOrRenameWhileFenced ==
    /\ fencedOut = TRUE
    /\ IF Buggy
       THEN \* Buggy: unlink/rename/mkdir/rmdir never check guard.fenced_out!
            fencedRemoteMutated' = TRUE
       ELSE \* Fixed: returns VfsError::StaleFence immediately
            fencedRemoteMutated' = fencedRemoteMutated
    /\ UNCHANGED <<handleState, postFsyncLost, mpuPartInFlight, mpuCommittedTrunc, stagedVer,
                   flushInFlightVer, v2SilentlyLost, activeFence, fencedOut,
                   authedPublicPrefix, secretPrefixLeaked, cachedFileSizeZero>>

\* 5. TenantReadCache read on bucket/secret/ after authorizing bucket/public/
ReadSecretPrefixCache ==
    /\ authedPublicPrefix = TRUE
    /\ IF Buggy
       THEN \* Buggy: authorized_scopes omits prefix & credential digest!
            secretPrefixLeaked' = TRUE
       ELSE \* Fixed: authorized_scopes includes normalized prefix + credential fingerprint
            secretPrefixLeaked' = FALSE
    /\ UNCHANGED <<handleState, postFsyncLost, mpuPartInFlight, mpuCommittedTrunc, stagedVer,
                   flushInFlightVer, v2SilentlyLost, activeFence, fencedOut, fencedRemoteMutated,
                   authedPublicPrefix, cachedFileSizeZero>>

Stutter == UNCHANGED vars

Next ==
    \/ FsyncHandle
    \/ WriteAfterFsync
    \/ StartMpuPart1
    \/ FinalizeDuringMpuPart1
    \/ StartBarrierFlush
    \/ ConcurrentWriteV2
    \/ FinishBarrierFlush
    \/ FenceOutMount
    \/ StaleUpdateFenceToken
    \/ UnlinkOrRenameWhileFenced
    \/ ReadSecretPrefixCache
    \/ Stutter

Spec == Init /\ [][Next]_vars

(* ======================= SAFETY INVARIANTS ======================= *)

V1_NoPostFsyncDataLoss == ~postFsyncLost
V2_NoMpuTruncation == ~mpuCommittedTrunc /\ ~cachedFileSizeZero
V3_NoBarrierFlushClobbersV2 == ~v2SilentlyLost
V4_FencedMountNeverMutatesRemote == ~fencedRemoteMutated
V5_FenceTokenMonotonic == activeFence >= 2
V6_NoCrossPrefixCacheLeak == ~secretPrefixLeaked

=============================================================================
