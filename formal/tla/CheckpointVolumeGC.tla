------------------------ MODULE CheckpointVolumeGC ------------------------
(*
 * TLA+ Formal Model 2: Checkpoint Durability, GC Pinning, Upload Queue & Volumes
 *
 * Models the implicit state machines spanning:
 *   - crates/mabox-control/src/checkpoints.rs   (pin safety, golden_snapshots_by_compat)
 *   - crates/mabox-control/src/volumes.rs       (attach/detach/sync/delete)
 *   - crates/mabox-control/src/lib.rs / lsm_store.rs / normalized_postgres.rs
 *   - crates/mabox-storage/src/lib.rs           (gc, enforce_cache_capacity, upload_pinned_digests)
 *   - crates/mabox-storage/src/upload_queue.rs  (ManifestNotFound->Durable, eviction barrier bypass)
 *)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Buggy

ASSUME Buggy \in BOOLEAN

CpStatuses     == {"None", "Active", "Deleting", "Deleted"}
RemoteStates   == {"None", "LocalOnly", "Uploading", "Durable", "Failed"}
UploadStates   == {"None", "InFlight", "Durable", "Failed", "Evicted"}
VolStatuses    == {"Available", "Attached", "Deleting", "Deleted"}

VARIABLES
    \* Checkpoint metadata state
    cpStatus,
    cpRemote,
    cpEverDurable,
    pinnedByCompatTemplate, \* TemplateRecord.golden_snapshots_by_compat
    \* Local CAS & upload pins (2 checkpoints sharing blob B)
    localBlobExists,
    hasRemoteBackend,       \* FALSE for read-only PeerFallbackBackend
    uploadPinRefcount,      \* shared refcount for blob B (cp1 + cp2)
    cp2StillUploading,      \* unrelated concurrent checkpoint sharing blob B
    cp1WalPresent,
    \* Upload queue state for cp1
    uploadState,
    barrierReportedOk,
    \* Volume state
    volStatus,
    volDigestEpoch,         \* monotonic committed data epoch (0..2)
    volWriterEpoch,         \* active writer epoch
    staleSyncInFlight,      \* delayed VolumeSyncEvent from epoch 1
    \* Violation witnesses
    falseDurableCallback,
    unbackedBlobDeleted,
    digestRolledBack

vars == <<
    cpStatus, cpRemote, cpEverDurable, pinnedByCompatTemplate,
    localBlobExists, hasRemoteBackend, uploadPinRefcount, cp2StillUploading, cp1WalPresent,
    uploadState, barrierReportedOk,
    volStatus, volDigestEpoch, volWriterEpoch, staleSyncInFlight,
    falseDurableCallback, unbackedBlobDeleted, digestRolledBack
>>

TypeOK ==
    /\ cpStatus \in CpStatuses
    /\ cpRemote \in RemoteStates
    /\ cpEverDurable \in BOOLEAN
    /\ pinnedByCompatTemplate \in BOOLEAN
    /\ localBlobExists \in BOOLEAN
    /\ hasRemoteBackend \in BOOLEAN
    /\ uploadPinRefcount \in 0..3
    /\ cp2StillUploading \in BOOLEAN
    /\ cp1WalPresent \in BOOLEAN
    /\ uploadState \in UploadStates
    /\ barrierReportedOk \in BOOLEAN
    /\ volStatus \in VolStatuses
    /\ volDigestEpoch \in 0..2
    /\ volWriterEpoch \in 0..2
    /\ staleSyncInFlight \in BOOLEAN
    /\ falseDurableCallback \in BOOLEAN
    /\ unbackedBlobDeleted \in BOOLEAN
    /\ digestRolledBack \in BOOLEAN

Init ==
    /\ cpStatus = "Active"
    /\ cpRemote = "LocalOnly"
    /\ cpEverDurable = FALSE
    /\ pinnedByCompatTemplate = TRUE
    /\ localBlobExists = TRUE
    /\ hasRemoteBackend = FALSE
    /\ uploadPinRefcount = 2          \* cp1 + cp2 both pin shared blob B
    /\ cp2StillUploading = TRUE
    /\ cp1WalPresent = TRUE
    /\ uploadState = "InFlight"
    /\ barrierReportedOk = FALSE
    /\ volStatus = "Attached"
    /\ volDigestEpoch = 1
    /\ volWriterEpoch = 1
    /\ staleSyncInFlight = TRUE
    /\ falseDurableCallback = FALSE
    /\ unbackedBlobDeleted = FALSE
    /\ digestRolledBack = FALSE

\* 1. Remote upload transitions cp1 to Durable
UploadSucceeds ==
    /\ cpStatus = "Active"
    /\ uploadState = "InFlight"
    /\ cpRemote' = "Durable"
    /\ cpEverDurable' = TRUE
    /\ hasRemoteBackend' = TRUE
    /\ uploadState' = "Durable"
    /\ IF cp1WalPresent
       THEN /\ cp1WalPresent' = FALSE
            /\ uploadPinRefcount' = IF uploadPinRefcount > 0 THEN uploadPinRefcount - 1 ELSE 0
       ELSE UNCHANGED <<cp1WalPresent, uploadPinRefcount>>
    /\ UNCHANGED <<cpStatus, pinnedByCompatTemplate, localBlobExists, cp2StillUploading,
                   barrierReportedOk, volStatus, volDigestEpoch, volWriterEpoch, staleSyncInFlight,
                   falseDurableCallback, unbackedBlobDeleted, digestRolledBack>>

\* 2. Delayed durability Failed event arrives AFTER Durable
DelayedFailedDurabilityEvent ==
    /\ cpStatus = "Active"
    /\ cpEverDurable = TRUE
    /\ IF Buggy
       THEN \* Buggy: only checks Uploading|LocalOnly, lets Failed regress Durable!
            cpRemote' = "Failed"
       ELSE \* Fixed: Durable is strictly monotonic
            cpRemote' = cpRemote
    /\ UNCHANGED <<cpStatus, cpEverDurable, pinnedByCompatTemplate, localBlobExists,
                   hasRemoteBackend, uploadPinRefcount, cp2StillUploading, cp1WalPresent,
                   uploadState, barrierReportedOk, volStatus, volDigestEpoch, volWriterEpoch,
                   staleSyncInFlight, falseDurableCallback, unbackedBlobDeleted, digestRolledBack>>

\* 3. Request delete checkpoint (checks pin safety including golden_snapshots_by_compat)
RequestDeleteCheckpoint ==
    /\ cpStatus = "Active"
    /\ IF Buggy
       THEN \* Buggy: ignores TemplateRecord.golden_snapshots_by_compat!
            cpStatus' = "Deleting"
       ELSE /\ ~pinnedByCompatTemplate
            /\ cpStatus' = "Deleting"
    /\ UNCHANGED <<cpRemote, cpEverDurable, pinnedByCompatTemplate, localBlobExists,
                   hasRemoteBackend, uploadPinRefcount, cp2StillUploading, cp1WalPresent,
                   uploadState, barrierReportedOk, volStatus, volDigestEpoch, volWriterEpoch,
                   staleSyncInFlight, falseDurableCallback, unbackedBlobDeleted, digestRolledBack>>

\* Unpin template compat snapshot legitimately
UnpinCompatTemplate ==
    /\ pinnedByCompatTemplate = TRUE
    /\ pinnedByCompatTemplate' = FALSE
    /\ UNCHANGED <<cpStatus, cpRemote, cpEverDurable, localBlobExists, hasRemoteBackend,
                   uploadPinRefcount, cp2StillUploading, cp1WalPresent, uploadState,
                   barrierReportedOk, volStatus, volDigestEpoch, volWriterEpoch, staleSyncInFlight,
                   falseDurableCallback, unbackedBlobDeleted, digestRolledBack>>

\* 4. Worker reports checkpoint deleted=true (must require status == Deleting!)
ApplyCheckpointDeleteEvent ==
    /\ cpStatus \in {"Active", "Deleting"}
    /\ IF Buggy
       THEN \* Buggy: deletes Active checkpoint without checking status == Deleting!
            /\ cpStatus' = "Deleted"
            /\ IF cp1WalPresent
               THEN /\ cp1WalPresent' = FALSE
                    /\ uploadPinRefcount' = IF uploadPinRefcount > 0 THEN uploadPinRefcount - 1 ELSE 0
               ELSE UNCHANGED <<cp1WalPresent, uploadPinRefcount>>
       ELSE /\ cpStatus = "Deleting"
            /\ cpStatus' = "Deleted"
            /\ IF cp1WalPresent
               THEN /\ cp1WalPresent' = FALSE
                    /\ uploadPinRefcount' = IF uploadPinRefcount > 0 THEN uploadPinRefcount - 1 ELSE 0
               ELSE UNCHANGED <<cp1WalPresent, uploadPinRefcount>>
    /\ UNCHANGED <<cpRemote, cpEverDurable, pinnedByCompatTemplate, localBlobExists,
                   hasRemoteBackend, cp2StillUploading, uploadState, barrierReportedOk,
                   volStatus, volDigestEpoch, volWriterEpoch, staleSyncInFlight,
                   falseDurableCallback, unbackedBlobDeleted, digestRolledBack>>

\* 5. Upload worker encounters ManifestNotFound after cp1 was deleted
UploadHitsManifestNotFound ==
    /\ cpStatus = "Deleted"
    /\ uploadState = "InFlight"
    /\ IF Buggy
       THEN \* Buggy: double-unpins shared blob B AND reports Durable!
            /\ uploadPinRefcount' = IF uploadPinRefcount > 0 THEN uploadPinRefcount - 1 ELSE 0
            /\ uploadState' = "Durable"
            /\ falseDurableCallback' = TRUE
       ELSE \* Fixed: only unpins if WAL was still held; reports Failed/Cancelled, never Durable
            /\ uploadPinRefcount' = IF cp1WalPresent /\ uploadPinRefcount > 0
                                    THEN uploadPinRefcount - 1 ELSE uploadPinRefcount
            /\ uploadState' = "Failed"
            /\ falseDurableCallback' = FALSE
    /\ cp1WalPresent' = FALSE
    /\ UNCHANGED <<cpStatus, cpRemote, cpEverDurable, pinnedByCompatTemplate, localBlobExists,
                   hasRemoteBackend, cp2StillUploading, barrierReportedOk, volStatus,
                   volDigestEpoch, volWriterEpoch, staleSyncInFlight, unbackedBlobDeleted,
                   digestRolledBack>>

\* 6. Upload fails and is later evicted from bounded MAX_TRACKED_OUTCOMES ring
UploadFailsAndEvicts ==
    /\ uploadState = "InFlight"
    /\ cpStatus = "Active"
    /\ uploadState' = "Evicted"
    /\ UNCHANGED <<cpStatus, cpRemote, cpEverDurable, pinnedByCompatTemplate, localBlobExists,
                   hasRemoteBackend, uploadPinRefcount, cp2StillUploading, cp1WalPresent,
                   barrierReportedOk, volStatus, volDigestEpoch, volWriterEpoch, staleSyncInFlight,
                   falseDurableCallback, unbackedBlobDeleted, digestRolledBack>>

WaitForCheckpointBarrier ==
    /\ uploadState = "Evicted"
    /\ ~barrierReportedOk
    /\ IF Buggy
       THEN \* Buggy: missing from active & completed => returns Ok(())!
            barrierReportedOk' = TRUE
       ELSE \* Fixed: verifies remote/manifest durability instead of assuming Ok!
            barrierReportedOk' = (cpRemote = "Durable")
    /\ UNCHANGED <<cpStatus, cpRemote, cpEverDurable, pinnedByCompatTemplate, localBlobExists,
                   hasRemoteBackend, uploadPinRefcount, cp2StillUploading, cp1WalPresent,
                   uploadState, volStatus, volDigestEpoch, volWriterEpoch, staleSyncInFlight,
                   falseDurableCallback, unbackedBlobDeleted, digestRolledBack>>

\* 7. Warm cache capacity eviction (enforce_cache_capacity)
WarmCacheEvict ==
    /\ localBlobExists = TRUE
    /\ cpStatus = "Active"
    /\ IF Buggy
       THEN \* Buggy: checks self.remote.is_some() (not has_remote()) and ignores local-only manifests!
            /\ localBlobExists' = FALSE
            /\ unbackedBlobDeleted' = (unbackedBlobDeleted \/ (~hasRemoteBackend \/ cpRemote /= "Durable"))
       ELSE \* Fixed: only evicts local CAS blob if remote writes enabled AND durable AND not upload-pinned
            /\ hasRemoteBackend
            /\ cpRemote = "Durable"
            /\ uploadPinRefcount = 0
            /\ localBlobExists' = FALSE
            /\ unbackedBlobDeleted' = unbackedBlobDeleted
    /\ UNCHANGED <<cpStatus, cpRemote, cpEverDurable, pinnedByCompatTemplate, hasRemoteBackend,
                   uploadPinRefcount, cp2StillUploading, cp1WalPresent, uploadState,
                   barrierReportedOk, volStatus, volDigestEpoch, volWriterEpoch, staleSyncInFlight,
                   falseDurableCallback, digestRolledBack>>

\* 8. Volume advances to writer epoch 2, then stale sync from epoch 1 arrives
VolumeAdvanceToEpoch2 ==
    /\ volStatus = "Attached"
    /\ volDigestEpoch = 1
    /\ volDigestEpoch' = 2
    /\ volWriterEpoch' = 2
    /\ UNCHANGED <<cpStatus, cpRemote, cpEverDurable, pinnedByCompatTemplate, localBlobExists,
                   hasRemoteBackend, uploadPinRefcount, cp2StillUploading, cp1WalPresent,
                   uploadState, barrierReportedOk, volStatus, staleSyncInFlight,
                   falseDurableCallback, unbackedBlobDeleted, digestRolledBack>>

ApplyStaleVolumeSync ==
    /\ staleSyncInFlight = TRUE
    /\ volStatus \in {"Available", "Attached"}
    /\ staleSyncInFlight' = FALSE
    /\ IF Buggy
       THEN \* Buggy: blindly overwrites storage_digest with older epoch 1!
            /\ volDigestEpoch' = 1
            /\ digestRolledBack' = (digestRolledBack \/ volDigestEpoch > 1)
       ELSE \* Fixed: rejects sync whose epoch/timestamp < current committed epoch
            /\ volDigestEpoch' = volDigestEpoch
            /\ digestRolledBack' = digestRolledBack
    /\ UNCHANGED <<cpStatus, cpRemote, cpEverDurable, pinnedByCompatTemplate, localBlobExists,
                   hasRemoteBackend, uploadPinRefcount, cp2StillUploading, cp1WalPresent,
                   uploadState, barrierReportedOk, volStatus, volWriterEpoch,
                   falseDurableCallback, unbackedBlobDeleted>>

\* 9. Worker sends volume deleted=true while still Attached
ApplyVolumeDeleteEvent ==
    /\ volStatus \in {"Available", "Attached", "Deleting"}
    /\ IF Buggy
       THEN \* Buggy: deletes Attached/Available volume without status == Deleting!
            volStatus' = "Deleted"
       ELSE /\ volStatus = "Deleting"
            /\ volStatus' = "Deleted"
    /\ UNCHANGED <<cpStatus, cpRemote, cpEverDurable, pinnedByCompatTemplate, localBlobExists,
                   hasRemoteBackend, uploadPinRefcount, cp2StillUploading, cp1WalPresent,
                   uploadState, barrierReportedOk, volDigestEpoch, volWriterEpoch, staleSyncInFlight,
                   falseDurableCallback, unbackedBlobDeleted, digestRolledBack>>

Stutter == UNCHANGED vars

Next ==
    \/ UploadSucceeds
    \/ DelayedFailedDurabilityEvent
    \/ UnpinCompatTemplate
    \/ RequestDeleteCheckpoint
    \/ ApplyCheckpointDeleteEvent
    \/ UploadHitsManifestNotFound
    \/ UploadFailsAndEvicts
    \/ WaitForCheckpointBarrier
    \/ WarmCacheEvict
    \/ VolumeAdvanceToEpoch2
    \/ ApplyStaleVolumeSync
    \/ ApplyVolumeDeleteEvent
    \/ Stutter

Spec == Init /\ [][Next]_vars

(* ======================= SAFETY INVARIANTS ======================= *)

\* C1: No checkpoint pinned by a multi-compat Golden Snapshot may enter Deleting/Deleted
NoPinnedCompatSnapshotDeleted ==
    pinnedByCompatTemplate => cpStatus = "Active"

\* C2: Confirmed Durable checkpoint never regresses to Uploading/LocalOnly/Failed
DurableIsMonotonic ==
    cpEverDurable => cpRemote = "Durable"

\* C3: Shared upload pin refcount stays >= 1 while unrelated cp2 is still uploading
NoDoubleUnpinOfActiveUpload ==
    cp2StillUploading => uploadPinRefcount >= 1

\* C4: ManifestNotFound never triggers Durable callback; barrier never reports Ok on non-Durable cp
UploadBarrierIntegrity ==
    /\ ~falseDurableCallback
    /\ (barrierReportedOk => cpRemote = "Durable")

\* C5: Warm cache capacity eviction never deletes an unbacked local-only CAS blob
NoUnbackedBlobEviction ==
    ~unbackedBlobDeleted

\* C6: Stale volume sync never rolls back newer committed storage_digest,
\*     and live Attached/Available volumes are never deleted by stray events
VolumeIntegrity ==
    /\ ~digestRolledBack
    /\ (volStatus = "Deleted" => FALSE) \* in this trace vol never entered Deleting legitimately

=============================================================================
