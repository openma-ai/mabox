---------------------- MODULE WorkspacePatchAndSync ----------------------
(*
 * TLA+ Formal Model 9: Workspace Patch Validator, Sync/Publish/Rollback & OCI Unpack Security
 *
 * Models the implicit state machines spanning:
 *   - crates/mabox-workspace/src/patch.rs   (in_hunk unified-header hide_paths bypass)
 *   - crates/mabox-workspace/src/engine.rs  (sync base_commit/guest_base_commit desync,
 *                                            staged rollback deleting host-delta.patch,
 *                                            merge verify-fail leaving dirty worktree)
 *   - crates/mabox-oci/src/unpack.rs        (absolute symlink & whiteout host escape)
 *   - crates/mabox-oci/src/registry.rs      (pinned @sha256 digest verification bypass)
 *)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Buggy

ASSUME Buggy \in BOOLEAN

VARIABLES
    \* Patch parser state machine
    inHunk,                 \* BOOLEAN
    hiddenFileBypassed,     \* BOOLEAN witness (unified ---/+++ writing .env after a hunk)
    \* Worktree sync / publish / rollback / merge state
    baseCommit,             \* 1..2
    guestBaseCommit,        \* 1..2
    hostDeltaPatchExists,   \* BOOLEAN
    worktreeMergeDirty,     \* BOOLEAN
    publishSelfConflict,    \* BOOLEAN witness
    \* OCI unpack & digest pinning
    ociHostEscaped,         \* BOOLEAN witness (symlink/whiteout write/delete outside dest_dir)
    ociWrongDigestAccepted  \* BOOLEAN witness (@sha256 mismatch accepted)

vars == <<
    inHunk, hiddenFileBypassed,
    baseCommit, guestBaseCommit, hostDeltaPatchExists, worktreeMergeDirty, publishSelfConflict,
    ociHostEscaped, ociWrongDigestAccepted
>>

TypeOK ==
    /\ inHunk \in BOOLEAN
    /\ hiddenFileBypassed \in BOOLEAN
    /\ baseCommit \in 1..2
    /\ guestBaseCommit \in 1..2
    /\ hostDeltaPatchExists \in BOOLEAN
    /\ worktreeMergeDirty \in BOOLEAN
    /\ publishSelfConflict \in BOOLEAN
    /\ ociHostEscaped \in BOOLEAN
    /\ ociWrongDigestAccepted \in BOOLEAN

Init ==
    /\ inHunk = FALSE
    /\ hiddenFileBypassed = FALSE
    /\ baseCommit = 1
    /\ guestBaseCommit = 1
    /\ hostDeltaPatchExists = TRUE
    /\ worktreeMergeDirty = FALSE
    /\ publishSelfConflict = FALSE
    /\ ociHostEscaped = FALSE
    /\ ociWrongDigestAccepted = FALSE

\* 1. validate_patch enters hunk, then sees unified header `--- /dev/null` / `+++ b/.env`
ParseHunkStart ==
    /\ ~inHunk
    /\ inHunk' = TRUE
    /\ UNCHANGED <<hiddenFileBypassed, baseCommit, guestBaseCommit, hostDeltaPatchExists,
                   worktreeMergeDirty, publishSelfConflict, ociHostEscaped, ociWrongDigestAccepted>>

ParseUnifiedHiddenHeaderAfterHunk ==
    /\ inHunk = TRUE
    /\ IF Buggy
       THEN \* Buggy: in_hunk stays TRUE until "diff --git " -> treats +++ b/.env as hunk insertion!
            /\ hiddenFileBypassed' = TRUE
            /\ inHunk' = TRUE
       ELSE \* Fixed: tracks hunk remaining line counts (old_rem/new_rem) so +++ b/.env exits hunk & rejects!
            /\ hiddenFileBypassed' = FALSE
            /\ inHunk' = FALSE
    /\ UNCHANGED <<baseCommit, guestBaseCommit, hostDeltaPatchExists, worktreeMergeDirty,
                   publishSelfConflict, ociHostEscaped, ociWrongDigestAccepted>>

\* 2. wt sync advances host base from C1 -> C2, then wt publish diffs against guest_base_commit
WorkspaceSyncToC2 ==
    /\ baseCommit = 1
    /\ baseCommit' = 2
    /\ guestBaseCommit' = IF Buggy THEN 1 ELSE 2 \* Buggy forgets to advance guest_base_commit!
    /\ UNCHANGED <<inHunk, hiddenFileBypassed, hostDeltaPatchExists, worktreeMergeDirty,
                   publishSelfConflict, ociHostEscaped, ociWrongDigestAccepted>>

WorkspacePublish ==
    /\ baseCommit = 2
    /\ publishSelfConflict' = (publishSelfConflict \/ (baseCommit /= guestBaseCommit))
    /\ UNCHANGED <<inHunk, hiddenFileBypassed, baseCommit, guestBaseCommit, hostDeltaPatchExists,
                   worktreeMergeDirty, ociHostEscaped, ociWrongDigestAccepted>>

\* 3. Staged LocalBlock rollback must NOT delete host-delta.patch
RollbackStagedWorktree ==
    /\ hostDeltaPatchExists = TRUE
    /\ hostDeltaPatchExists' = IF Buggy THEN FALSE ELSE TRUE \* Fixed stores host-delta outside stage_dir!
    /\ UNCHANGED <<inHunk, hiddenFileBypassed, baseCommit, guestBaseCommit, worktreeMergeDirty,
                   publishSelfConflict, ociHostEscaped, ociWrongDigestAccepted>>

\* 4. wt merge --verify fails test_cmd -> must restore clean pre-merge working tree
MergeVerifyFails ==
    /\ ~worktreeMergeDirty
    /\ worktreeMergeDirty' = IF Buggy THEN TRUE ELSE FALSE \* Fixed snapshots & resets on VerifyFailed!
    /\ UNCHANGED <<inHunk, hiddenFileBypassed, baseCommit, guestBaseCommit, hostDeltaPatchExists,
                   publishSelfConflict, ociHostEscaped, ociWrongDigestAccepted>>

\* 5. OCI unpack absolute symlink / whiteout escape & pinned digest swap
OciPullAndUnpackUntrusted ==
    /\ ~ociHostEscaped
    /\ ~ociWrongDigestAccepted
    /\ IF Buggy
       THEN /\ ociHostEscaped' = TRUE
            /\ ociWrongDigestAccepted' = TRUE
       ELSE /\ ociHostEscaped' = FALSE
            /\ ociWrongDigestAccepted' = FALSE
    /\ UNCHANGED <<inHunk, hiddenFileBypassed, baseCommit, guestBaseCommit, hostDeltaPatchExists,
                   worktreeMergeDirty, publishSelfConflict>>

Stutter == UNCHANGED vars

Next ==
    \/ ParseHunkStart
    \/ ParseUnifiedHiddenHeaderAfterHunk
    \/ WorkspaceSyncToC2
    \/ WorkspacePublish
    \/ RollbackStagedWorktree
    \/ MergeVerifyFails
    \/ OciPullAndUnpackUntrusted
    \/ Stutter

Spec == Init /\ [][Next]_vars

(* ======================= SAFETY INVARIANTS ======================= *)

W1_NoPatchHiddenPathBypass == ~hiddenFileBypassed
W2_SyncPublishConsistency  == ~publishSelfConflict /\ (baseCommit = guestBaseCommit)
W3_HostDeltaPreserved      == hostDeltaPatchExists
W4_FailedMergeRolledBack   == ~worktreeMergeDirty
W5_OciUnpackAndPinSafety   == ~ociHostEscaped /\ ~ociWrongDigestAccepted

=============================================================================
