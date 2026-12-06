-------------------- MODULE StorageLsmIdemTransaction --------------------
(*
 * TLA+ Formal Model 10: Control Persistence (LsmStore IdemSlot Livelock, Group-Commit
 *                       Memory/Disk Split-Brain, Non-Atomic PG Fork & UNLOGGED Nodes)
 *
 * Models the implicit state machines spanning:
 *   - crates/mabox-control/src/lsm_store.rs          (IdemSlot spin-loop livelock on early ?,
 *                                                     missing rollback on group-commit failure)
 *   - crates/mabox-control/src/sqlite_store.rs       (group-commit batch rollback divergence)
 *   - crates/mabox-control/src/normalized_ops.rs     (non-atomic 3-step fork secret leak & retry)
 *   - crates/mabox-control/src/normalized_postgres.rs(UNLOGGED mabox_nodes wiped on DB crash,
 *                                                     create_api_key order_seq column crash)
 *)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Buggy

ASSUME Buggy \in BOOLEAN

VARIABLES
    \* LsmStore IdemSlot state
    idemSlot,           \* "None" | "Pending" | "Committed" | "Aborted"
    idemWaiterBlocked,  \* BOOLEAN
    \* LsmStore memory vs durable disk consistency
    memVal,             \* 0..1
    diskVal,            \* 0..1
    commitFailed,       \* BOOLEAN
    \* PG 3-step op_fork_from_checkpoint_with_options
    forkChildInDb,      \* "None" | "ParentSecrets" | "ChildSecrets"
    forkIdemCommitted,  \* BOOLEAN
    forkRetryReturnedOkWithParentSecrets, \* BOOLEAN witness
    \* PG mabox_nodes durability across DB crash
    nodeLifecycle,      \* "Retired" | "Active"
    dbCrashed           \* BOOLEAN

vars == <<
    idemSlot, idemWaiterBlocked,
    memVal, diskVal, commitFailed,
    forkChildInDb, forkIdemCommitted, forkRetryReturnedOkWithParentSecrets,
    nodeLifecycle, dbCrashed
>>

TypeOK ==
    /\ idemSlot \in {"None", "Pending", "Committed", "Aborted"}
    /\ idemWaiterBlocked \in BOOLEAN
    /\ memVal \in 0..1
    /\ diskVal \in 0..1
    /\ commitFailed \in BOOLEAN
    /\ forkChildInDb \in {"None", "ParentSecrets", "ChildSecrets"}
    /\ forkIdemCommitted \in BOOLEAN
    /\ forkRetryReturnedOkWithParentSecrets \in BOOLEAN
    /\ nodeLifecycle \in {"Retired", "Active"}
    /\ dbCrashed \in BOOLEAN

Init ==
    /\ idemSlot = "None"
    /\ idemWaiterBlocked = FALSE
    /\ memVal = 0
    /\ diskVal = 0
    /\ commitFailed = FALSE
    /\ forkChildInDb = "None"
    /\ forkIdemCommitted = FALSE
    /\ forkRetryReturnedOkWithParentSecrets = FALSE
    /\ nodeLifecycle = "Retired"
    /\ dbCrashed = FALSE

\* 1. LsmStore IdemSlot acquired, early `?` error returned (e.g. to_public() error)
IdemAcquire ==
    /\ idemSlot = "None"
    /\ idemSlot' = "Pending"
    /\ idemWaiterBlocked' = TRUE
    /\ UNCHANGED <<memVal, diskVal, commitFailed, forkChildInDb, forkIdemCommitted,
                   forkRetryReturnedOkWithParentSecrets, nodeLifecycle, dbCrashed>>

IdemEarlyReturnErr ==
    /\ idemSlot = "Pending"
    /\ IF Buggy
       THEN \* Buggy: skips abort_idem() on early ? -> slot stuck Pending; waiters livelock forever!
            /\ idemSlot' = "Pending"
            /\ idemWaiterBlocked' = TRUE
       ELSE \* Fixed: RAII Drop guard automatically calls abort_idem() on any early return!
            /\ idemSlot' = "Aborted"
            /\ idemWaiterBlocked' = FALSE
    /\ UNCHANGED <<memVal, diskVal, commitFailed, forkChildInDb, forkIdemCommitted,
                   forkRetryReturnedOkWithParentSecrets, nodeLifecycle, dbCrashed>>

\* 2. LsmStore mutates papaya in-memory map, then SQLite group-commit rolls back!
GroupCommitFails ==
    /\ ~commitFailed
    /\ commitFailed' = TRUE
    /\ IF Buggy
       THEN \* Buggy: leaves memVal = 1 while disk rolled back to diskVal = 0!
            /\ memVal' = 1
            /\ diskVal' = 0
       ELSE \* Fixed: rolls back memVal (or commits disk before publishing under key lock)
            /\ memVal' = 0
            /\ diskVal' = 0
    /\ UNCHANGED <<idemSlot, idemWaiterBlocked, forkChildInDb, forkIdemCommitted,
                   forkRetryReturnedOkWithParentSecrets, nodeLifecycle, dbCrashed>>

\* 3. PG op_fork_from_checkpoint_with_options: step 1 commits, crash before step 2, client retries
ForkStep1 ==
    /\ forkChildInDb = "None"
    /\ IF Buggy
       THEN \* Buggy: step 1 commits child with ParentSecrets + commits idem key!
            /\ forkChildInDb' = "ParentSecrets"
            /\ forkIdemCommitted' = TRUE
       ELSE \* Fixed: single atomic SQL transaction writes ChildSecrets + idem key together!
            /\ forkChildInDb' = "ChildSecrets"
            /\ forkIdemCommitted' = TRUE
    /\ UNCHANGED <<idemSlot, idemWaiterBlocked, memVal, diskVal, commitFailed,
                   forkRetryReturnedOkWithParentSecrets, nodeLifecycle, dbCrashed>>

ForkClientRetries ==
    /\ forkIdemCommitted = TRUE
    /\ ~forkRetryReturnedOkWithParentSecrets
    /\ forkRetryReturnedOkWithParentSecrets' = (forkChildInDb = "ParentSecrets")
    /\ UNCHANGED <<idemSlot, idemWaiterBlocked, memVal, diskVal, commitFailed,
                   forkChildInDb, forkIdemCommitted, nodeLifecycle, dbCrashed>>

\* 4. PostgreSQL crash/restart (mabox_nodes UNLOGGED vs LOGGED)
PostgresCrashAndRestart ==
    /\ ~dbCrashed
    /\ dbCrashed' = TRUE
    /\ nodeLifecycle' = IF Buggy THEN "Active" ELSE "Retired" \* Buggy UNLOGGED table wiped!
    /\ UNCHANGED <<idemSlot, idemWaiterBlocked, memVal, diskVal, commitFailed,
                   forkChildInDb, forkIdemCommitted, forkRetryReturnedOkWithParentSecrets>>

Stutter == UNCHANGED vars

Next ==
    \/ IdemAcquire
    \/ IdemEarlyReturnErr
    \/ GroupCommitFails
    \/ ForkStep1
    \/ ForkClientRetries
    \/ PostgresCrashAndRestart
    \/ Stutter

Spec == Init /\ [][Next]_vars /\ WF_vars(IdemEarlyReturnErr)

(* ======================= SAFETY & LIVENESS INVARIANTS ======================= *)

\* L1 (Liveness): Every Pending IdemSlot eventually settles so waiters never spin-livelock
NoIdemSlotLivelock ==
    [](idemSlot = "Pending" => <>(idemSlot \in {"Committed", "Aborted"} /\ ~idemWaiterBlocked))

\* L2: Memory and durable disk never diverge after a failed group commit
MemoryDiskConsistency ==
    memVal = diskVal

\* L3: Forked child is never observable with parent secrets (nor confirmed on retry)
AtomicForkSecretIsolation ==
    /\ forkChildInDb /= "ParentSecrets"
    /\ ~forkRetryReturnedOkWithParentSecrets

\* L4: Retired/Cordoned node lifecycle survives PostgreSQL crash/restart
NodeLifecycleDurable ==
    nodeLifecycle = "Retired"

=============================================================================
