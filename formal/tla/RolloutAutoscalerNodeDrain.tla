-------------------- MODULE RolloutAutoscalerNodeDrain --------------------
(*
 * TLA+ Formal Model 3: Progressive Rollouts, K8s OnDelete Sync, Node Drain & Autoscaler HA Lease
 *
 * Models the implicit state machines spanning:
 *   - crates/mabox-control/src/releases.rs    (promote_rollout, rollback_rollout, select_wave_drain_nodes)
 *   - crates/mabox-control/src/k8s_rollout.rs (plan_k8s_rollout_sync)
 *   - crates/mabox-control/src/autoscaler.rs  (reconcile, booting VM deadlock, Drained deletion)
 *   - crates/mabox-control/src/http_server.rs (graceful shutdown lease release wiping idle_since_ms)
 *   - crates/mabox-control/src/lib.rs         (node_capacities synthetic Drained, commit_autoscaler_state)
 *)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    OldNodes,       \* e.g. {"o1", "o2", "o3", "o4"} (4 nodes, 25% wave = 1 node)
    Replicas,       \* e.g. {"r1", "r2"}
    Buggy

ASSUME Buggy \in BOOLEAN

NodeStates     == {"Active", "Cordoned", "Draining", "Drained", "Retired", "Deleted"}
RolloutStatuses == {"Running", "Paused", "RollingBack", "RolledBack", "Succeeded"}

VARIABLES
    \* Node fleet state (4 v_old nodes in wave 1 @ 25%)
    nodeState,          \* [OldNodes -> NodeStates]
    nodeHasStopping,    \* [OldNodes -> BOOLEAN] (Stopping/UnbackedPaused/Dormant sandbox!)
    \* Rollout state
    rolloutStatus,
    rolloutVersion,     \* CAS revision (0 in buggy!)
    concurrentPromoteVer, \* 0 = none, else version snapshot held by in-flight promote
    \* Autoscaler HA lease state
    leaseHolder,        \* "NONE" | Replicas
    leaseEpoch,         \* 0..4
    leaseActive,        \* BOOLEAN (expires_at > now)
    replicaInFlight,    \* [Replicas -> BOOLEAN]
    replicaHeldEpoch,   \* [Replicas -> 0..4]
    idleTimersPresent,  \* BOOLEAN (persisted idle_since_ms non-empty)
    \* Broken booting VM state
    bootingVmStuck,     \* BOOLEAN
    bootingVmTicks,     \* 0..3
    pendingWork,        \* BOOLEAN
    bootingVmReaped,    \* BOOLEAN
    \* Violation witnesses
    deletedLiveSandbox,
    deletedOldAfterRollback,
    idleTimersWiped,
    dualAutoscalerWrite

vars == <<
    nodeState, nodeHasStopping,
    rolloutStatus, rolloutVersion, concurrentPromoteVer,
    leaseHolder, leaseEpoch, leaseActive, replicaInFlight, replicaHeldEpoch, idleTimersPresent,
    bootingVmStuck, bootingVmTicks, pendingWork, bootingVmReaped,
    deletedLiveSandbox, deletedOldAfterRollback, idleTimersWiped, dualAutoscalerWrite
>>

TypeOK ==
    /\ nodeState \in [OldNodes -> NodeStates]
    /\ nodeHasStopping \in [OldNodes -> BOOLEAN]
    /\ rolloutStatus \in RolloutStatuses
    /\ rolloutVersion \in 0..5
    /\ concurrentPromoteVer \in 0..5
    /\ leaseHolder \in Replicas \cup {"NONE"}
    /\ leaseEpoch \in 0..4
    /\ leaseActive \in BOOLEAN
    /\ replicaInFlight \in [Replicas -> BOOLEAN]
    /\ replicaHeldEpoch \in [Replicas -> 0..4]
    /\ idleTimersPresent \in BOOLEAN
    /\ bootingVmStuck \in BOOLEAN
    /\ bootingVmTicks \in 0..3
    /\ pendingWork \in BOOLEAN
    /\ bootingVmReaped \in BOOLEAN
    /\ deletedLiveSandbox \in BOOLEAN
    /\ deletedOldAfterRollback \in BOOLEAN
    /\ idleTimersWiped \in BOOLEAN
    /\ dualAutoscalerWrite \in BOOLEAN

Init ==
    /\ nodeState = [n \in OldNodes |-> "Active"]
    /\ nodeHasStopping = [n \in OldNodes |-> (n = "o1")]
    /\ rolloutStatus = "Running"
    /\ rolloutVersion = 1
    /\ concurrentPromoteVer = 0
    /\ leaseHolder = "NONE"
    /\ leaseEpoch = 0
    /\ leaseActive = FALSE
    /\ replicaInFlight = [r \in Replicas |-> FALSE]
    /\ replicaHeldEpoch = [r \in Replicas |-> 0]
    /\ idleTimersPresent = TRUE
    /\ bootingVmStuck = TRUE
    /\ bootingVmTicks = 0
    /\ pendingWork = TRUE
    /\ bootingVmReaped = FALSE
    /\ deletedLiveSandbox = FALSE
    /\ deletedOldAfterRollback = FALSE
    /\ idleTimersWiped = FALSE
    /\ dualAutoscalerWrite = FALSE

\* Helper: count of v_old nodes already Draining/Drained/Retired/Deleted
AlreadyDrainedOrDrainingCount ==
    Cardinality({n \in OldNodes : nodeState[n] \in {"Draining", "Drained", "Retired", "Deleted"}})

\* 1. Wave 1 (25% of 4 = 1 node) selection via select_wave_drain_nodes / plan_k8s_rollout_sync
SelectWave1Drain(n) ==
    /\ nodeState[n] \in {"Active", "Cordoned"}
    /\ IF Buggy
       THEN \* Buggy: (a) K8s sync ignores Paused/RolledBack! (b) computes 25% of REMAINING active nodes!
            TRUE
       ELSE \* Fixed: requires rolloutStatus = Running AND total draining/drained < target(1)
            /\ rolloutStatus = "Running"
            /\ AlreadyDrainedOrDrainingCount < 1
    /\ nodeState' = [nodeState EXCEPT ![n] = "Draining"]
    /\ UNCHANGED <<nodeHasStopping, rolloutStatus, rolloutVersion, concurrentPromoteVer,
                   leaseHolder, leaseEpoch, leaseActive, replicaInFlight, replicaHeldEpoch,
                   idleTimersPresent, bootingVmStuck, bootingVmTicks, pendingWork, bootingVmReaped,
                   deletedLiveSandbox, deletedOldAfterRollback, idleTimersWiped, dualAutoscalerWrite>>

\* 2. Draining node finishes active Running sandboxes -> transitions to Drained
NodeBecomesDrained(n) ==
    /\ nodeState[n] = "Draining"
    /\ IF Buggy
       THEN \* Buggy: ignores Stopping / Dormant / UnbackedPaused sandboxes!
            nodeState' = [nodeState EXCEPT ![n] = "Drained"]
       ELSE \* Fixed: only Drained when nodeHasStopping[n] = FALSE
            /\ ~nodeHasStopping[n]
            /\ nodeState' = [nodeState EXCEPT ![n] = "Drained"]
    /\ UNCHANGED <<nodeHasStopping, rolloutStatus, rolloutVersion, concurrentPromoteVer,
                   leaseHolder, leaseEpoch, leaseActive, replicaInFlight, replicaHeldEpoch,
                   idleTimersPresent, bootingVmStuck, bootingVmTicks, pendingWork, bootingVmReaped,
                   deletedLiveSandbox, deletedOldAfterRollback, idleTimersWiped, dualAutoscalerWrite>>

\* Stopping sandbox finishes cleanly
FinishStoppingSandbox(n) ==
    /\ nodeHasStopping[n] = TRUE
    /\ nodeHasStopping' = [nodeHasStopping EXCEPT ![n] = FALSE]
    /\ UNCHANGED <<nodeState, rolloutStatus, rolloutVersion, concurrentPromoteVer,
                   leaseHolder, leaseEpoch, leaseActive, replicaInFlight, replicaHeldEpoch,
                   idleTimersPresent, bootingVmStuck, bootingVmTicks, pendingWork, bootingVmReaped,
                   deletedLiveSandbox, deletedOldAfterRollback, idleTimersWiped, dualAutoscalerWrite>>

\* 3. Concurrent Promote begins (snapshots rollout version)
BeginPromote ==
    /\ rolloutStatus = "Running"
    /\ concurrentPromoteVer = 0
    /\ concurrentPromoteVer' = rolloutVersion
    /\ UNCHANGED <<nodeState, nodeHasStopping, rolloutStatus, rolloutVersion,
                   leaseHolder, leaseEpoch, leaseActive, replicaInFlight, replicaHeldEpoch,
                   idleTimersPresent, bootingVmStuck, bootingVmTicks, pendingWork, bootingVmReaped,
                   deletedLiveSandbox, deletedOldAfterRollback, idleTimersWiped, dualAutoscalerWrite>>

\* 4. Rollback executes (releases.rs:1031)
RollbackRollout ==
    /\ rolloutStatus \in {"Running", "Paused"}
    /\ rolloutVersion < 5
    /\ rolloutStatus' = "RolledBack"
    /\ rolloutVersion' = rolloutVersion + 1
    /\ nodeState' = [n \in OldNodes |->
        IF Buggy
        THEN \* Buggy: only uncordons Cordoned|Draining, STRANDING Drained v_old nodes!
             IF nodeState[n] \in {"Cordoned", "Draining"} THEN "Active" ELSE nodeState[n]
        ELSE \* Fixed: uncordons Cordoned|Draining|Drained v_old nodes back to Active!
             IF nodeState[n] \in {"Cordoned", "Draining", "Drained"} THEN "Active" ELSE nodeState[n]]
    /\ UNCHANGED <<nodeHasStopping, concurrentPromoteVer,
                   leaseHolder, leaseEpoch, leaseActive, replicaInFlight, replicaHeldEpoch,
                   idleTimersPresent, bootingVmStuck, bootingVmTicks, pendingWork, bootingVmReaped,
                   deletedLiveSandbox, deletedOldAfterRollback, idleTimersWiped, dualAutoscalerWrite>>

\* 5. Concurrent Promote finishes and writes rollout back
FinishPromote ==
    /\ concurrentPromoteVer > 0
    /\ rolloutVersion < 5
    /\ IF Buggy
       THEN \* Buggy: blind update_rollout overwrites RolledBack back to Succeeded!
            /\ rolloutStatus' = "Succeeded"
            /\ rolloutVersion' = rolloutVersion + 1
       ELSE \* Fixed: CAS requires rolloutVersion = concurrentPromoteVer /\ rolloutStatus = "Running"
            IF rolloutVersion = concurrentPromoteVer /\ rolloutStatus = "Running"
            THEN /\ rolloutStatus' = "Succeeded"
                 /\ rolloutVersion' = rolloutVersion + 1
            ELSE UNCHANGED <<rolloutStatus, rolloutVersion>>
    /\ concurrentPromoteVer' = 0
    /\ UNCHANGED <<nodeState, nodeHasStopping,
                   leaseHolder, leaseEpoch, leaseActive, replicaInFlight, replicaHeldEpoch,
                   idleTimersPresent, bootingVmStuck, bootingVmTicks, pendingWork, bootingVmReaped,
                   deletedLiveSandbox, deletedOldAfterRollback, idleTimersWiped, dualAutoscalerWrite>>

\* 6. Autoscaler / K8s deletes a Drained node
DeleteDrainedNode(n) ==
    /\ nodeState[n] = "Drained"
    /\ nodeState' = [nodeState EXCEPT ![n] = "Deleted"]
    /\ deletedLiveSandbox' = (deletedLiveSandbox \/ nodeHasStopping[n])
    /\ deletedOldAfterRollback' = (deletedOldAfterRollback \/ rolloutStatus = "RolledBack")
    /\ UNCHANGED <<nodeHasStopping, rolloutStatus, rolloutVersion, concurrentPromoteVer,
                   leaseHolder, leaseEpoch, leaseActive, replicaInFlight, replicaHeldEpoch,
                   idleTimersPresent, bootingVmStuck, bootingVmTicks, pendingWork, bootingVmReaped,
                   idleTimersWiped, dualAutoscalerWrite>>

\* 7. Autoscaler HA lease acquire / expire / commit / shutdown release
AcquireLease(r) ==
    /\ ~replicaInFlight[r]
    /\ (~leaseActive \/ leaseHolder = r)
    /\ leaseEpoch < 4
    /\ leaseHolder' = r
    /\ leaseEpoch' = leaseEpoch + 1
    /\ leaseActive' = TRUE
    /\ replicaInFlight' = [replicaInFlight EXCEPT ![r] = TRUE]
    /\ replicaHeldEpoch' = [replicaHeldEpoch EXCEPT ![r] = leaseEpoch + 1]
    /\ UNCHANGED <<nodeState, nodeHasStopping, rolloutStatus, rolloutVersion, concurrentPromoteVer,
                   idleTimersPresent, bootingVmStuck, bootingVmTicks, pendingWork, bootingVmReaped,
                   deletedLiveSandbox, deletedOldAfterRollback, idleTimersWiped, dualAutoscalerWrite>>

LeaseExpires ==
    /\ leaseActive = TRUE
    /\ leaseActive' = FALSE
    /\ UNCHANGED <<nodeState, nodeHasStopping, rolloutStatus, rolloutVersion, concurrentPromoteVer,
                   leaseHolder, leaseEpoch, replicaInFlight, replicaHeldEpoch, idleTimersPresent,
                   bootingVmStuck, bootingVmTicks, pendingWork, bootingVmReaped,
                   deletedLiveSandbox, deletedOldAfterRollback, idleTimersWiped, dualAutoscalerWrite>>

CommitAutoscaler(r) ==
    /\ replicaInFlight[r] = TRUE
    /\ replicaInFlight' = [replicaInFlight EXCEPT ![r] = FALSE]
    /\ IF Buggy
       THEN \* Buggy: checks only leaseHolder = r (no epoch / leaseActive check!) -> ABA!
            IF leaseHolder = r
            THEN /\ dualAutoscalerWrite' = (dualAutoscalerWrite \/ (~leaseActive \/ replicaHeldEpoch[r] /= leaseEpoch))
                 /\ leaseActive' = FALSE \* release_lease leaves leaseHolder = r!
                 /\ leaseHolder' = leaseHolder
            ELSE UNCHANGED <<dualAutoscalerWrite, leaseActive, leaseHolder>>
       ELSE \* Fixed: requires leaseActive /\ leaseHolder = r /\ replicaHeldEpoch[r] = leaseEpoch
            IF leaseActive /\ leaseHolder = r /\ replicaHeldEpoch[r] = leaseEpoch
            THEN /\ dualAutoscalerWrite' = dualAutoscalerWrite
                 /\ leaseActive' = FALSE
                 /\ leaseHolder' = "NONE" \* clears leaseHolder on release!
            ELSE UNCHANGED <<dualAutoscalerWrite, leaseActive, leaseHolder>>
    /\ UNCHANGED <<nodeState, nodeHasStopping, rolloutStatus, rolloutVersion, concurrentPromoteVer,
                   leaseEpoch, replicaHeldEpoch, idleTimersPresent, bootingVmStuck, bootingVmTicks,
                   pendingWork, bootingVmReaped, deletedLiveSandbox, deletedOldAfterRollback,
                   idleTimersWiped>>

\* Control server graceful shutdown releasing autoscaler lease
ControlShutdownReleaseLease(r) ==
    /\ leaseHolder = r
    /\ IF Buggy
       THEN \* Buggy: runs BEFORE in_flight == 0 AND passes empty BTreeMap wiping idle_since_ms!
            /\ idleTimersPresent' = FALSE
            /\ idleTimersWiped' = TRUE
            /\ leaseActive' = FALSE
            /\ leaseHolder' = leaseHolder
       ELSE \* Fixed: waits until ~replicaInFlight[r] AND preserves idle_since_ms while clearing leaseHolder
            /\ ~replicaInFlight[r]
            /\ leaseActive
            /\ idleTimersPresent' = idleTimersPresent
            /\ idleTimersWiped' = FALSE
            /\ leaseActive' = FALSE
            /\ leaseHolder' = "NONE"
    /\ UNCHANGED <<nodeState, nodeHasStopping, rolloutStatus, rolloutVersion, concurrentPromoteVer,
                   leaseEpoch, replicaInFlight, replicaHeldEpoch, bootingVmStuck, bootingVmTicks,
                   pendingWork, bootingVmReaped, deletedLiveSandbox, deletedOldAfterRollback,
                   dualAutoscalerWrite>>

\* 8. Broken booting VM timeout / reaping while pendingWork = TRUE
TickBootingVm ==
    /\ bootingVmStuck = TRUE
    /\ IF Buggy
       THEN \* Buggy: pending_count > 0 clears idle_since_ms every tick -> NEVER reaped!
            /\ bootingVmTicks' = bootingVmTicks
            /\ bootingVmStuck' = TRUE
            /\ bootingVmReaped' = FALSE
       ELSE \* Fixed: tracks boot_timeout independently of pendingWork and reaps stuck booting VM
            IF bootingVmTicks < 2
            THEN /\ bootingVmTicks' = bootingVmTicks + 1
                 /\ bootingVmStuck' = TRUE
                 /\ bootingVmReaped' = FALSE
            ELSE /\ bootingVmTicks' = 2
                 /\ bootingVmStuck' = FALSE
                 /\ bootingVmReaped' = TRUE
    /\ UNCHANGED <<nodeState, nodeHasStopping, rolloutStatus, rolloutVersion, concurrentPromoteVer,
                   leaseHolder, leaseEpoch, leaseActive, replicaInFlight, replicaHeldEpoch,
                   idleTimersPresent, pendingWork, deletedLiveSandbox, deletedOldAfterRollback,
                   idleTimersWiped, dualAutoscalerWrite>>

Stutter == UNCHANGED vars

Next ==
    \/ \E n \in OldNodes : SelectWave1Drain(n)
    \/ \E n \in OldNodes : NodeBecomesDrained(n)
    \/ \E n \in OldNodes : FinishStoppingSandbox(n)
    \/ BeginPromote
    \/ RollbackRollout
    \/ FinishPromote
    \/ \E n \in OldNodes : DeleteDrainedNode(n)
    \/ \E r \in Replicas : AcquireLease(r)
    \/ LeaseExpires
    \/ \E r \in Replicas : CommitAutoscaler(r)
    \/ \E r \in Replicas : ControlShutdownReleaseLease(r)
    \/ TickBootingVm
    \/ Stutter

Spec == Init /\ [][Next]_vars /\ WF_vars(TickBootingVm)

(* ======================= SAFETY & LIVENESS INVARIANTS ======================= *)

\* R1: Wave 1 (25% of 4 nodes) must NEVER drain more than 1 v_old node
WavePercentRespected ==
    AlreadyDrainedOrDrainingCount <= 1

\* R2: Rollback must never leave v_old nodes stranded in Drained to be deleted
NoPostRollbackOldNodeDeletion ==
    ~deletedOldAfterRollback

\* R3 (Temporal Safety): Once RolledBack, concurrent promote must NEVER overwrite it
NoRolledBackClobber ==
    [][rolloutStatus = "RolledBack" => rolloutStatus' = "RolledBack"]_vars

\* R4: Never delete a node that still hosts Stopping / Dormant / UnbackedPaused sandboxes
NoPrematureNodeDeletion ==
    ~deletedLiveSandbox

\* R5: Autoscaler HA lease prevents stale-holder ABA writes & shutdown never wipes idle timers
AutoscalerLeaseSafety ==
    /\ ~dualAutoscalerWrite
    /\ ~idleTimersWiped

\* R6 (Liveness): A stuck booting VM is eventually reaped even while pendingWork = TRUE
StuckBootingVmEventuallyReaped ==
    <>(bootingVmReaped)

=============================================================================
