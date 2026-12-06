------------------------ MODULE SandboxLifecycleFencing ------------------------
(*
 * TLA+ Formal Model 1: Mabox Sandbox Lifecycle, Fencing, Volumes & Dormant Wake
 *
 * Models the cross-component implicit state machine spanning:
 *   - crates/mabox-core/src/lib.rs        (SandboxState::can_transition_to)
 *   - crates/mabox-control/src/lib.rs     (assign_node, request_node_command,
 *                                          apply_node_event_at, apply_node_exec_result,
 *                                          apply_emergency_checkpoint, fork, expire)
 *   - crates/mabox-control/src/normalized_ops.rs (PostgreSQL Paused->Dormant gap)
 *   - crates/mabox-node/src/lib.rs        (LoopbackNode::fences, NodeAgent,
 *                                          FirecrackerRuntime evicted_paused)
 *   - crates/mabox-node/src/worker.rs     (active_fences lock-drop race, Dormant wake)
 *
 * Run fixed verification:
 *   tlc2.TLC -config SandboxLifecycleFencing.cfg SandboxLifecycleFencing.tla
 * Reproduce pre-fix counterexamples:
 *   tlc2.TLC -config bugs/SandboxLifecycleFencing_Buggy.cfg SandboxLifecycleFencing.tla
 *)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Nodes,          \* e.g. {"n1", "n2"}
    MaxGen,         \* e.g. 3
    Buggy           \* FALSE = fixed system, TRUE = pre-fix codebase behavior

ASSUME Buggy \in BOOLEAN
ASSUME MaxGen \in Nat /\ MaxGen >= 2

ObservedStates == {"Creating", "Dormant", "Running", "Paused", "Stopping", "Stopped", "Failed"}
DesiredStates  == {"Running", "Paused", "Stopped"}
ExecPhases     == {"None", "Running", "Succeeded", "Failed"}

\* Canonical valid transitions aligned with mabox-core SandboxState::can_transition_to
\* plus direct terminal Destroy completion (Running/Paused/Dormant/Failed -> Stopped)
CanTransition(from, to) ==
    \/ from = to
    \/ (from = "Creating" /\ to \in {"Dormant", "Running", "Stopping", "Stopped", "Failed"})
    \/ (from \in {"Dormant", "Paused"} /\ to \in {"Running", "Stopping", "Stopped", "Failed"})
    \/ (from = "Running" /\ to \in {"Dormant", "Paused", "Stopping", "Stopped", "Failed"})
    \/ (from = "Stopping" /\ to \in {"Stopped", "Failed"})
    \/ (from = "Failed" /\ to \in {"Stopping", "Stopped"})

VARIABLES
    \* Control-plane state for a single logical sandbox
    desired,
    observed,
    gen,
    fence,
    assignedNode,       \* "NONE" or element of Nodes
    inFlightLifecycle,  \* "NONE" | "Start" | "Pause" | "Destroy"
    inFlightFence,      \* fence token of inFlightLifecycle
    \* Exec operation state
    execPhase,
    execGen,
    execFence,
    \* Durable RW volume attachment state ("NONE" | "sb1" | "both_parent_and_child")
    volOwner,
    \* Worker-side per-node state (hidden implicit state!)
    nodeVmAlive,        \* [Nodes -> BOOLEAN]
    nodeVmGen,          \* [Nodes -> 0..MaxGen]
    nodeFenceMap,       \* [Nodes -> 0..MaxGen] (0 = absent/erased)
    workerActiveFence,  \* [Nodes -> 0..MaxGen] (0 = absent)
    evictedGhost,       \* [Nodes -> BOOLEAN] (evicted_paused ghost entry)
    \* Dormant upper layer writes (ADR-014)
    dormantDirty,       \* BOOLEAN: unwritten user files in dormant_upper/
    dormantDataLost,    \* BOOLEAN: witness flag if dormant_upper cleared without flush
    \* Network delayed messages
    pendingEvents,      \* subset of [node: Nodes, kind: {"PauseOk","DestroyOk"}, g: 1..MaxGen, f: 1..MaxGen]
    pendingExecResults, \* subset of [g: 1..MaxGen, f: 1..MaxGen]
    \* Transition violation witness
    illegalTransition

vars == <<
    desired, observed, gen, fence, assignedNode,
    inFlightLifecycle, inFlightFence,
    execPhase, execGen, execFence,
    volOwner,
    nodeVmAlive, nodeVmGen, nodeFenceMap, workerActiveFence, evictedGhost,
    dormantDirty, dormantDataLost,
    pendingEvents, pendingExecResults,
    illegalTransition
>>

MaxFence == 2 * MaxGen

TypeOK ==
    /\ desired \in DesiredStates
    /\ observed \in ObservedStates
    /\ gen \in 0..MaxGen
    /\ fence \in 0..MaxFence
    /\ assignedNode \in Nodes \cup {"NONE"}
    /\ inFlightLifecycle \in {"NONE", "Start", "Pause", "Destroy"}
    /\ inFlightFence \in 0..MaxFence
    /\ execPhase \in ExecPhases
    /\ execGen \in 0..MaxGen
    /\ execFence \in 0..MaxFence
    /\ volOwner \in {"NONE", "sb1", "fork_dual_rw"}
    /\ nodeVmAlive \in [Nodes -> BOOLEAN]
    /\ nodeVmGen \in [Nodes -> 0..MaxGen]
    /\ nodeFenceMap \in [Nodes -> 0..MaxFence]
    /\ workerActiveFence \in [Nodes -> 0..MaxFence]
    /\ evictedGhost \in [Nodes -> BOOLEAN]
    /\ dormantDirty \in BOOLEAN
    /\ dormantDataLost \in BOOLEAN
    /\ illegalTransition \in BOOLEAN

Init ==
    /\ desired = "Running"
    /\ observed = "Creating"
    /\ gen = 0
    /\ fence = 0
    /\ assignedNode = "NONE"
    /\ inFlightLifecycle = "NONE"
    /\ inFlightFence = 0
    /\ execPhase = "None"
    /\ execGen = 0
    /\ execFence = 0
    /\ volOwner = "sb1"
    /\ nodeVmAlive = [n \in Nodes |-> FALSE]
    /\ nodeVmGen = [n \in Nodes |-> 0]
    /\ nodeFenceMap = [n \in Nodes |-> 0]
    /\ workerActiveFence = [n \in Nodes |-> 0]
    /\ evictedGhost = [n \in Nodes |-> FALSE]
    /\ dormantDirty = FALSE
    /\ dormantDataLost = FALSE
    /\ pendingEvents = {}
    /\ pendingExecResults = {}
    /\ illegalTransition = FALSE

\* 1. Create in Dormant (L0) with user writing files into dormant_upper/
EnterDormantInitial ==
    /\ observed = "Creating"
    /\ gen = 0
    /\ assignedNode = "NONE"
    /\ \E n \in Nodes :
        /\ observed' = "Dormant"
        /\ gen' = 1
        /\ fence' = 1
        /\ assignedNode' = n
        /\ dormantDirty' = TRUE
        /\ nodeFenceMap' = [nodeFenceMap EXCEPT ![n] = 1]
    /\ UNCHANGED <<desired, inFlightLifecycle, inFlightFence, execPhase, execGen, execFence,
                   volOwner, nodeVmAlive, nodeVmGen, workerActiveFence, evictedGhost,
                   dormantDataLost, pendingEvents, pendingExecResults, illegalTransition>>

\* 2. Wake Dormant -> Running (models worker.rs:3290-3370 bug where begin_wake plan is dropped)
WakeDormant ==
    /\ observed = "Dormant"
    /\ assignedNode \in Nodes
    /\ gen < MaxGen
    /\ fence < MaxFence
    /\ LET n == assignedNode
           nextG == gen + 1
           nextF == fence + 1
       IN /\ observed' = "Running"
          /\ desired' = "Running"
          /\ gen' = nextG
          /\ fence' = nextF
          /\ nodeVmAlive' = [nodeVmAlive EXCEPT ![n] = TRUE]
          /\ nodeVmGen' = [nodeVmGen EXCEPT ![n] = nextG]
          /\ nodeFenceMap' = [nodeFenceMap EXCEPT ![n] = nextF]
          /\ workerActiveFence' = [workerActiveFence EXCEPT ![n] = nextG]
          /\ IF Buggy
             THEN \* Buggy: finish_wake clears dormant_upper without flushing!
                  /\ dormantDirty' = FALSE
                  /\ dormantDataLost' = (dormantDataLost \/ dormantDirty)
             ELSE \* Fixed: flush_upper applied before clear_upper
                  /\ dormantDirty' = FALSE
                  /\ dormantDataLost' = dormantDataLost
    /\ UNCHANGED <<assignedNode, inFlightLifecycle, inFlightFence, execPhase, execGen, execFence,
                   volOwner, evictedGhost, pendingEvents, pendingExecResults, illegalTransition>>

\* 3. Assign / Restore sandbox to a node
AssignNode(n) ==
    /\ gen < MaxGen
    /\ fence < MaxFence
    /\ IF Buggy
       THEN \* Buggy: omits observed state guard (allows Running/Stopped) & doesn't require old VM stopped
            TRUE
       ELSE \* Fixed: only Creating or Paused (with no live VM anywhere) can be assigned;
            \* Failed and Stopped are terminal for plain AssignNode!
            /\ observed \in {"Creating", "Paused"}
            /\ \A m \in Nodes : ~nodeVmAlive[m]
            /\ inFlightLifecycle = "NONE"
    /\ LET nextG == gen + 1
           nextF == fence + 1
       IN /\ desired' = "Running"
          /\ observed' = "Running"
          /\ gen' = nextG
          /\ fence' = nextF
          /\ assignedNode' = n
          /\ inFlightLifecycle' = "NONE"
          /\ inFlightFence' = 0
          /\ nodeVmAlive' = [nodeVmAlive EXCEPT ![n] = TRUE]
          /\ nodeVmGen' = [nodeVmGen EXCEPT ![n] = nextG]
          /\ nodeFenceMap' = [nodeFenceMap EXCEPT ![n] = nextF]
          /\ workerActiveFence' = [workerActiveFence EXCEPT ![n] = nextG]
          /\ evictedGhost' = [evictedGhost EXCEPT ![n] = IF Buggy THEN evictedGhost[n] ELSE FALSE]
          /\ illegalTransition' = (illegalTransition \/ ~CanTransition(observed, "Running"))
    /\ UNCHANGED <<execPhase, execGen, execFence, volOwner, dormantDirty, dormantDataLost,
                   pendingEvents, pendingExecResults>>

\* 4. Launch Exec while Running
StartExec ==
    /\ observed = "Running"
    /\ assignedNode \in Nodes
    /\ execPhase = "None"
    /\ execPhase' = "Running"
    /\ execGen' = gen
    /\ execFence' = fence
    /\ pendingExecResults' = pendingExecResults \cup {[g |-> gen, f |-> fence]}
    /\ UNCHANGED <<desired, observed, gen, fence, assignedNode, inFlightLifecycle, inFlightFence,
                   volOwner, nodeVmAlive, nodeVmGen, nodeFenceMap, workerActiveFence, evictedGhost,
                   dormantDirty, dormantDataLost, pendingEvents, illegalTransition>>

\* 5. Request Pause (Snapshot) from Running
RequestPause ==
    /\ observed = "Running"
    /\ assignedNode \in Nodes
    /\ IF Buggy
       THEN TRUE \* Buggy: allows concurrent conflicting lifecycle ops with SAME fence!
       ELSE inFlightLifecycle = "NONE" /\ fence < MaxFence
    /\ LET n == assignedNode
           opF == IF Buggy THEN fence ELSE fence + 1
       IN /\ desired' = "Paused"
          /\ fence' = opF
          /\ inFlightLifecycle' = "Pause"
          /\ inFlightFence' = opF
          /\ pendingEvents' = pendingEvents \cup {[node |-> n, kind |-> "PauseOk", g |-> gen, f |-> opF]}
    /\ UNCHANGED <<observed, gen, assignedNode, execPhase, execGen, execFence,
                   volOwner, nodeVmAlive, nodeVmGen, nodeFenceMap, workerActiveFence, evictedGhost,
                   dormantDirty, dormantDataLost, pendingExecResults, illegalTransition>>

\* 6. Request Destroy from Running, Paused, Dormant, or (Fixed) Failed
RequestDestroy ==
    /\ assignedNode \in Nodes
    /\ IF Buggy
       THEN observed \in {"Running", "Paused", "Dormant"} \* Buggy: concurrent with Pause AND rejects Failed
       ELSE observed \in {"Running", "Paused", "Dormant", "Failed"} /\ inFlightLifecycle = "NONE" /\ fence < MaxFence
    /\ LET n == assignedNode
           opF == IF Buggy THEN fence ELSE fence + 1
       IN /\ desired' = "Stopped"
          /\ fence' = opF
          /\ inFlightLifecycle' = "Destroy"
          /\ inFlightFence' = opF
          /\ pendingEvents' = pendingEvents \cup {[node |-> n, kind |-> "DestroyOk", g |-> gen, f |-> opF]}
    /\ UNCHANGED <<observed, gen, assignedNode, execPhase, execGen, execFence,
                   volOwner, nodeVmAlive, nodeVmGen, nodeFenceMap, workerActiveFence, evictedGhost,
                   dormantDirty, dormantDataLost, pendingExecResults, illegalTransition>>

\* 7. Apply delayed NodeEvent (PauseOk / DestroyOk)
ApplyNodeEvent ==
    \E ev \in pendingEvents :
        /\ ev.g = gen
        /\ ev.f = fence
        /\ pendingEvents' = pendingEvents \ {ev}
        /\ IF ev.kind = "PauseOk"
           THEN /\ IF Buggy
                   THEN \* Buggy: no CanTransition check -> Stopped -> Paused resurrection!
                        /\ observed' = "Paused"
                        /\ illegalTransition' = (illegalTransition \/ ~CanTransition(observed, "Paused"))
                        /\ nodeVmAlive' = [nodeVmAlive EXCEPT ![ev.node] = FALSE]
                        /\ evictedGhost' = [evictedGhost EXCEPT ![ev.node] = TRUE]
                        /\ workerActiveFence' = [workerActiveFence EXCEPT ![ev.node] = 0]
                        /\ inFlightLifecycle' = "NONE"
                        /\ inFlightFence' = 0
                   ELSE /\ CanTransition(observed, "Paused")
                        /\ inFlightLifecycle = "Pause"
                        /\ inFlightFence = ev.f
                        /\ observed' = "Paused"
                        /\ illegalTransition' = illegalTransition
                        /\ nodeVmAlive' = [nodeVmAlive EXCEPT ![ev.node] = FALSE]
                        /\ evictedGhost' = [evictedGhost EXCEPT ![ev.node] = FALSE]
                        /\ workerActiveFence' = [workerActiveFence EXCEPT ![ev.node] = 0]
                        /\ inFlightLifecycle' = "NONE"
                        /\ inFlightFence' = 0
                /\ UNCHANGED <<assignedNode, volOwner, nodeFenceMap>>
           ELSE \* DestroyOk
                /\ IF Buggy
                   THEN \* Buggy: if evictedGhost is set, destroy() removes ghost WITHOUT killing live VM!
                        \* AND LoopbackNode removes fence entry!
                        /\ observed' = "Stopped"
                        /\ assignedNode' = "NONE"
                        /\ volOwner' = "NONE"
                        /\ inFlightLifecycle' = "NONE"
                        /\ inFlightFence' = 0
                        /\ nodeVmAlive' = IF evictedGhost[ev.node]
                                          THEN nodeVmAlive \* BUG: live VM leaked!
                                          ELSE [nodeVmAlive EXCEPT ![ev.node] = FALSE]
                        /\ evictedGhost' = [evictedGhost EXCEPT ![ev.node] = FALSE]
                        /\ nodeFenceMap' = [nodeFenceMap EXCEPT ![ev.node] = 0] \* BUG: fence erased!
                        /\ workerActiveFence' = [workerActiveFence EXCEPT ![ev.node] = 0]
                        /\ illegalTransition' = (illegalTransition \/ ~CanTransition(observed, "Stopped"))
                   ELSE /\ observed \in {"Running", "Paused", "Dormant", "Stopping", "Failed"}
                        /\ inFlightLifecycle = "Destroy"
                        /\ inFlightFence = ev.f
                        /\ observed' = "Stopped"
                        /\ assignedNode' = "NONE"
                        /\ volOwner' = "NONE"
                        /\ inFlightLifecycle' = "NONE"
                        /\ inFlightFence' = 0
                        /\ nodeVmAlive' = [nodeVmAlive EXCEPT ![ev.node] = FALSE]
                        /\ evictedGhost' = [evictedGhost EXCEPT ![ev.node] = FALSE]
                        /\ nodeFenceMap' = nodeFenceMap \* Fixed: monotonic fence retained!
                        /\ workerActiveFence' = [workerActiveFence EXCEPT ![ev.node] = 0]
                        /\ illegalTransition' = illegalTransition
        /\ UNCHANGED <<desired, gen, fence, execPhase, execGen, execFence, nodeVmGen,
                       dormantDirty, dormantDataLost, pendingExecResults>>

\* 8. Direct Paused -> Dormant attempt (models normalized_ops.rs missing guard!)
AttemptPausedToDormant ==
    /\ observed = "Paused"
    /\ Buggy \* Only reachable in buggy PG normalized_ops.rs!
    /\ observed' = "Dormant"
    /\ illegalTransition' = TRUE
    /\ UNCHANGED <<desired, gen, fence, assignedNode, inFlightLifecycle, inFlightFence,
                   execPhase, execGen, execFence, volOwner, nodeVmAlive, nodeVmGen,
                   nodeFenceMap, workerActiveFence, evictedGhost, dormantDirty, dormantDataLost,
                   pendingEvents, pendingExecResults>>

\* 9. Node crash / restart reconciliation
NodeCrashRestart(n) ==
    /\ assignedNode = n
    /\ observed \notin {"Stopped", "Failed"}
    /\ gen < MaxGen
    /\ fence < MaxFence
    /\ desired' = "Stopped"
    /\ observed' = "Failed"
    /\ gen' = gen + 1
    /\ fence' = fence + 1
    /\ assignedNode' = "NONE"
    /\ inFlightLifecycle' = "NONE"
    /\ inFlightFence' = 0
    /\ execPhase' = IF execPhase = "Running" THEN "Failed" ELSE execPhase
    /\ nodeVmAlive' = [nodeVmAlive EXCEPT ![n] = FALSE]
    /\ workerActiveFence' = [workerActiveFence EXCEPT ![n] = 0]
    /\ evictedGhost' = [evictedGhost EXCEPT ![n] = FALSE]
    /\ volOwner' = IF Buggy THEN volOwner ELSE "NONE" \* Buggy: permanent volume deadlock!
    /\ UNCHANGED <<execGen, execFence, nodeVmGen, nodeFenceMap, dormantDirty, dormantDataLost,
                   pendingEvents, pendingExecResults, illegalTransition>>

\* 9b. Stale NodeEvent / ExecResult rejected by fence check and dropped from wire
RejectStaleWireMessages ==
    \/ (\E ev \in pendingEvents :
            /\ (ev.g /= gen \/ ev.f /= fence)
            /\ pendingEvents' = pendingEvents \ {ev}
            /\ UNCHANGED <<desired, observed, gen, fence, assignedNode, inFlightLifecycle,
                           inFlightFence, execPhase, execGen, execFence, volOwner, nodeVmAlive,
                           nodeVmGen, nodeFenceMap, workerActiveFence, evictedGhost, dormantDirty,
                           dormantDataLost, pendingExecResults, illegalTransition>>)
    \/ (\E res \in pendingExecResults :
            /\ ~Buggy
            /\ (execPhase /= "Running" \/ res.g /= gen \/ res.f /= fence)
            /\ pendingExecResults' = pendingExecResults \ {res}
            /\ UNCHANGED <<desired, observed, gen, fence, assignedNode, inFlightLifecycle,
                           inFlightFence, execPhase, execGen, execFence, volOwner, nodeVmAlive,
                           nodeVmGen, nodeFenceMap, workerActiveFence, evictedGhost, dormantDirty,
                           dormantDataLost, pendingEvents, illegalTransition>>)

\* 10. Delayed ExecResult arriving after NodeCrashRestart
ApplyExecResult ==
    \E res \in pendingExecResults :
        /\ res.g = execGen
        /\ res.f = execFence
        /\ pendingExecResults' = pendingExecResults \ {res}
        /\ IF Buggy
           THEN \* Buggy: ignores execPhase == Failed and current sandbox fence -> resurrects Failed exec!
                /\ execPhase \in {"Running", "Failed"}
                /\ execPhase' = "Succeeded"
           ELSE \* Fixed: requires execPhase == Running and current sandbox (gen, fence)
                /\ execPhase = "Running"
                /\ res.g = gen
                /\ res.f = fence
                /\ execPhase' = "Succeeded"
        /\ UNCHANGED <<desired, observed, gen, fence, assignedNode, inFlightLifecycle, inFlightFence,
                       execGen, execFence, volOwner, nodeVmAlive, nodeVmGen, nodeFenceMap,
                       workerActiveFence, evictedGhost, dormantDirty, dormantDataLost,
                       pendingEvents, illegalTransition>>

\* 11. Fork from Paused sandbox with RW volume
ForkSandbox ==
    /\ observed = "Paused"
    /\ volOwner = "sb1"
    /\ IF Buggy
       THEN \* Buggy: clones RW MountKind::Volume without single-writer check!
            volOwner' = "fork_dual_rw"
       ELSE \* Fixed: strips/rejects unattached RW volumes on fork
            volOwner' = volOwner
    /\ UNCHANGED <<desired, observed, gen, fence, assignedNode, inFlightLifecycle, inFlightFence,
                   execPhase, execGen, execFence, nodeVmAlive, nodeVmGen, nodeFenceMap,
                   workerActiveFence, evictedGhost, dormantDirty, dormantDataLost,
                   pendingEvents, pendingExecResults, illegalTransition>>

\* Clean stuttering once bounded generation/fence horizon or terminal state is reached
TerminalStutter ==
    /\ (observed \in {"Stopped", "Failed"} \/ gen = MaxGen \/ fence = MaxFence)
    /\ UNCHANGED vars

Next ==
    \/ EnterDormantInitial
    \/ WakeDormant
    \/ \E n \in Nodes : AssignNode(n)
    \/ StartExec
    \/ RequestPause
    \/ RequestDestroy
    \/ ApplyNodeEvent
    \/ AttemptPausedToDormant
    \/ \E n \in Nodes : NodeCrashRestart(n)
    \/ RejectStaleWireMessages
    \/ ApplyExecResult
    \/ ForkSandbox
    \/ TerminalStutter

Spec == Init /\ [][Next]_vars

(* ======================= SAFETY INVARIANTS ======================= *)

\* S1: At most one node may run a live VM for this sandbox at any time (no split-brain)
NoSplitBrain ==
    Cardinality({n \in Nodes : nodeVmAlive[n]}) <= 1

\* S2: Stopped sandbox must never have a live leaked VM
NoLeakedVmOnStopped ==
    observed = "Stopped" => \A n \in Nodes : ~nodeVmAlive[n]

\* S3: Every observed state transition must obey SandboxState::can_transition_to
\*     (forbids Stopped->Paused, Stopped->Running, Paused->Dormant, etc.)
NoIllegalTransition ==
    ~illegalTransition

\* S4 (Temporal Safety): Once an Exec operation fails, it must NEVER be resurrected to Succeeded
NoExecResurrection ==
    [][execPhase = "Failed" => execPhase' = "Failed"]_vars

\* S5: Single-writer RW volume exclusivity & no permanent volume deadlock after crash/stop
VolumeExclusiveAndClean ==
    /\ volOwner /= "fork_dual_rw"
    /\ (observed \in {"Stopped", "Failed"} => volOwner = "NONE")

\* S6: Dormant (L0) writes must never be silently discarded on wake
NoDormantDataLoss ==
    ~dormantDataLost

\* S7: Every live VM must be tracked in workerActiveFence (for preemption checkpointing)
ActiveFencesConsistent ==
    \A n \in Nodes : nodeVmAlive[n] => workerActiveFence[n] = nodeVmGen[n]

=============================================================================
