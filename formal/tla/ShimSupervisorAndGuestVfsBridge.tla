----------------- MODULE ShimSupervisorAndGuestVfsBridge -----------------
(*
 * TLA+ Formal Model 8: Track A VM-Shim/Supervisor Handover, Guest VFS Bridge Quiesce & Apple VZ Slots
 *
 * Models the implicit state machines spanning:
 *   - crates/mabox-vm-shim/src/supervisor.rs       (PID-1 handover EADDRINUSE -> Pod kill)
 *   - crates/mabox-vm-shim/src/lib.rs & main       (Destroy daemon leak, recycled-PID SIGTERM)
 *   - crates/mabox-guest-agent/src/vfs_bridge.rs   (QuiesceReq self-deadlock, dropped FUSE req)
 *   - crates/mabox-node/src/vz.rs                  (ensure_slot_resident drops record, save fail freeze)
 *)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Buggy

ASSUME Buggy \in BOOLEAN

VARIABLES
    \* Track A PID-1 Supervisor & Port Handover
    oldAgentState,      \* "Active" | "DrainingPortsOpen" | "DrainingPortsClosed" | "Exited"
    newAgentState,      \* "Absent" | "Starting" | "Active" | "CrashedEaddrInUse"
    supervisorAlive,    \* BOOLEAN (PID 1 exiting kills all live shims in Pod!)
    \* mabox-vm-shim daemon & recycled Firecracker PID
    shimDaemonState,    \* "Running" | "RpcStoppedMainLeaked" | "Exited"
    fcProcessAlive,     \* BOOLEAN
    fcPidTracked,       \* BOOLEAN (descriptor.firecracker_pid != 0)
    unrelatedPidKilled, \* BOOLEAN witness
    \* GuestVfsBridge (FUSE-over-vsock QuiesceReq & vsock send failure)
    fuseInFlight,       \* 0..1
    quiesceState,       \* "Idle" | "WaitingOnReaderThread" | "Drained"
    guestDStateWedged,  \* BOOLEAN witness
    \* Apple VZ 2-slot coordinator
    vzRecordPresent,    \* BOOLEAN (in AppleVzRuntime.sandboxes)
    vzHwPaused,         \* BOOLEAN
    vzSwLogicalPaused,  \* BOOLEAN (sandbox.paused)
    vzEvictSaveFailed   \* BOOLEAN

vars == <<
    oldAgentState, newAgentState, supervisorAlive,
    shimDaemonState, fcProcessAlive, fcPidTracked, unrelatedPidKilled,
    fuseInFlight, quiesceState, guestDStateWedged,
    vzRecordPresent, vzHwPaused, vzSwLogicalPaused, vzEvictSaveFailed
>>

TypeOK ==
    /\ oldAgentState \in {"Active", "DrainingPortsOpen", "DrainingPortsClosed", "Exited"}
    /\ newAgentState \in {"Absent", "Starting", "Active", "CrashedEaddrInUse"}
    /\ supervisorAlive \in BOOLEAN
    /\ shimDaemonState \in {"Running", "RpcStoppedMainLeaked", "Exited"}
    /\ fcProcessAlive \in BOOLEAN
    /\ fcPidTracked \in BOOLEAN
    /\ unrelatedPidKilled \in BOOLEAN
    /\ fuseInFlight \in 0..1
    /\ quiesceState \in {"Idle", "WaitingOnReaderThread", "Drained"}
    /\ guestDStateWedged \in BOOLEAN
    /\ vzRecordPresent \in BOOLEAN
    /\ vzHwPaused \in BOOLEAN
    /\ vzSwLogicalPaused \in BOOLEAN
    /\ vzEvictSaveFailed \in BOOLEAN

Init ==
    /\ oldAgentState = "Active"
    /\ newAgentState = "Absent"
    /\ supervisorAlive = TRUE
    /\ shimDaemonState = "Running"
    /\ fcProcessAlive = TRUE
    /\ fcPidTracked = TRUE
    /\ unrelatedPidKilled = FALSE
    /\ fuseInFlight = 1
    /\ quiesceState = "Idle"
    /\ guestDStateWedged = FALSE
    /\ vzRecordPresent = TRUE
    /\ vzHwPaused = FALSE
    /\ vzSwLogicalPaused = FALSE
    /\ vzEvictSaveFailed = FALSE

\* 1. Track A Handover: supervisor signals v_old and launches v_new
TriggerHandover ==
    /\ oldAgentState = "Active"
    /\ newAgentState = "Absent"
    /\ IF Buggy
       THEN \* Buggy: v_old keeps peer/metrics ports bound during drain while v_new starts immediately!
            /\ oldAgentState' = "DrainingPortsOpen"
            /\ newAgentState' = "Starting"
       ELSE \* Fixed: v_old releases peer/metrics listeners immediately on handover signal
            /\ oldAgentState' = "DrainingPortsClosed"
            /\ newAgentState' = "Starting"
    /\ UNCHANGED <<supervisorAlive, shimDaemonState, fcProcessAlive, fcPidTracked,
                   unrelatedPidKilled, fuseInFlight, quiesceState, guestDStateWedged,
                   vzRecordPresent, vzHwPaused, vzSwLogicalPaused, vzEvictSaveFailed>>

NewAgentBindPorts ==
    /\ newAgentState = "Starting"
    /\ IF oldAgentState = "DrainingPortsOpen"
       THEN \* EADDRINUSE crash -> in Buggy supervisor, PID 1 exits killing live v_old & shims!
            /\ newAgentState' = "CrashedEaddrInUse"
            /\ supervisorAlive' = IF Buggy THEN FALSE ELSE TRUE
       ELSE /\ newAgentState' = "Active"
            /\ supervisorAlive' = TRUE
    /\ UNCHANGED <<oldAgentState, shimDaemonState, fcProcessAlive, fcPidTracked,
                   unrelatedPidKilled, fuseInFlight, quiesceState, guestDStateWedged,
                   vzRecordPresent, vzHwPaused, vzSwLogicalPaused, vzEvictSaveFailed>>

\* 2. Firecracker exits & OS recycles PID, then ShimRequest::Destroy arrives
FirecrackerExitsAndRecyclesPid ==
    /\ fcProcessAlive = TRUE
    /\ fcProcessAlive' = FALSE
    /\ fcPidTracked' = IF Buggy THEN TRUE ELSE FALSE \* Fixed clears firecracker_pid on reap!
    /\ UNCHANGED <<oldAgentState, newAgentState, supervisorAlive, shimDaemonState,
                   unrelatedPidKilled, fuseInFlight, quiesceState, guestDStateWedged,
                   vzRecordPresent, vzHwPaused, vzSwLogicalPaused, vzEvictSaveFailed>>

ShimDestroyRpc ==
    /\ shimDaemonState = "Running"
    /\ IF Buggy
       THEN \* Buggy: (a) main() never awaits handle.join -> leaks daemon!
            \*        (b) kills raw descriptor.firecracker_pid even after child reaped!
            /\ shimDaemonState' = "RpcStoppedMainLeaked"
            /\ unrelatedPidKilled' = (unrelatedPidKilled \/ (~fcProcessAlive /\ fcPidTracked))
       ELSE \* Fixed: main() selects on handle.join -> exits cleanly; skips raw PID kill if reaped
            /\ shimDaemonState' = "Exited"
            /\ unrelatedPidKilled' = unrelatedPidKilled
    /\ fcProcessAlive' = FALSE
    /\ UNCHANGED <<oldAgentState, newAgentState, supervisorAlive, fcPidTracked,
                   fuseInFlight, quiesceState, guestDStateWedged,
                   vzRecordPresent, vzHwPaused, vzSwLogicalPaused, vzEvictSaveFailed>>

\* 3. GuestVfsBridge: Host sends QuiesceReq while 1 FUSE request is in flight
HostSendsQuiesce ==
    /\ quiesceState = "Idle"
    /\ fuseInFlight = 1
    /\ quiesceState' = "WaitingOnReaderThread"
    /\ UNCHANGED <<oldAgentState, newAgentState, supervisorAlive, shimDaemonState, fcProcessAlive,
                   fcPidTracked, unrelatedPidKilled, fuseInFlight, guestDStateWedged,
                   vzRecordPresent, vzHwPaused, vzSwLogicalPaused, vzEvictSaveFailed>>

HostSendsFuseResponse ==
    /\ fuseInFlight = 1
    /\ IF Buggy /\ quiesceState = "WaitingOnReaderThread"
       THEN \* Buggy: reader thread is blocked inside QuiesceReq wait loop -> CANNOT read FuseResponse!
            UNCHANGED <<fuseInFlight, quiesceState>>
       ELSE \* Fixed: reader thread continues reading FuseResponse while quiesce drains!
            /\ fuseInFlight' = 0
            /\ quiesceState' = IF quiesceState = "WaitingOnReaderThread" THEN "Drained" ELSE quiesceState
    /\ UNCHANGED <<oldAgentState, newAgentState, supervisorAlive, shimDaemonState, fcProcessAlive,
                   fcPidTracked, unrelatedPidKilled, guestDStateWedged,
                   vzRecordPresent, vzHwPaused, vzSwLogicalPaused, vzEvictSaveFailed>>

VsockWriteFailsOnFuseReq ==
    /\ fuseInFlight = 1
    /\ quiesceState = "Idle"
    /\ fuseInFlight' = 0
    /\ guestDStateWedged' = IF Buggy THEN TRUE ELSE FALSE \* Fixed replies -EIO to /dev/fuse!
    /\ UNCHANGED <<oldAgentState, newAgentState, supervisorAlive, shimDaemonState, fcProcessAlive,
                   fcPidTracked, unrelatedPidKilled, quiesceState,
                   vzRecordPresent, vzHwPaused, vzSwLogicalPaused, vzEvictSaveFailed>>

\* 4. Apple VZ: ensure_slot_resident timeout & LRU eviction save failure
VzEnsureSlotTimeout ==
    /\ vzRecordPresent = TRUE
    /\ IF Buggy
       THEN vzRecordPresent' = FALSE \* Buggy: removed from sandboxes before reserve_slot()? -> lost!
       ELSE vzRecordPresent' = TRUE  \* Fixed: reinserts or reserves before removing!
    /\ UNCHANGED <<oldAgentState, newAgentState, supervisorAlive, shimDaemonState, fcProcessAlive,
                   fcPidTracked, unrelatedPidKilled, fuseInFlight, quiesceState, guestDStateWedged,
                   vzHwPaused, vzSwLogicalPaused, vzEvictSaveFailed>>

VzEvictPauseAndSaveFail ==
    /\ ~vzEvictSaveFailed
    /\ vzRecordPresent
    /\ vzEvictSaveFailed' = TRUE
    /\ IF Buggy
       THEN \* Buggy: pauses victim VM, save fails, returns Err WITHOUT resuming victim!
            /\ vzHwPaused' = TRUE
            /\ vzSwLogicalPaused' = FALSE
       ELSE \* Fixed: resumes victim VM on save error so hw/sw state stay consistent
            /\ vzHwPaused' = FALSE
            /\ vzSwLogicalPaused' = FALSE
    /\ UNCHANGED <<oldAgentState, newAgentState, supervisorAlive, shimDaemonState, fcProcessAlive,
                   fcPidTracked, unrelatedPidKilled, fuseInFlight, quiesceState, guestDStateWedged,
                   vzRecordPresent>>

Stutter == UNCHANGED vars

Next ==
    \/ TriggerHandover
    \/ NewAgentBindPorts
    \/ FirecrackerExitsAndRecyclesPid
    \/ ShimDestroyRpc
    \/ HostSendsQuiesce
    \/ HostSendsFuseResponse
    \/ VsockWriteFailsOnFuseReq
    \/ VzEnsureSlotTimeout
    \/ VzEvictPauseAndSaveFail
    \/ Stutter

Spec == Init /\ [][Next]_vars /\ WF_vars(HostSendsFuseResponse)

(* ======================= SAFETY & LIVENESS INVARIANTS ======================= *)

\* M1: PID-1 supervisor must NEVER exit while old agent / shims are draining
SupervisorNeverKillsDrainingPod ==
    oldAgentState \in {"DrainingPortsOpen", "DrainingPortsClosed"} => supervisorAlive

\* M2: Shim must exit cleanly on Destroy and NEVER kill an unrelated recycled PID
ShimCleanDestroySafety ==
    /\ shimDaemonState /= "RpcStoppedMainLeaked"
    /\ ~unrelatedPidKilled

\* M3: Guest FUSE requests must never be silently dropped causing D-state wedge
NoGuestFuseDStateWedge ==
    ~guestDStateWedged

\* M4 (Liveness): QuiesceReq with an in-flight FUSE request MUST eventually drain (no self-deadlock!)
QuiesceEventuallyDrains ==
    [](quiesceState = "WaitingOnReaderThread" => <>(quiesceState = "Drained"))

\* M5: Apple VZ keeps sandbox record on busy slot timeout & keeps hw/sw pause state synchronized
VzSlotIntegrity ==
    /\ vzRecordPresent
    /\ (vzHwPaused => vzSwLogicalPaused)

=============================================================================
