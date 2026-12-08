---------------------- MODULE DcsSlateDbFencing ----------------------
(*
 * TLA+ Formal Model 12: Active-Standby `mabox-dcs` OSS Takeover, Monotonic
 *                       `local_lease_deadline`, SlateDB Epoch Fencing & Linearizable CAS
 *
 * Models the distributed safety properties spanning:
 *   - crates/mabox-core/src/fsm/persistence/dcs_fencing.rs (DcsTakeoverFsm, evaluate_serve_guard,
 *                                                           evaluate_standby_takeover)
 *   - crates/mabox-dcs/src/coordinator.rs                  (dcs-leader/epoch-{N}.json conditional
 *                                                           create takeover & lease renewal)
 *   - crates/mabox-dcs/src/store.rs                        (local_lease_deadline read/write guard,
 *                                                           await_durable CAS, post-commit Notify)
 *)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Nodes,              \* 2 stateless Active-Standby nodes across AZs
    MaxEpoch,           \* Bounded monotonic epoch horizon (e.g. 3)
    MaxTime,            \* Bounded logical clock ticks (e.g. 8)
    LeaseTtl,           \* Remote OSS leader lease TTL (e.g. 3)
    LocalSafetyMargin,  \* Safety margin subtracted for Active local_lease_deadline (e.g. 1)
    ClockSkewMargin,    \* Extra wait past ossLeaseUntil before Standby claims epoch+1 (e.g. 1)
    Buggy               \* FALSE = hardened production design; TRUE = pre-fix counterexample

ASSUME
    /\ Buggy \in BOOLEAN
    /\ LeaseTtl > LocalSafetyMargin
    /\ LocalSafetyMargin >= 1
    /\ ClockSkewMargin >= 1

LocalLeaseWindow == LeaseTtl - LocalSafetyMargin
MaxDeadline == MaxTime + LeaseTtl + ClockSkewMargin

VARIABLES
    now,                    \* Discrete global monotonic clock 0..MaxTime
    ossEpoch,               \* Highest epoch-{N}.json conditionally created in OSS
    ossOwner,               \* Node recorded in epoch-{ossEpoch}.json (or "NONE")
    ossLeaseUntil,          \* Remote lease expiry timestamp in epoch-{ossEpoch}.json
    slateFenceEpoch,        \* Authoritative SlateDB OSS manifest fence epoch
    durableVal,             \* Latest durable CAS version committed to OSS (RPO = 0)
    watcherNotifiedVal,     \* Latest CAS version delivered to long-polling watchers
    phase,                  \* [Nodes -> {"Passive", "OpeningDb", "Active", "SteppingDown"}]
    heldEpoch,              \* [Nodes -> 0..MaxEpoch]
    localDeadline,          \* [Nodes -> 0..MaxDeadline]
    slatedbOpen,            \* [Nodes -> BOOLEAN]
    paused,                 \* [Nodes -> BOOLEAN] (models SIGSTOP / host freeze)
    staleReadObserved,      \* Witness: zombie Active served a read after newer epoch fenced it
    fencingStormOccurred,   \* Witness: Passive Standby opened SlateDB while Active lease valid
    zombieWriteCommitted    \* Witness: zombie Active committed a write past newer fence epoch

vars == <<
    now, ossEpoch, ossOwner, ossLeaseUntil, slateFenceEpoch,
    durableVal, watcherNotifiedVal,
    phase, heldEpoch, localDeadline, slatedbOpen, paused,
    staleReadObserved, fencingStormOccurred, zombieWriteCommitted
>>

TypeOK ==
    /\ now \in 0..MaxTime
    /\ ossEpoch \in 0..MaxEpoch
    /\ ossOwner \in Nodes \cup {"NONE"}
    /\ ossLeaseUntil \in 0..MaxDeadline
    /\ slateFenceEpoch \in 0..MaxEpoch
    /\ durableVal \in 0..MaxEpoch
    /\ watcherNotifiedVal \in 0..MaxEpoch
    /\ phase \in [Nodes -> {"Passive", "OpeningDb", "Active", "SteppingDown"}]
    /\ heldEpoch \in [Nodes -> 0..MaxEpoch]
    /\ localDeadline \in [Nodes -> 0..MaxDeadline]
    /\ slatedbOpen \in [Nodes -> BOOLEAN]
    /\ paused \in [Nodes -> BOOLEAN]
    /\ staleReadObserved \in BOOLEAN
    /\ fencingStormOccurred \in BOOLEAN
    /\ zombieWriteCommitted \in BOOLEAN

Init ==
    /\ now = 0
    /\ ossEpoch = 0
    /\ ossOwner = "NONE"
    /\ ossLeaseUntil = 0
    /\ slateFenceEpoch = 0
    /\ durableVal = 0
    /\ watcherNotifiedVal = 0
    /\ phase = [n \in Nodes |-> "Passive"]
    /\ heldEpoch = [n \in Nodes |-> 0]
    /\ localDeadline = [n \in Nodes |-> 0]
    /\ slatedbOpen = [n \in Nodes |-> FALSE]
    /\ paused = [n \in Nodes |-> FALSE]
    /\ staleReadObserved = FALSE
    /\ fencingStormOccurred = FALSE
    /\ zombieWriteCommitted = FALSE

(* 1. Passive Standby conditionally creates dcs-leader/epoch-{N+1}.json past lease_until + skew *)
StandbyClaimEpoch(n) ==
    /\ phase[n] = "Passive"
    /\ ~paused[n]
    /\ ossEpoch < MaxEpoch
    /\ (ossEpoch = 0 \/ now >= ossLeaseUntil + ClockSkewMargin)
    /\ LET nextE == ossEpoch + 1
       IN /\ ossEpoch' = nextE
          /\ ossOwner' = n
          /\ ossLeaseUntil' = now + LeaseTtl
          /\ phase' = [phase EXCEPT ![n] = "OpeningDb"]
          /\ heldEpoch' = [heldEpoch EXCEPT ![n] = nextE]
          /\ localDeadline' = [localDeadline EXCEPT ![n] = 0]
    /\ UNCHANGED <<now, slateFenceEpoch, durableVal, watcherNotifiedVal,
                   slatedbOpen, paused, staleReadObserved, fencingStormOccurred,
                   zombieWriteCommitted>>

(* 1b. Buggy-only: Standby blindly calls SlateDb::open() while Active's OSS lease is still live *)
BuggyFencingStormOpen(n) ==
    /\ Buggy
    /\ phase[n] = "Passive"
    /\ ~paused[n]
    /\ ossEpoch > 0
    /\ now < ossLeaseUntil + ClockSkewMargin
    /\ fencingStormOccurred' = TRUE
    /\ slatedbOpen' = [slatedbOpen EXCEPT ![n] = TRUE]
    /\ UNCHANGED <<now, ossEpoch, ossOwner, ossLeaseUntil, slateFenceEpoch,
                   durableVal, watcherNotifiedVal, phase, heldEpoch,
                   localDeadline, paused, staleReadObserved, zombieWriteCommitted>>

(* 2. Winner of epoch-{N} opens SlateDB (fencing any older zombie writer) and warms cache *)
OpenSlateDb(n) ==
    /\ phase[n] = "OpeningDb"
    /\ ~paused[n]
    /\ slateFenceEpoch' = IF heldEpoch[n] > slateFenceEpoch
                          THEN heldEpoch[n]
                          ELSE slateFenceEpoch
    /\ slatedbOpen' = [slatedbOpen EXCEPT ![n] = TRUE]
    /\ IF heldEpoch[n] = ossEpoch /\ now + LocalSafetyMargin < ossLeaseUntil
       THEN /\ phase' = [phase EXCEPT ![n] = "Active"]
            /\ localDeadline' = [localDeadline EXCEPT ![n] = ossLeaseUntil - LocalSafetyMargin]
       ELSE /\ phase' = [phase EXCEPT ![n] = "SteppingDown"]
            /\ localDeadline' = [localDeadline EXCEPT ![n] = 0]
    /\ UNCHANGED <<now, ossEpoch, ossOwner, ossLeaseUntil, durableVal,
                   watcherNotifiedVal, heldEpoch, paused, staleReadObserved,
                   fencingStormOccurred, zombieWriteCommitted>>

(* 3. Active periodically renews epoch-{N} and advances local_lease_deadline conservatively *)
ActiveRenewLease(n) ==
    /\ phase[n] = "Active"
    /\ ~paused[n]
    /\ now < localDeadline[n]
    /\ IF heldEpoch[n] = ossEpoch /\ heldEpoch[n] = slateFenceEpoch
       THEN /\ ossLeaseUntil' = now + LeaseTtl
            /\ localDeadline' = [localDeadline EXCEPT ![n] = now + LocalLeaseWindow]
            /\ UNCHANGED phase
       ELSE /\ phase' = [phase EXCEPT ![n] = "SteppingDown"]
            /\ localDeadline' = [localDeadline EXCEPT ![n] = 0]
            /\ UNCHANGED ossLeaseUntil
    /\ UNCHANGED <<now, ossEpoch, ossOwner, slateFenceEpoch, durableVal,
                   watcherNotifiedVal, heldEpoch, slatedbOpen, paused,
                   staleReadObserved, fencingStormOccurred, zombieWriteCommitted>>

(* 4. Process freeze (SIGSTOP) and resume (SIGCONT) *)
PauseNode(n) ==
    /\ ~paused[n]
    /\ phase[n] = "Active"
    /\ paused' = [paused EXCEPT ![n] = TRUE]
    /\ UNCHANGED <<now, ossEpoch, ossOwner, ossLeaseUntil, slateFenceEpoch,
                   durableVal, watcherNotifiedVal, phase, heldEpoch,
                   localDeadline, slatedbOpen, staleReadObserved,
                   fencingStormOccurred, zombieWriteCommitted>>

ResumeNode(n) ==
    /\ paused[n]
    /\ paused' = [paused EXCEPT ![n] = FALSE]
    /\ UNCHANGED <<now, ossEpoch, ossOwner, ossLeaseUntil, slateFenceEpoch,
                   durableVal, watcherNotifiedVal, phase, heldEpoch,
                   localDeadline, slatedbOpen, staleReadObserved,
                   fencingStormOccurred, zombieWriteCommitted>>

(* 5. Monotonic time progresses *)
TickClock ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<ossEpoch, ossOwner, ossLeaseUntil, slateFenceEpoch,
                   durableVal, watcherNotifiedVal, phase, heldEpoch,
                   localDeadline, slatedbOpen, paused, staleReadObserved,
                   fencingStormOccurred, zombieWriteCommitted>>

(* 6. Active serves a read: hardened checks now < localDeadline[n], Buggy skips it *)
ServeRead(n) ==
    /\ phase[n] = "Active"
    /\ ~paused[n]
    /\ IF Buggy
       THEN \* Buggy: skips local_lease_deadline check -> zombie Active serves stale reads!
            /\ staleReadObserved' = (staleReadObserved \/ (heldEpoch[n] < slateFenceEpoch))
            /\ UNCHANGED <<phase, localDeadline>>
       ELSE IF now < localDeadline[n]
            THEN /\ staleReadObserved' = (staleReadObserved \/ (heldEpoch[n] < slateFenceEpoch))
                 /\ UNCHANGED <<phase, localDeadline>>
            ELSE \* Hardened: fail closed (503) and trigger immediate step-down!
                 /\ phase' = [phase EXCEPT ![n] = "SteppingDown"]
                 /\ localDeadline' = [localDeadline EXCEPT ![n] = 0]
                 /\ UNCHANGED staleReadObserved
    /\ UNCHANGED <<now, ossEpoch, ossOwner, ossLeaseUntil, slateFenceEpoch,
                   durableVal, watcherNotifiedVal, heldEpoch, slatedbOpen,
                   paused, fencingStormOccurred, zombieWriteCommitted>>

(* 7. Active executes a linearizable CAS write (await_durable: true -> Notify) *)
ServeCasWrite(n) ==
    /\ phase[n] = "Active"
    /\ ~paused[n]
    /\ durableVal < MaxEpoch
    /\ IF Buggy
       THEN \* Buggy: commits without SlateDB epoch fencing / lease guard
            /\ durableVal' = durableVal + 1
            /\ watcherNotifiedVal' = durableVal + 1
            /\ zombieWriteCommitted' = (zombieWriteCommitted \/ (heldEpoch[n] < slateFenceEpoch))
            /\ UNCHANGED <<phase, localDeadline>>
       ELSE IF now < localDeadline[n] /\ heldEpoch[n] = slateFenceEpoch
            THEN /\ durableVal' = durableVal + 1
                 /\ watcherNotifiedVal' = durableVal + 1
                 /\ UNCHANGED <<phase, localDeadline, zombieWriteCommitted>>
            ELSE \* Blocked by local_lease_deadline or SlateDB OSS epoch fencing -> step down!
                 /\ phase' = [phase EXCEPT ![n] = "SteppingDown"]
                 /\ localDeadline' = [localDeadline EXCEPT ![n] = 0]
                 /\ UNCHANGED <<durableVal, watcherNotifiedVal, zombieWriteCommitted>>
    /\ UNCHANGED <<now, ossEpoch, ossOwner, ossLeaseUntil, slateFenceEpoch,
                   heldEpoch, slatedbOpen, paused, staleReadObserved,
                   fencingStormOccurred>>

(* 8. SteppingDown node closes SlateDB cleanly and returns to Passive *)
CloseSlateDb(n) ==
    /\ phase[n] = "SteppingDown"
    /\ ~paused[n]
    /\ phase' = [phase EXCEPT ![n] = "Passive"]
    /\ heldEpoch' = [heldEpoch EXCEPT ![n] = 0]
    /\ localDeadline' = [localDeadline EXCEPT ![n] = 0]
    /\ slatedbOpen' = [slatedbOpen EXCEPT ![n] = FALSE]
    /\ UNCHANGED <<now, ossEpoch, ossOwner, ossLeaseUntil, slateFenceEpoch,
                   durableVal, watcherNotifiedVal, paused, staleReadObserved,
                   fencingStormOccurred, zombieWriteCommitted>>

Stutter == UNCHANGED vars

Next ==
    \/ TickClock
    \/ \E n \in Nodes :
        \/ StandbyClaimEpoch(n)
        \/ BuggyFencingStormOpen(n)
        \/ OpenSlateDb(n)
        \/ ActiveRenewLease(n)
        \/ PauseNode(n)
        \/ ResumeNode(n)
        \/ ServeRead(n)
        \/ ServeCasWrite(n)
        \/ CloseSlateDb(n)
    \/ Stutter

Spec == Init /\ [][Next]_vars

(* =========================== SAFETY INVARIANTS =========================== *)

\* D1: Passive standbys NEVER open SlateDB while Active's OSS lease is valid (zero fencing storms)
NoFencingStorm ==
    /\ ~fencingStormOccurred
    /\ \A n \in Nodes : phase[n] = "Passive" => ~slatedbOpen[n]

\* D2: Zero zombie stale reads after SIGSTOP/freeze + Standby takeover
ZeroZombieStaleReads ==
    ~staleReadObserved

\* D3: Zero zombie writes committed past a newer SlateDB OSS fence epoch (RPO = 0)
ZeroZombieWrites ==
    ~zombieWriteCommitted

\* D4: At most one node can simultaneously satisfy the Active serve guard
AtMostOneServingActive ==
    \A m, n \in Nodes :
        (phase[m] = "Active" /\ now < localDeadline[m]
         /\ phase[n] = "Active" /\ now < localDeadline[n]) => m = n

\* D5: Any node currently able to serve ALWAYS holds the latest OSS & SlateDB fence epoch
ServingActiveMatchesLatestFence ==
    \A n \in Nodes :
        (phase[n] = "Active" /\ now < localDeadline[n]) =>
            /\ heldEpoch[n] = ossEpoch
            /\ heldEpoch[n] = slateFenceEpoch
            /\ slatedbOpen[n]

\* D6: Watchers are NEVER notified ahead of durable OSS commits
WatchersNeverAheadOfDurableCommit ==
    watcherNotifiedVal <= durableVal

\* D7: SlateDB manifest fence epoch never exceeds the highest claimed OSS epoch
MonotonicFenceOrder ==
    slateFenceEpoch <= ossEpoch

=============================================================================
