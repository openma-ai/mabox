--------------------- MODULE UblkLeaseAndUffdFaults ---------------------
(*
 * TLA+ Formal Model 7: Shared Ublk Graph Leases, Kernel Dev Recycling, CoW Overlay & UFFD Faults
 *
 * Models the implicit state machines spanning:
 *   - crates/mabox-ublk/src/lease.rs      (concurrent acquire/release CAS pin & SharedFileBackend race)
 *   - crates/mabox-ublk/src/linux_ublk.rs (double shutdown() killing recycled kernel dev_id)
 *   - crates/mabox-ublk/src/rootfs.rs     (safe_id collision truncating live overlay)
 *   - crates/mabox-uffd/src/lib.rs        (silent fault drop -> vCPU D-state deadlock;
 *                                          EEXIST partial arg.copy unmarked pages)
 *)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Buggy

ASSUME Buggy \in BOOLEAN

VARIABLES
    \* Shared memory graph G in LeaseManager (2 workers: w1, w2)
    graphActive,        \* BOOLEAN (in guard.graphs)
    graphLeases,        \* 0..2
    graphPinnedInCas,   \* BOOLEAN ("ublk:G" pin exists)
    backingFileExists,  \* BOOLEAN ("graph-G.mem" exists on disk)
    w1State,            \* "Idle" | "SlowInit" | "Holding" | "ReleasingOutsideLock"
    w2State,            \* "Idle" | "SlowInit" | "Holding" | "DupCleanup"
    \* Kernel ublk dev_id=0 recycling (double shutdown bug!)
    dev0Owner,          \* "sb1" | "Free" | "sb2"
    sb1StoppedFlag,     \* BOOLEAN (stopped guard in LinuxUblkBackend)
    sb1DropPending,     \* BOOLEAN
    sb2KilledBySb1Drop, \* BOOLEAN witness
    \* CoW rootfs safe_id collision ("a/b" vs "a:b")
    overlayCollision,   \* BOOLEAN witness
    \* UFFD page fault dispatcher (2 pages in one batch: p0, p1)
    vcpuBlockedOnFault, \* BOOLEAN
    faultOutcome,       \* "Pending" | "Resolved" | "AbortedWoken" | "SilentlyDropped"
    kernelMappedP1,     \* BOOLEAN (p1 mapped by kernel during partial EEXIST)
    bitmapMarkedP1      \* BOOLEAN (RegionBitmap bit for p1)

vars == <<
    graphActive, graphLeases, graphPinnedInCas, backingFileExists, w1State, w2State,
    dev0Owner, sb1StoppedFlag, sb1DropPending, sb2KilledBySb1Drop,
    overlayCollision,
    vcpuBlockedOnFault, faultOutcome, kernelMappedP1, bitmapMarkedP1
>>

TypeOK ==
    /\ graphActive \in BOOLEAN
    /\ graphLeases \in 0..2
    /\ graphPinnedInCas \in BOOLEAN
    /\ backingFileExists \in BOOLEAN
    /\ w1State \in {"Idle", "SlowInit", "Holding", "ReleasingOutsideLock"}
    /\ w2State \in {"Idle", "SlowInit", "Holding", "DupCleanup"}
    /\ dev0Owner \in {"sb1", "Free", "sb2"}
    /\ sb1StoppedFlag \in BOOLEAN
    /\ sb1DropPending \in BOOLEAN
    /\ sb2KilledBySb1Drop \in BOOLEAN
    /\ overlayCollision \in BOOLEAN
    /\ vcpuBlockedOnFault \in BOOLEAN
    /\ faultOutcome \in {"Pending", "Resolved", "AbortedWoken", "SilentlyDropped"}
    /\ kernelMappedP1 \in BOOLEAN
    /\ bitmapMarkedP1 \in BOOLEAN

Init ==
    /\ graphActive = FALSE
    /\ graphLeases = 0
    /\ graphPinnedInCas = FALSE
    /\ backingFileExists = FALSE
    /\ w1State = "Idle"
    /\ w2State = "Idle"
    /\ dev0Owner = "sb1"
    /\ sb1StoppedFlag = FALSE
    /\ sb1DropPending = FALSE
    /\ sb2KilledBySb1Drop = FALSE
    /\ overlayCollision = FALSE
    /\ vcpuBlockedOnFault = TRUE
    /\ faultOutcome = "Pending"
    /\ kernelMappedP1 = FALSE
    /\ bitmapMarkedP1 = FALSE

\* 1. Both w1 and w2 enter acquire(G) slow path
W1BeginSlowAcquire ==
    /\ w1State = "Idle"
    /\ ~graphActive
    /\ w1State' = "SlowInit"
    /\ graphPinnedInCas' = TRUE
    /\ backingFileExists' = TRUE
    /\ UNCHANGED <<graphActive, graphLeases, w2State, dev0Owner, sb1StoppedFlag, sb1DropPending,
                   sb2KilledBySb1Drop, overlayCollision, vcpuBlockedOnFault, faultOutcome,
                   kernelMappedP1, bitmapMarkedP1>>

W2BeginSlowAcquire ==
    /\ w2State = "Idle"
    /\ IF Buggy
       THEN ~graphActive \* Buggy: no per-graph in-flight serializer -> both enter slow path!
       ELSE ~graphActive /\ w1State = "Idle" \* Fixed: per-graph single-flight lock serializes init & teardown!
    /\ w2State' = "SlowInit"
    /\ graphPinnedInCas' = TRUE
    /\ backingFileExists' = TRUE
    /\ UNCHANGED <<graphActive, graphLeases, w1State, dev0Owner, sb1StoppedFlag, sb1DropPending,
                   sb2KilledBySb1Drop, overlayCollision, vcpuBlockedOnFault, faultOutcome,
                   kernelMappedP1, bitmapMarkedP1>>

\* w1 wins registration of graph G
W1FinishAcquire ==
    /\ w1State = "SlowInit"
    /\ ~graphActive
    /\ graphActive' = TRUE
    /\ graphLeases' = 1
    /\ w1State' = "Holding"
    /\ UNCHANGED <<graphPinnedInCas, backingFileExists, w2State, dev0Owner, sb1StoppedFlag,
                   sb1DropPending, sb2KilledBySb1Drop, overlayCollision, vcpuBlockedOnFault,
                   faultOutcome, kernelMappedP1, bitmapMarkedP1>>

\* w2 fails factory.create() OR sees existing graph G and shuts down duplicate backend!
W2DuplicateOrFailCleanup ==
    /\ w2State = "SlowInit"
    /\ graphActive = TRUE
    /\ w2State' = "Idle"
    /\ IF Buggy
       THEN \* Buggy: unlinks shared graph-G.mem AND/OR unpins shared "ublk:G" while w1 is live!
            /\ backingFileExists' = FALSE
            /\ graphPinnedInCas' = FALSE
       ELSE \* Fixed: never reachable concurrently due to single-flight, and never unpins live graph
            /\ backingFileExists' = backingFileExists
            /\ graphPinnedInCas' = graphPinnedInCas
    /\ UNCHANGED <<graphActive, graphLeases, w1State, dev0Owner, sb1StoppedFlag, sb1DropPending,
                   sb2KilledBySb1Drop, overlayCollision, vcpuBlockedOnFault, faultOutcome,
                   kernelMappedP1, bitmapMarkedP1>>

\* w1 releases last lease; removes from guard.graphs, then runs shutdown/unpin
W1ReleaseBegin ==
    /\ w1State = "Holding"
    /\ graphActive = TRUE
    /\ graphLeases = 1
    /\ graphActive' = FALSE
    /\ graphLeases' = 0
    /\ IF Buggy
       THEN \* Buggy: drops lock before shutdown & unpin -> races with W2 re-acquiring!
            w1State' = "ReleasingOutsideLock"
       ELSE \* Fixed: tears down & unpins under per-graph single-flight lock
            /\ w1State' = "Idle"
            /\ backingFileExists' = FALSE
            /\ graphPinnedInCas' = FALSE
    /\ (Buggy => UNCHANGED <<backingFileExists, graphPinnedInCas>>)
    /\ UNCHANGED <<w2State, dev0Owner, sb1StoppedFlag, sb1DropPending, sb2KilledBySb1Drop,
                   overlayCollision, vcpuBlockedOnFault, faultOutcome, kernelMappedP1, bitmapMarkedP1>>

W1ReleaseFinishOutsideLock ==
    /\ w1State = "ReleasingOutsideLock"
    /\ w1State' = "Idle"
    /\ backingFileExists' = FALSE  \* BUG: deletes w2's fresh file if w2 re-acquired!
    /\ graphPinnedInCas' = FALSE   \* BUG: wipes w2's fresh CAS pins!
    /\ UNCHANGED <<graphActive, graphLeases, w2State, dev0Owner, sb1StoppedFlag, sb1DropPending,
                   sb2KilledBySb1Drop, overlayCollision, vcpuBlockedOnFault, faultOutcome,
                   kernelMappedP1, bitmapMarkedP1>>

\* 2. LinuxUblkBackend explicit shutdown() followed by kernel dev_id recycling and Drop::drop()
Sb1ExplicitShutdown ==
    /\ dev0Owner = "sb1"
    /\ ~sb1DropPending
    /\ dev0Owner' = "Free"
    /\ sb1DropPending' = TRUE
    /\ sb1StoppedFlag' = IF Buggy THEN FALSE ELSE TRUE \* Buggy: no stopped guard!
    /\ UNCHANGED <<graphActive, graphLeases, graphPinnedInCas, backingFileExists, w1State, w2State,
                   sb2KilledBySb1Drop, overlayCollision, vcpuBlockedOnFault, faultOutcome,
                   kernelMappedP1, bitmapMarkedP1>>

KernelReallocatesDev0ToSb2 ==
    /\ dev0Owner = "Free"
    /\ dev0Owner' = "sb2"
    /\ UNCHANGED <<graphActive, graphLeases, graphPinnedInCas, backingFileExists, w1State, w2State,
                   sb1StoppedFlag, sb1DropPending, sb2KilledBySb1Drop, overlayCollision,
                   vcpuBlockedOnFault, faultOutcome, kernelMappedP1, bitmapMarkedP1>>

Sb1DropRuns ==
    /\ sb1DropPending = TRUE
    /\ sb1DropPending' = FALSE
    /\ IF ~sb1StoppedFlag /\ dev0Owner = "sb2"
       THEN \* Buggy: calls STOP_DEV/DEL_DEV on recycled dev_id=0 owned by sb2!
            /\ dev0Owner' = "Free"
            /\ sb2KilledBySb1Drop' = TRUE
       ELSE UNCHANGED <<dev0Owner, sb2KilledBySb1Drop>>
    /\ UNCHANGED <<graphActive, graphLeases, graphPinnedInCas, backingFileExists, w1State, w2State,
                   sb1StoppedFlag, overlayCollision, vcpuBlockedOnFault, faultOutcome,
                   kernelMappedP1, bitmapMarkedP1>>

\* 3. CoW overlay creation for distinct sandboxes "a/b" and "a:b"
CreateSecondCowOverlay ==
    /\ ~overlayCollision
    /\ IF Buggy
       THEN overlayCollision' = TRUE  \* Both sanitize to "a_b.cow.overlay" & truncate(true)!
       ELSE overlayCollision' = FALSE \* Fixed: appends deterministic hash suffix of sandbox_id
    /\ UNCHANGED <<graphActive, graphLeases, graphPinnedInCas, backingFileExists, w1State, w2State,
                   dev0Owner, sb1StoppedFlag, sb1DropPending, sb2KilledBySb1Drop,
                   vcpuBlockedOnFault, faultOutcome, kernelMappedP1, bitmapMarkedP1>>

\* 4. UFFD fault resolution: transient I/O error OR partial EEXIST
UffdTransientIoError ==
    /\ faultOutcome = "Pending"
    /\ IF Buggy
       THEN \* Buggy: Ok(_) | Err(_) => {} silently drops fault -> permanent vCPU D-state!
            /\ faultOutcome' = "SilentlyDropped"
            /\ vcpuBlockedOnFault' = TRUE
       ELSE \* Fixed: retries up to cap, then wakes/aborts fault cleanly so vCPU never hangs forever!
            /\ faultOutcome' = "AbortedWoken"
            /\ vcpuBlockedOnFault' = FALSE
    /\ UNCHANGED <<graphActive, graphLeases, graphPinnedInCas, backingFileExists, w1State, w2State,
                   dev0Owner, sb1StoppedFlag, sb1DropPending, sb2KilledBySb1Drop,
                   overlayCollision, kernelMappedP1, bitmapMarkedP1>>

UffdPartialEexist ==
    /\ faultOutcome = "Pending"
    /\ faultOutcome' = "Resolved"
    /\ vcpuBlockedOnFault' = FALSE
    /\ kernelMappedP1' = TRUE
    /\ bitmapMarkedP1' = IF Buggy THEN FALSE ELSE TRUE \* Buggy ignores arg.copy > 0 on EEXIST!
    /\ UNCHANGED <<graphActive, graphLeases, graphPinnedInCas, backingFileExists, w1State, w2State,
                   dev0Owner, sb1StoppedFlag, sb1DropPending, sb2KilledBySb1Drop, overlayCollision>>

Stutter == UNCHANGED vars

Next ==
    \/ W1BeginSlowAcquire
    \/ W2BeginSlowAcquire
    \/ W1FinishAcquire
    \/ W2DuplicateOrFailCleanup
    \/ W1ReleaseBegin
    \/ W1ReleaseFinishOutsideLock
    \/ Sb1ExplicitShutdown
    \/ KernelReallocatesDev0ToSb2
    \/ Sb1DropRuns
    \/ CreateSecondCowOverlay
    \/ UffdTransientIoError
    \/ UffdPartialEexist
    \/ Stutter

Spec == Init /\ [][Next]_vars /\ WF_vars(UffdTransientIoError) /\ WF_vars(UffdPartialEexist)

(* ======================= SAFETY & LIVENESS INVARIANTS ======================= *)

\* U1: An active shared graph MUST ALWAYS remain pinned in CAS and backed on disk
ActiveGraphAlwaysPinnedAndBacked ==
    graphActive => (graphPinnedInCas /\ backingFileExists)

\* U2: Double shutdown/Drop of LinuxUblkBackend must NEVER kill a recycled kernel ublk device
NeverKillRecycledUblkDevice ==
    ~sb2KilledBySb1Drop

\* U3: Distinct sandbox IDs must never collide on CoW overlay file path
NoCowOverlayCollision ==
    ~overlayCollision

\* U4: UFFD must never silently drop a fault leaving vCPU wedged, and bitmap must match kernel
UffdSafety ==
    /\ faultOutcome /= "SilentlyDropped"
    /\ (kernelMappedP1 => bitmapMarkedP1)

\* U5 (Liveness): Every faulted vCPU is eventually unblocked (resolved or cleanly aborted)
VcpuEventuallyUnblocked ==
    <>(~vcpuBlockedOnFault)

=============================================================================
