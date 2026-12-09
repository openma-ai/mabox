---------------------- MODULE ProxyTunnelResumeDrain ----------------------
(*
 * TLA+ Formal Model 6: MaboxMux Reverse Tunnel, Auto-Resume Coalescing,
 * Edge Drain, Auth, & Protocol-Aware Connection Parking (Issue #95)
 *
 * Models the state machines spanning:
 *   - crates/mabox-proxy/src/ingress_tunnel.rs (FRAME_OPEN/RST vs dial race,
 *                                               open_raw_stream cancellation,
 *                                               run_inbound_stream_pump blocked write,
 *                                               DormantLocal optional fence bypass)
 *   - crates/mabox-proxy/src/edge_proxy.rs     (coalesce_auto_resume leader cancel wedge,
 *                                               graceful_shutdown drain_notify lost wakeup,
 *                                               heartbeat resurrection after DELETE /v1/edge)
 *   - crates/mabox-proxy/src/preview_token.rs  (claims.tenant & empty claims.pool bypass)
 *   - crates/mabox-core/src/fsm/tunnel/parking.rs & crates/mabox-proxy/src/parking.rs
 *                                              (WebSocket hibernation & PostgreSQL v3
 *                                               idle-session parking, zero wake-on-FIN/Close,
 *                                               clean boundary guard, pause-vs-wake race,
 *                                               and zero leaked parked sockets on drain)
 *)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Buggy

ASSUME Buggy \in BOOLEAN

VARIABLES
    \* Multiplexed stream 42 (Edge -> Worker)
    edgeStreamState,     \* "Idle" | "PendingOpen" | "Open" | "Cancelled"
    workerDialState,     \* "Idle" | "Dialing" | "Open" | "Closed"
    workerGuardHeld,     \* BOOLEAN (ActiveStreamGuard)
    rstInFlight,         \* BOOLEAN (FRAME_RST on wire)
    inboundPumpBlocked,  \* BOOLEAN (mux_write blocked on slow backend)
    \* Auto-resume leader/waiter coalescing
    resumeEntryState,    \* "None" | "LeaderActive" | "Done"
    resumeWaiterWaiting, \* BOOLEAN
    resumeWedged,        \* BOOLEAN witness
    \* Edge graceful drain & heartbeat
    edgeDrainState,      \* "Healthy" | "Draining" | "Stopped"
    edgeRegisteredInCp,  \* BOOLEAN
    edgeHeartbeatInFlight, \* BOOLEAN
    edgeActiveStreams,   \* 0..1
    drainNotifyArmed,    \* BOOLEAN (pinned .enable() before checking active_streams == 0)
    drainLostWakeup,     \* BOOLEAN witness
    \* Auth / Fencing
    crossTenantAllowed,  \* BOOLEAN witness (claims.tenant ignored)
    dormantUnfenced,     \* BOOLEAN witness (req_fence_token = None bypass)
    \* Protocol-aware Connection Parking (Issue #95: WS Hibernation & PG v3 Hold)
    parkedConnState,     \* "ActiveClean" | "ActiveUnsafeBoundary" | "Parked" | "Waking" | "Closed"
    parkedSandboxState,  \* "Running" | "Pausing" | "Paused"
    parkedSlotHeld,      \* BOOLEAN (ParkedConnectionGuard gauge held in edge proxy)
    parkedActivityHeld,  \* BOOLEAN (connection emits recent_activity blocking autopause)
    parkedWakeOnFin,     \* BOOLEAN witness (paused sandbox woken by FIN/Close/Terminate/oversized)
    parkedUnsafeBoundary,\* BOOLEAN witness (parked mid-SQL tx 'T'/'E' or mid-WS fragment)
    parkedPauseWakeRace  \* BOOLEAN witness (autopause raced with active/waking connection)

coreVars == <<
    edgeStreamState, workerDialState, workerGuardHeld, rstInFlight, inboundPumpBlocked,
    resumeEntryState, resumeWaiterWaiting, resumeWedged,
    edgeDrainState, edgeRegisteredInCp, edgeHeartbeatInFlight, edgeActiveStreams,
    drainNotifyArmed, drainLostWakeup,
    crossTenantAllowed, dormantUnfenced
>>

parkingVars == <<
    parkedConnState, parkedSandboxState, parkedSlotHeld, parkedActivityHeld,
    parkedWakeOnFin, parkedUnsafeBoundary, parkedPauseWakeRace
>>

vars == <<
    edgeStreamState, workerDialState, workerGuardHeld, rstInFlight, inboundPumpBlocked,
    resumeEntryState, resumeWaiterWaiting, resumeWedged,
    edgeDrainState, edgeRegisteredInCp, edgeHeartbeatInFlight, edgeActiveStreams,
    drainNotifyArmed, drainLostWakeup,
    crossTenantAllowed, dormantUnfenced,
    parkedConnState, parkedSandboxState, parkedSlotHeld, parkedActivityHeld,
    parkedWakeOnFin, parkedUnsafeBoundary, parkedPauseWakeRace
>>

TypeOK ==
    /\ edgeStreamState \in {"Idle", "PendingOpen", "Open", "Cancelled"}
    /\ workerDialState \in {"Idle", "Dialing", "Open", "Closed"}
    /\ workerGuardHeld \in BOOLEAN
    /\ rstInFlight \in BOOLEAN
    /\ inboundPumpBlocked \in BOOLEAN
    /\ resumeEntryState \in {"None", "LeaderActive", "Done"}
    /\ resumeWaiterWaiting \in BOOLEAN
    /\ resumeWedged \in BOOLEAN
    /\ edgeDrainState \in {"Healthy", "Draining", "Stopped"}
    /\ edgeRegisteredInCp \in BOOLEAN
    /\ edgeHeartbeatInFlight \in BOOLEAN
    /\ edgeActiveStreams \in 0..1
    /\ drainNotifyArmed \in BOOLEAN
    /\ drainLostWakeup \in BOOLEAN
    /\ crossTenantAllowed \in BOOLEAN
    /\ dormantUnfenced \in BOOLEAN
    /\ parkedConnState \in {"ActiveClean", "ActiveUnsafeBoundary", "Parked", "Waking", "Closed"}
    /\ parkedSandboxState \in {"Running", "Pausing", "Paused"}
    /\ parkedSlotHeld \in BOOLEAN
    /\ parkedActivityHeld \in BOOLEAN
    /\ parkedWakeOnFin \in BOOLEAN
    /\ parkedUnsafeBoundary \in BOOLEAN
    /\ parkedPauseWakeRace \in BOOLEAN

Init ==
    /\ edgeStreamState = "Idle"
    /\ workerDialState = "Idle"
    /\ workerGuardHeld = FALSE
    /\ rstInFlight = FALSE
    /\ inboundPumpBlocked = FALSE
    /\ resumeEntryState = "None"
    /\ resumeWaiterWaiting = FALSE
    /\ resumeWedged = FALSE
    /\ edgeDrainState = "Healthy"
    /\ edgeRegisteredInCp = TRUE
    /\ edgeHeartbeatInFlight = TRUE
    /\ edgeActiveStreams = 1
    /\ drainNotifyArmed = FALSE
    /\ drainLostWakeup = FALSE
    /\ crossTenantAllowed = FALSE
    /\ dormantUnfenced = FALSE
    /\ parkedConnState = "ActiveClean"
    /\ parkedSandboxState = "Running"
    /\ parkedSlotHeld = FALSE
    /\ parkedActivityHeld = TRUE
    /\ parkedWakeOnFin = FALSE
    /\ parkedUnsafeBoundary = FALSE
    /\ parkedPauseWakeRace = FALSE

\* 1. Edge opens stream 42; worker begins async backend dial holding ActiveStreamGuard
EdgeSendOpen ==
    /\ edgeStreamState = "Idle"
    /\ workerDialState = "Idle"
    /\ edgeStreamState' = "PendingOpen"
    /\ workerDialState' = "Dialing"
    /\ workerGuardHeld' = TRUE
    /\ UNCHANGED <<rstInFlight, inboundPumpBlocked, resumeEntryState, resumeWaiterWaiting,
                   resumeWedged, edgeDrainState, edgeRegisteredInCp, edgeHeartbeatInFlight,
                   edgeActiveStreams, drainNotifyArmed, drainLostWakeup,
                   crossTenantAllowed, dormantUnfenced>>
    /\ UNCHANGED parkingVars

\* 2. Edge times out or cancels open_raw_stream future -> sends FRAME_RST
EdgeCancelOrTimeoutOpen ==
    /\ edgeStreamState = "PendingOpen"
    /\ edgeStreamState' = "Cancelled"
    /\ rstInFlight' = TRUE
    /\ UNCHANGED <<workerDialState, workerGuardHeld, inboundPumpBlocked, resumeEntryState,
                   resumeWaiterWaiting, resumeWedged, edgeDrainState, edgeRegisteredInCp,
                   edgeHeartbeatInFlight, edgeActiveStreams, drainNotifyArmed, drainLostWakeup,
                   crossTenantAllowed, dormantUnfenced>>
    /\ UNCHANGED parkingVars

\* 3. Worker receives FRAME_RST while backend dial is STILL in flight (F-1.1!)
WorkerRecvRstDuringDial ==
    /\ rstInFlight = TRUE
    /\ workerDialState = "Dialing"
    /\ rstInFlight' = FALSE
    /\ IF Buggy
       THEN \* Buggy: stream_id=42 not yet in `streams` map -> FRAME_RST silently dropped!
            /\ workerDialState' = "Dialing"
            /\ workerGuardHeld' = TRUE
       ELSE \* Fixed: stream_id=42 registered in `streams`/pending-cancel map BEFORE dial
            /\ workerDialState' = "Closed"
            /\ workerGuardHeld' = FALSE
    /\ UNCHANGED <<edgeStreamState, inboundPumpBlocked, resumeEntryState, resumeWaiterWaiting,
                   resumeWedged, edgeDrainState, edgeRegisteredInCp, edgeHeartbeatInFlight,
                   edgeActiveStreams, drainNotifyArmed, drainLostWakeup,
                   crossTenantAllowed, dormantUnfenced>>
    /\ UNCHANGED parkingVars

\* 4. Worker finishes backend dial
WorkerFinishDial ==
    /\ workerDialState = "Dialing"
    /\ IF edgeStreamState = "PendingOpen"
       THEN /\ workerDialState' = "Open"
            /\ edgeStreamState' = "Open"
            /\ workerGuardHeld' = TRUE
       ELSE \* Edge already cancelled & RST was dropped in Buggy mode -> worker leaks stream forever!
            /\ workerDialState' = "Open"
            /\ edgeStreamState' = edgeStreamState
            /\ workerGuardHeld' = TRUE
    /\ UNCHANGED <<rstInFlight, inboundPumpBlocked, resumeEntryState, resumeWaiterWaiting,
                   resumeWedged, edgeDrainState, edgeRegisteredInCp, edgeHeartbeatInFlight,
                   edgeActiveStreams, drainNotifyArmed, drainLostWakeup,
                   crossTenantAllowed, dormantUnfenced>>
    /\ UNCHANGED parkingVars

\* 5. Inbound pump blocks on slow backend write, then tunnel tears down (F-1.3!)
InboundPumpStallAndTeardown ==
    /\ workerDialState = "Open"
    /\ edgeStreamState = "Open"
    /\ ~inboundPumpBlocked
    /\ IF Buggy
       THEN \* Buggy: mux_write.write_all doesn't select! on slot.closed -> leaks ActiveStreamGuard!
            /\ inboundPumpBlocked' = TRUE
            /\ edgeStreamState' = "Cancelled"
            /\ workerDialState' = "Open"
            /\ workerGuardHeld' = TRUE
       ELSE \* Fixed: select! on slot.closed/window_notify cancels blocked write and drops guard
            /\ inboundPumpBlocked' = FALSE
            /\ edgeStreamState' = "Cancelled"
            /\ workerDialState' = "Closed"
            /\ workerGuardHeld' = FALSE
    /\ UNCHANGED <<rstInFlight, resumeEntryState, resumeWaiterWaiting, resumeWedged,
                   edgeDrainState, edgeRegisteredInCp, edgeHeartbeatInFlight,
                   edgeActiveStreams, drainNotifyArmed, drainLostWakeup,
                   crossTenantAllowed, dormantUnfenced>>
    /\ UNCHANGED parkingVars

\* 6. Auto-resume coalescing: Leader starts, Waiter joins, Leader future is cancelled (F-2.3!)
ResumeLeaderStarts ==
    /\ resumeEntryState = "None"
    /\ resumeEntryState' = "LeaderActive"
    /\ resumeWaiterWaiting' = TRUE
    /\ UNCHANGED <<edgeStreamState, workerDialState, workerGuardHeld, rstInFlight,
                   inboundPumpBlocked, resumeWedged, edgeDrainState, edgeRegisteredInCp,
                   edgeHeartbeatInFlight, edgeActiveStreams, drainNotifyArmed, drainLostWakeup,
                   crossTenantAllowed, dormantUnfenced>>
    /\ UNCHANGED parkingVars

ResumeLeaderCancelled ==
    /\ resumeEntryState = "LeaderActive"
    /\ IF Buggy
       THEN \* Buggy: no Drop guard -> state.resuming stays occupied forever; waiters wedge!
            /\ resumeEntryState' = "LeaderActive"
            /\ resumeWedged' = TRUE
            /\ resumeWaiterWaiting' = TRUE
       ELSE \* Fixed: Drop guard removes entry, marks done, and notifies all waiters!
            /\ resumeEntryState' = "None"
            /\ resumeWedged' = FALSE
            /\ resumeWaiterWaiting' = FALSE
    /\ UNCHANGED <<edgeStreamState, workerDialState, workerGuardHeld, rstInFlight,
                   inboundPumpBlocked, edgeDrainState, edgeRegisteredInCp, edgeHeartbeatInFlight,
                   edgeActiveStreams, drainNotifyArmed, drainLostWakeup,
                   crossTenantAllowed, dormantUnfenced>>
    /\ UNCHANGED parkingVars

\* 7. Edge graceful shutdown: begin_drain -> deregister -> wait active_streams == 0 (F-2.6!)
EdgeBeginDrain ==
    /\ edgeDrainState = "Healthy"
    /\ edgeDrainState' = "Draining"
    /\ edgeRegisteredInCp' = FALSE
    /\ drainNotifyArmed' = IF Buggy THEN FALSE ELSE TRUE \* Fixed pins & .enable()s Notified!
    /\ UNCHANGED <<edgeStreamState, workerDialState, workerGuardHeld, rstInFlight,
                   inboundPumpBlocked, resumeEntryState, resumeWaiterWaiting, resumeWedged,
                   edgeHeartbeatInFlight, edgeActiveStreams, drainLostWakeup,
                   crossTenantAllowed, dormantUnfenced>>
    /\ UNCHANGED parkingVars

\* In-flight heartbeat arrives at control plane AFTER DELETE /v1/edge/{id}
InFlightHeartbeatArrives ==
    /\ edgeHeartbeatInFlight = TRUE
    /\ edgeDrainState = "Draining"
    /\ edgeHeartbeatInFlight' = FALSE
    /\ IF Buggy
       THEN \* Buggy: no draining-epoch check -> resurrects deregistered edge in CP!
            edgeRegisteredInCp' = TRUE
       ELSE \* Fixed: heartbeat task aborts / CP rejects heartbeat for draining edge or sends draining=true
            edgeRegisteredInCp' = FALSE
    /\ UNCHANGED <<edgeStreamState, workerDialState, workerGuardHeld, rstInFlight,
                   inboundPumpBlocked, resumeEntryState, resumeWaiterWaiting, resumeWedged,
                   edgeDrainState, edgeActiveStreams, drainNotifyArmed, drainLostWakeup,
                   crossTenantAllowed, dormantUnfenced>>
    /\ UNCHANGED parkingVars

LastEdgeStreamExits ==
    /\ edgeDrainState = "Draining"
    /\ edgeActiveStreams = 1
    /\ (Buggy \/ ~parkedSlotHeld) \* Fixed requires parked sockets to close cleanly before Stopped
    /\ edgeActiveStreams' = 0
    /\ IF drainNotifyArmed
       THEN /\ edgeDrainState' = "Stopped"
            /\ drainLostWakeup' = FALSE
       ELSE \* Buggy: unpinned Notified missed notify_waiters() -> 120s drain hang!
            /\ edgeDrainState' = "Draining"
            /\ drainLostWakeup' = TRUE
    /\ UNCHANGED <<edgeStreamState, workerDialState, workerGuardHeld, rstInFlight,
                   inboundPumpBlocked, resumeEntryState, resumeWaiterWaiting, resumeWedged,
                   edgeRegisteredInCp, edgeHeartbeatInFlight, drainNotifyArmed,
                   crossTenantAllowed, dormantUnfenced>>
    /\ UNCHANGED parkingVars

\* 8. Cross-tenant token replay & unfenced DormantLocal stream open (F-1.5, F-2.2!)
CrossTenantReplayAndDormantOpen ==
    /\ ~crossTenantAllowed
    /\ ~dormantUnfenced
    /\ IF Buggy
       THEN /\ crossTenantAllowed' = TRUE
            /\ dormantUnfenced' = TRUE
       ELSE /\ crossTenantAllowed' = FALSE
            /\ dormantUnfenced' = FALSE
    /\ UNCHANGED <<edgeStreamState, workerDialState, workerGuardHeld, rstInFlight,
                   inboundPumpBlocked, resumeEntryState, resumeWaiterWaiting, resumeWedged,
                   edgeDrainState, edgeRegisteredInCp, edgeHeartbeatInFlight, edgeActiveStreams,
                   drainNotifyArmed, drainLostWakeup>>
    /\ UNCHANGED parkingVars

\* 9. Protocol-Aware Connection Parking (Issue #95: WebSocket Hibernation & PG v3 Hold)

\* 9a. Connection enters/exits an unsafe protocol boundary (SQL ReadyForQuery('T'/'E') or WS fragment)
ParkingToggleUnsafeBoundary ==
    /\ parkedSandboxState = "Running"
    /\ \/ /\ parkedConnState = "ActiveClean"
          /\ parkedConnState' = "ActiveUnsafeBoundary"
       \/ /\ parkedConnState = "ActiveUnsafeBoundary"
          /\ parkedConnState' = "ActiveClean"
    /\ UNCHANGED <<parkedSandboxState, parkedSlotHeld, parkedActivityHeld,
                   parkedWakeOnFin, parkedUnsafeBoundary, parkedPauseWakeRace>>
    /\ UNCHANGED coreVars

\* 9b. Idle timeout attempts to park the client socket and detach upstream
ParkingIdleTimeout ==
    /\ parkedSandboxState = "Running"
    /\ edgeDrainState = "Healthy"
    /\ \/ /\ parkedConnState = "ActiveClean"
          /\ parkedConnState' = "Parked"
          /\ parkedSlotHeld' = TRUE
          /\ parkedActivityHeld' = FALSE
          /\ UNCHANGED <<parkedSandboxState, parkedWakeOnFin, parkedUnsafeBoundary,
                         parkedPauseWakeRace>>
       \/ /\ Buggy
          /\ parkedConnState = "ActiveUnsafeBoundary"
          \* Buggy: ignores SQL tx 'T'/'E' or WS fragmented frame and parks mid-boundary!
          /\ parkedConnState' = "Parked"
          /\ parkedSlotHeld' = TRUE
          /\ parkedActivityHeld' = FALSE
          /\ parkedUnsafeBoundary' = TRUE
          /\ UNCHANGED <<parkedSandboxState, parkedWakeOnFin, parkedPauseWakeRace>>
    /\ UNCHANGED coreVars

\* 9c. Backend sandbox begins autopause once no active/waking connection emits heartbeats
ParkingAutopauseBegin ==
    /\ parkedSandboxState = "Running"
    /\ IF Buggy
       THEN \* Buggy: autopause races ahead while active/waking activity is still held!
            /\ parkedSandboxState' = "Pausing"
            /\ parkedPauseWakeRace' = (parkedPauseWakeRace \/ parkedActivityHeld)
       ELSE \* Fixed: autopause only engages when parkedActivityHeld == FALSE
            /\ ~parkedActivityHeld
            /\ parkedSandboxState' = "Pausing"
            /\ parkedPauseWakeRace' = parkedPauseWakeRace
    /\ UNCHANGED <<parkedConnState, parkedSlotHeld, parkedActivityHeld,
                   parkedWakeOnFin, parkedUnsafeBoundary>>
    /\ UNCHANGED coreVars

\* 9d. Backend sandbox finishes pausing (Pausing -> Paused)
ParkingAutopauseComplete ==
    /\ parkedSandboxState = "Pausing"
    /\ parkedSandboxState' = "Paused"
    /\ UNCHANGED <<parkedConnState, parkedSlotHeld, parkedActivityHeld,
                   parkedWakeOnFin, parkedUnsafeBoundary, parkedPauseWakeRace>>
    /\ UNCHANGED coreVars

\* 9e. Proxy natively handles WS Ping -> Pong while Parked without waking backend
ParkingProxyPingPong ==
    /\ parkedConnState = "Parked"
    /\ UNCHANGED vars

\* 9f. Client sends Close / Terminate / TCP FIN / oversized wake payload while Parked
ParkingDisconnectOrCloseOrOversized ==
    /\ parkedConnState = "Parked"
    /\ IF Buggy
       THEN \* Buggy: wakes paused sandbox on FIN/Close and leaks parked slot!
            /\ parkedConnState' = "Closed"
            /\ parkedSlotHeld' = TRUE
            /\ parkedActivityHeld' = FALSE
            /\ parkedWakeOnFin' = (parkedWakeOnFin \/ parkedSandboxState # "Running")
            /\ parkedSandboxState' = "Running"
       ELSE \* Fixed: immediate fail-closed cleanup with ZERO wake and ZERO leaked slot!
            /\ parkedConnState' = "Closed"
            /\ parkedSlotHeld' = FALSE
            /\ parkedActivityHeld' = FALSE
            /\ parkedWakeOnFin' = parkedWakeOnFin
            /\ parkedSandboxState' = parkedSandboxState
    /\ UNCHANGED <<parkedUnsafeBoundary, parkedPauseWakeRace>>
    /\ UNCHANGED coreVars

\* 9g. Bounded wake payload arrives while Parked -> immediately registers activity & enters Waking
ParkingWakePayloadArrives ==
    /\ parkedConnState = "Parked"
    /\ edgeDrainState = "Healthy"
    /\ parkedConnState' = "Waking"
    /\ parkedSlotHeld' = FALSE
    /\ parkedActivityHeld' = TRUE
    /\ UNCHANGED <<parkedSandboxState, parkedWakeOnFin, parkedUnsafeBoundary, parkedPauseWakeRace>>
    /\ UNCHANGED coreVars

\* 9h. Coalesced auto-resume completes after Pausing settles -> backend Running & upstream reattached
ParkingWakeComplete ==
    /\ parkedConnState = "Waking"
    /\ parkedSandboxState \in {"Running", "Paused"}
    /\ parkedSandboxState' = "Running"
    /\ parkedConnState' = "ActiveClean"
    /\ parkedActivityHeld' = TRUE
    /\ parkedSlotHeld' = FALSE
    /\ UNCHANGED <<parkedWakeOnFin, parkedUnsafeBoundary, parkedPauseWakeRace>>
    /\ UNCHANGED coreVars

\* 9i. Edge graceful drain tears down parked sockets immediately without waking paused backend
ParkingEdgeDrainClosesParked ==
    /\ edgeDrainState = "Draining"
    /\ parkedConnState = "Parked"
    /\ IF Buggy
       THEN \* Buggy: leaves parked socket slot leaked during drain!
            /\ parkedConnState' = "Closed"
            /\ parkedSlotHeld' = TRUE
            /\ parkedActivityHeld' = FALSE
       ELSE \* Fixed: releases parked slot cleanly with zero wake!
            /\ parkedConnState' = "Closed"
            /\ parkedSlotHeld' = FALSE
            /\ parkedActivityHeld' = FALSE
    /\ UNCHANGED <<parkedSandboxState, parkedWakeOnFin, parkedUnsafeBoundary, parkedPauseWakeRace>>
    /\ UNCHANGED coreVars

Stutter == UNCHANGED vars

Next ==
    \/ EdgeSendOpen
    \/ EdgeCancelOrTimeoutOpen
    \/ WorkerRecvRstDuringDial
    \/ WorkerFinishDial
    \/ InboundPumpStallAndTeardown
    \/ ResumeLeaderStarts
    \/ ResumeLeaderCancelled
    \/ EdgeBeginDrain
    \/ InFlightHeartbeatArrives
    \/ LastEdgeStreamExits
    \/ CrossTenantReplayAndDormantOpen
    \/ ParkingToggleUnsafeBoundary
    \/ ParkingIdleTimeout
    \/ ParkingAutopauseBegin
    \/ ParkingAutopauseComplete
    \/ ParkingProxyPingPong
    \/ ParkingDisconnectOrCloseOrOversized
    \/ ParkingWakePayloadArrives
    \/ ParkingWakeComplete
    \/ ParkingEdgeDrainClosesParked
    \/ Stutter

Spec == Init /\ [][Next]_vars

(* ======================= SAFETY INVARIANTS ======================= *)

\* P1: Cancelled edge stream must never leave worker Open & leaking ActiveStreamGuard
NoLeakedWorkerStream ==
    (edgeStreamState = "Cancelled" /\ ~rstInFlight /\ workerDialState = "Open") => ~workerGuardHeld

\* P2: Cancelled auto-resume leader must never permanently wedge waiters
NoAutoResumeWedge ==
    ~resumeWedged

\* P3: Draining edge must never suffer lost wakeup or be resurrected by in-flight heartbeat
EdgeDrainSafety ==
    /\ ~drainLostWakeup
    /\ (edgeDrainState \in {"Draining", "Stopped"} => ~edgeRegisteredInCp)

\* P4: Tenant claims and DormantLocal fence tokens must be enforced fail-closed
StrictProxyAuthAndFence ==
    /\ ~crossTenantAllowed
    /\ ~dormantUnfenced

\* P5: Protocol-aware connection parking safety (Issue #95)
ConnectionParkingSafety ==
    /\ ~parkedUnsafeBoundary
    /\ ~parkedWakeOnFin
    /\ ~parkedPauseWakeRace
    /\ (parkedConnState = "Parked" => (~parkedActivityHeld /\ parkedSlotHeld))
    /\ (parkedConnState = "Waking" => (parkedActivityHeld /\ ~parkedSlotHeld))
    /\ (parkedConnState = "Closed" => (~parkedSlotHeld /\ ~parkedActivityHeld))
    /\ (edgeDrainState = "Stopped" => ~parkedSlotHeld)

=============================================================================
