---------------------- MODULE ServerlessServiceControl ----------------------
(*
 * TLA+ Formal Model 4: Multi-Tenant Serverless Services, Replicas, Clock Isolation & Auth
 *
 * Models the implicit state machines spanning:
 *   - crates/mabox-control/src/services.rs     (ServiceRegistryHub, ServiceDemandAggregator,
 *                                               compute_reconcile_plan)
 *   - crates/mabox-control/src/http_server.rs  (handle_upsert_service_replica,
 *                                               handle_service_scale_demand,
 *                                               reconcile_services_tick_with_grace, delete_service)
 *   - crates/mabox-proxy/src/service_router.rs (hard_concurrency CAS)
 *   - crates/mabox-proxy/src/edge_proxy.rs     (handle_service_http_request auth_mode)
 *)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Buggy

ASSUME Buggy \in BOOLEAN

Tenants       == {"tA", "tB"}
ReplicaStates == {"None", "Starting", "Ready", "Draining", "Unhealthy", "Removed"}
SandboxStates == {"None", "Running", "Paused", "Stopped"}
AuthModes     == {"bearer_token", "hmac_preview", "unknown_future_mode"}

VARIABLES
    \* Tenant A owns service svcA with sandbox "sb-shared-name"
    replicaOwner,       \* "tA" | "tB" | "NONE"
    replicaState,       \* ReplicaStates
    sandboxState,       \* SandboxStates (underlying sandbox of Tenant A's replica)
    sandboxExistsInDb,  \* BOOLEAN (leaked orphan witness)
    svcAExists,         \* BOOLEAN
    \* Reconcile concurrency (max_replicas = 1)
    reconcileInFlight,  \* 0..2
    provisionedCount,   \* 0..2
    \* Demand clock & grace window
    serverNow,          \* 10..20
    tADemandActive,     \* BOOLEAN
    tADemandExpiredByB, \* BOOLEAN witness
    \* ServiceRouter hard_concurrency = 1
    inflightCount,      \* 0..2
    \* Edge auth bypass witness
    unauthRequestAdmitted

vars == <<
    replicaOwner, replicaState, sandboxState, sandboxExistsInDb, svcAExists,
    reconcileInFlight, provisionedCount,
    serverNow, tADemandActive, tADemandExpiredByB,
    inflightCount, unauthRequestAdmitted
>>

TypeOK ==
    /\ replicaOwner \in {"tA", "tB", "NONE"}
    /\ replicaState \in ReplicaStates
    /\ sandboxState \in SandboxStates
    /\ sandboxExistsInDb \in BOOLEAN
    /\ svcAExists \in BOOLEAN
    /\ reconcileInFlight \in 0..2
    /\ provisionedCount \in 0..2
    /\ serverNow \in 10..20
    /\ tADemandActive \in BOOLEAN
    /\ tADemandExpiredByB \in BOOLEAN
    /\ inflightCount \in 0..2
    /\ unauthRequestAdmitted \in BOOLEAN

Init ==
    /\ replicaOwner = "tA"
    /\ replicaState = "Ready"
    /\ sandboxState = "Running"
    /\ sandboxExistsInDb = TRUE
    /\ svcAExists = TRUE
    /\ reconcileInFlight = 0
    /\ provisionedCount = 1
    /\ serverNow = 10
    /\ tADemandActive = TRUE
    /\ tADemandExpiredByB = FALSE
    /\ inflightCount = 0
    /\ unauthRequestAdmitted = FALSE

\* 1. Tenant B calls POST /v1/services/svcB/replicas with Tenant A's sandbox_id
TenantBUpsertReplicaCollision ==
    /\ svcAExists
    /\ replicaOwner = "tA"
    /\ IF Buggy
       THEN \* Buggy: replicas map keyed only by sandbox_id (not (tenant, sandbox_id))
            replicaOwner' = "tB"
       ELSE \* Fixed: keyed by (tenant, sandbox_id) + ownership check -> tA untouched
            replicaOwner' = "tA"
    /\ UNCHANGED <<replicaState, sandboxState, sandboxExistsInDb, svcAExists,
                   reconcileInFlight, provisionedCount, serverNow, tADemandActive,
                   tADemandExpiredByB, inflightCount, unauthRequestAdmitted>>

\* 2. Tenant B sends POST /v1/services/svcB/scale-demand with forged observed_unix_ms = u64::MAX
TenantBForgedClockScaleDemand ==
    /\ tADemandActive = TRUE
    /\ IF Buggy
       THEN \* Buggy: trusts req.observed_unix_ms as global reconcile_services_tick(now)!
            /\ tADemandActive' = FALSE
            /\ tADemandExpiredByB' = TRUE
       ELSE \* Fixed: always uses authoritative server clock unix_now_ms()
            /\ tADemandActive' = TRUE
            /\ tADemandExpiredByB' = FALSE
    /\ UNCHANGED <<replicaOwner, replicaState, sandboxState, sandboxExistsInDb, svcAExists,
                   reconcileInFlight, provisionedCount, serverNow, inflightCount,
                   unauthRequestAdmitted>>

\* 3. Underlying sandbox gets autopaused or stopped while replica is Ready
SandboxGetsPausedOrStopped ==
    /\ sandboxState = "Running"
    /\ sandboxState' = "Paused"
    /\ UNCHANGED <<replicaOwner, replicaState, sandboxExistsInDb, svcAExists,
                   reconcileInFlight, provisionedCount, serverNow, tADemandActive,
                   tADemandExpiredByB, inflightCount, unauthRequestAdmitted>>

\* Pass 1 reconciliation syncs replicaState with sandboxState
ReconcilePass1SyncHealth ==
    /\ sandboxState = "Paused"
    /\ replicaState = "Ready"
    /\ IF Buggy
       THEN \* Buggy: _ => {} leaves Ready replica pointing to Paused sandbox forever!
            replicaState' = "Ready"
       ELSE \* Fixed: transitions Ready -> Paused/Unhealthy so Edge stops routing to it
            replicaState' = "Unhealthy"
    /\ UNCHANGED <<replicaOwner, sandboxState, sandboxExistsInDb, svcAExists,
                   reconcileInFlight, provisionedCount, serverNow, tADemandActive,
                   tADemandExpiredByB, inflightCount, unauthRequestAdmitted>>

\* 4. DELETE /v1/services/svcA must destroy underlying sandboxes (no orphan leak)
DeleteServiceA ==
    /\ svcAExists = TRUE
    /\ svcAExists' = FALSE
    /\ replicaState' = "Removed"
    /\ IF Buggy
       THEN \* Buggy: deletes in-memory service only; never destroys sandbox in ControlRepository!
            sandboxExistsInDb' = sandboxExistsInDb
       ELSE \* Fixed: destroys underlying sandboxes before removing service
            /\ sandboxExistsInDb' = FALSE
            /\ sandboxState' = "Stopped"
    /\ UNCHANGED <<replicaOwner, reconcileInFlight, provisionedCount, serverNow,
                   tADemandActive, tADemandExpiredByB, inflightCount, unauthRequestAdmitted>>
    /\ (Buggy => UNCHANGED sandboxState)

\* 5. Concurrent reconcile ticks racing past max_replicas = 1 (when scaling 0 -> 1)
ResetToZeroForScaleUp ==
    /\ svcAExists = TRUE
    /\ provisionedCount = 1
    /\ reconcileInFlight = 0
    /\ sandboxState = "Paused"
    /\ replicaState = "Unhealthy"
    /\ provisionedCount' = 0
    /\ replicaState' = "None"
    /\ UNCHANGED <<replicaOwner, sandboxState, sandboxExistsInDb, svcAExists,
                   reconcileInFlight, serverNow, tADemandActive, tADemandExpiredByB,
                   inflightCount, unauthRequestAdmitted>>

StartReconcileScaleUp ==
    /\ svcAExists = TRUE
    /\ provisionedCount = 0
    /\ IF Buggy
       THEN \* Buggy: no single-flight mutex -> 2 concurrent ticks both plan +1!
            reconcileInFlight < 2
       ELSE \* Fixed: single-flight mutex serializes reconcile ticks
            reconcileInFlight = 0
    /\ reconcileInFlight' = reconcileInFlight + 1
    /\ UNCHANGED <<replicaOwner, replicaState, sandboxState, sandboxExistsInDb, svcAExists,
                   provisionedCount, serverNow, tADemandActive, tADemandExpiredByB,
                   inflightCount, unauthRequestAdmitted>>

FinishReconcileScaleUp ==
    /\ reconcileInFlight > 0
    /\ provisionedCount < 2
    /\ reconcileInFlight' = reconcileInFlight - 1
    /\ provisionedCount' = provisionedCount + 1
    /\ replicaState' = "Ready"
    /\ sandboxState' = "Running"
    /\ UNCHANGED <<replicaOwner, sandboxExistsInDb, svcAExists, serverNow,
                   tADemandActive, tADemandExpiredByB, inflightCount, unauthRequestAdmitted>>

\* 6. ServiceRouter concurrent select_replica with hard_concurrency = 1
RouteRequestAdmit ==
    /\ replicaState = "Ready"
    /\ IF Buggy
       THEN \* Buggy: load() then fetch_add(1) without CAS allows 2 concurrent requests!
            inflightCount < 2
       ELSE \* Fixed: CAS loop strictly enforces inflightCount < hard_cap (1)
            inflightCount < 1
    /\ inflightCount' = inflightCount + 1
    /\ UNCHANGED <<replicaOwner, replicaState, sandboxState, sandboxExistsInDb, svcAExists,
                   reconcileInFlight, provisionedCount, serverNow, tADemandActive,
                   tADemandExpiredByB, unauthRequestAdmitted>>

RouteRequestComplete ==
    /\ inflightCount > 0
    /\ inflightCount' = inflightCount - 1
    /\ UNCHANGED <<replicaOwner, replicaState, sandboxState, sandboxExistsInDb, svcAExists,
                   reconcileInFlight, provisionedCount, serverNow, tADemandActive,
                   tADemandExpiredByB, unauthRequestAdmitted>>

\* 7. Unauthenticated / invalid-token request hitting Edge service auth_mode
UntrustedAuthAttempt(mode) ==
    /\ mode \in AuthModes
    /\ IF Buggy
       THEN \* Buggy: bearer_token accepts any header, hmac_preview skips verify, unknown fails open!
            unauthRequestAdmitted' = TRUE
       ELSE \* Fixed: validates signature/token and fails closed on unknown auth_mode
            unauthRequestAdmitted' = FALSE
    /\ UNCHANGED <<replicaOwner, replicaState, sandboxState, sandboxExistsInDb, svcAExists,
                   reconcileInFlight, provisionedCount, serverNow, tADemandActive,
                   tADemandExpiredByB, inflightCount>>

Stutter == UNCHANGED vars

Next ==
    \/ TenantBUpsertReplicaCollision
    \/ TenantBForgedClockScaleDemand
    \/ SandboxGetsPausedOrStopped
    \/ ReconcilePass1SyncHealth
    \/ DeleteServiceA
    \/ ResetToZeroForScaleUp
    \/ StartReconcileScaleUp
    \/ FinishReconcileScaleUp
    \/ RouteRequestAdmit
    \/ RouteRequestComplete
    \/ \E m \in AuthModes : UntrustedAuthAttempt(m)
    \/ Stutter

Spec == Init /\ [][Next]_vars /\ WF_vars(ReconcilePass1SyncHealth)

(* ======================= SAFETY & LIVENESS INVARIANTS ======================= *)

\* SV1: Tenant B can never hijack Tenant A's replica
TenantReplicaIsolation ==
    svcAExists => replicaOwner = "tA"

\* SV2: Client-supplied clock from Tenant B can never expire Tenant A's demand
ClockIsolation ==
    ~tADemandExpiredByB

\* SV3: Deleting a service leaves zero orphaned sandboxes
NoOrphanSandboxAfterDelete ==
    ~svcAExists => ~sandboxExistsInDb

\* SV4: Single-flight reconcile never exceeds max_replicas (1)
MaxReplicasRespected ==
    provisionedCount <= 1

\* SV5: ServiceRouter CAS strictly enforces hard_concurrency (1)
HardConcurrencyStrict ==
    inflightCount <= 1

\* SV6: Edge service auth_mode fails closed on invalid tokens & unknown modes
FailClosedServiceAuth ==
    ~unauthRequestAdmitted

\* SV7 (Liveness): A Paused sandbox's Ready replica is eventually marked Unhealthy
NoPermanentZombieReadyReplica ==
    []((sandboxState = "Paused" /\ replicaState = "Ready") => <>(replicaState /= "Ready"))

=============================================================================
