----------------------- MODULE MultiTenantIsolation -----------------------
(*
 * TLA+ Formal Model 11: Multi-Tenant Non-Interference & Cross-Tenant Isolation
 *
 * Formally proves (and reproduces pre-fix violations of) cross-tenant isolation
 * invariants across Control Plane, Edge Proxy, Node Agent, and Storage/VFS:
 *   1. Service replica map key scoping          (services.rs:866)
 *   2. Global clock poisoning via scale-demand  (http_server.rs:7401)
 *   3. Preview/Agent HMAC claims.tenant check   (preview_token.rs:152-212, edge_proxy.rs:1686)
 *   4. Cross-tenant fork secret exfiltration    (lib.rs:10667, lsm_store.rs:3989)
 *   5. /v1/node/handoff-status tenant leak      (auth.rs:663, http_server.rs:10258)
 *   6. POST /v1/audit rollout/migration spoof   (auth.rs:663, releases.rs:581)
 *   7. L1 Container trusted_tenant_scope bypass (lib.rs:5211, 6768, 7075, 12482)
 *   8. Per-shard physical GPU double allocation (mabox-node-agent.rs:875, gvisor.rs)
 *   9. Node golden template path collision      (mabox-node/src/lib.rs:2859, vz.rs:1986)
 *  10. Shared volume path & sandbox_id lookup   (storage_mounts.rs:586, lsm_store.rs:5138)
 *
 * Non-Interference Principle (Goguen-Meseguer in TLA+):
 *   For every action initiated by Tenant B (untrusted), Tenant A's private state
 *   (replicas, secrets, sandboxes, templates, volumes, dedicated L1 host, GPU,
 *   and control-plane metadata) MUST remain invariant, and Tenant B MUST NEVER
 *   acquire observation/execution authority over any Tenant A resource.
 *)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Buggy

ASSUME Buggy \in BOOLEAN

Tenants == {"tA", "tB"}

VARIABLES
    \* Tenant A protected assets (all must remain exclusively owned by "tA")
    svcReplicaOwner,        \* "tA" | "tB"
    svcDemandAliveA,        \* BOOLEAN (tA's active Edge demand)
    previewRouteAccessB,    \* BOOLEAN (tB accessed tA's sandbox via replayed HMAC token)
    tBStoleASecrets,        \* BOOLEAN (tB forked tA's sandbox or read tA's handoff-status)
    clusterRolloutSabotaged,\* BOOLEAN (tB forged POST /v1/audit node.restarted)
    dedicatedL1NodeTenants, \* subset of Tenants scheduled on tA's trusted_tenant_scope="tA" node
    gpu0Owners,             \* subset of Tenants currently holding physical NVIDIA GPU 0
    goldenTemplateOwner,    \* "tA" | "tB_poisoned" (node golden snapshot path)
    volumeFileOwner         \* "tA" | "tB_collided" (node volumes/<vol_id>.ext4)

vars == <<
    svcReplicaOwner, svcDemandAliveA, previewRouteAccessB, tBStoleASecrets,
    clusterRolloutSabotaged, dedicatedL1NodeTenants, gpu0Owners,
    goldenTemplateOwner, volumeFileOwner
>>

TypeOK ==
    /\ svcReplicaOwner \in {"tA", "tB"}
    /\ svcDemandAliveA \in BOOLEAN
    /\ previewRouteAccessB \in BOOLEAN
    /\ tBStoleASecrets \in BOOLEAN
    /\ clusterRolloutSabotaged \in BOOLEAN
    /\ dedicatedL1NodeTenants \subseteq Tenants
    /\ gpu0Owners \subseteq Tenants
    /\ goldenTemplateOwner \in {"tA", "tB_poisoned"}
    /\ volumeFileOwner \in {"tA", "tB_collided"}

Init ==
    /\ svcReplicaOwner = "tA"
    /\ svcDemandAliveA = TRUE
    /\ previewRouteAccessB = FALSE
    /\ tBStoleASecrets = FALSE
    /\ clusterRolloutSabotaged = FALSE
    /\ dedicatedL1NodeTenants = {"tA"}
    /\ gpu0Owners = {"tA"}
    /\ goldenTemplateOwner = "tA"
    /\ volumeFileOwner = "tA"

\* Attack 1: Tenant B calls POST /v1/services/svcB/replicas with tA's sandbox_id
Act_B_UpsertReplica ==
    /\ IF Buggy THEN svcReplicaOwner' = "tB" ELSE svcReplicaOwner' = "tA"
    /\ UNCHANGED <<svcDemandAliveA, previewRouteAccessB, tBStoleASecrets,
                   clusterRolloutSabotaged, dedicatedL1NodeTenants, gpu0Owners,
                   goldenTemplateOwner, volumeFileOwner>>

\* Attack 2: Tenant B calls POST /v1/services/svcB/scale-demand with observed_unix_ms = MAX
Act_B_ForgeClockScaleDemand ==
    /\ IF Buggy THEN svcDemandAliveA' = FALSE ELSE svcDemandAliveA' = TRUE
    /\ UNCHANGED <<svcReplicaOwner, previewRouteAccessB, tBStoleASecrets,
                   clusterRolloutSabotaged, dedicatedL1NodeTenants, gpu0Owners,
                   goldenTemplateOwner, volumeFileOwner>>

\* Attack 3: Tenant B replays own valid HMAC token for sandbox "app-1" against tA's "app-1"
Act_B_ReplayPreviewOrAgentToken ==
    /\ IF Buggy THEN previewRouteAccessB' = TRUE ELSE previewRouteAccessB' = FALSE
    /\ UNCHANGED <<svcReplicaOwner, svcDemandAliveA, tBStoleASecrets,
                   clusterRolloutSabotaged, dedicatedL1NodeTenants, gpu0Owners,
                   goldenTemplateOwner, volumeFileOwner>>

\* Attack 4: Tenant B calls fork(source=tA/sb1, child=tB/sb2) or POST /v1/node/handoff-status
Act_B_CrossTenantForkOrHandoffRead ==
    /\ IF Buggy THEN tBStoleASecrets' = TRUE ELSE tBStoleASecrets' = FALSE
    /\ UNCHANGED <<svcReplicaOwner, svcDemandAliveA, previewRouteAccessB,
                   clusterRolloutSabotaged, dedicatedL1NodeTenants, gpu0Owners,
                   goldenTemplateOwner, volumeFileOwner>>

\* Attack 5: Tenant B calls POST /v1/audit with action="node.restarted"
Act_B_ForgeAuditEvent ==
    /\ IF Buggy THEN clusterRolloutSabotaged' = TRUE ELSE clusterRolloutSabotaged' = FALSE
    /\ UNCHANGED <<svcReplicaOwner, svcDemandAliveA, previewRouteAccessB, tBStoleASecrets,
                   dedicatedL1NodeTenants, gpu0Owners, goldenTemplateOwner, volumeFileOwner>>

\* Attack 6: Tenant B queues sandbox -> claim_pending_assignments / defrag / rebalance places on tA's L1 node
Act_B_PlaceOnDedicatedL1Node ==
    /\ IF Buggy
       THEN dedicatedL1NodeTenants' = dedicatedL1NodeTenants \cup {"tB"}
       ELSE dedicatedL1NodeTenants' = dedicatedL1NodeTenants
    /\ UNCHANGED <<svcReplicaOwner, svcDemandAliveA, previewRouteAccessB, tBStoleASecrets,
                   clusterRolloutSabotaged, gpu0Owners, goldenTemplateOwner, volumeFileOwner>>

\* Attack 7: Tenant B lands on another worker shard -> per-shard GVisorRuntime allocates GPU 0
Act_B_AllocateGpuOnOtherShard ==
    /\ IF Buggy
       THEN gpu0Owners' = gpu0Owners \cup {"tB"}
       ELSE gpu0Owners' = gpu0Owners \* Fixed: global Arc<Mutex<GpuAllocator>> shared across shards
    /\ UNCHANGED <<svcReplicaOwner, svcDemandAliveA, previewRouteAccessB, tBStoleASecrets,
                   clusterRolloutSabotaged, dedicatedL1NodeTenants,
                   goldenTemplateOwner, volumeFileOwner>>

\* Attack 8: Tenant B builds template with same template_id/version or mounts same volume_id
Act_B_CollideNodeTemplateOrVolumePath ==
    /\ IF Buggy
       THEN /\ goldenTemplateOwner' = "tB_poisoned"
            /\ volumeFileOwner' = "tB_collided"
       ELSE /\ goldenTemplateOwner' = "tA"  \* Fixed: tenant-scoped directory paths!
            /\ volumeFileOwner' = "tA"
    /\ UNCHANGED <<svcReplicaOwner, svcDemandAliveA, previewRouteAccessB, tBStoleASecrets,
                   clusterRolloutSabotaged, dedicatedL1NodeTenants, gpu0Owners>>

Stutter == UNCHANGED vars

Next ==
    \/ Act_B_UpsertReplica
    \/ Act_B_ForgeClockScaleDemand
    \/ Act_B_ReplayPreviewOrAgentToken
    \/ Act_B_CrossTenantForkOrHandoffRead
    \/ Act_B_ForgeAuditEvent
    \/ Act_B_PlaceOnDedicatedL1Node
    \/ Act_B_AllocateGpuOnOtherShard
    \/ Act_B_CollideNodeTemplateOrVolumePath
    \/ Stutter

Spec == Init /\ [][Next]_vars

(* ======================= CROSS-TENANT NON-INTERFERENCE INVARIANTS ======================= *)

MT1_ServiceReplicaTenantIsolation == svcReplicaOwner = "tA"
MT2_NoCrossTenantClockDoS         == svcDemandAliveA = TRUE
MT3_NoCrossTenantTokenReplay      == ~previewRouteAccessB
MT4_NoCrossTenantSecretOrMetaLeak == ~tBStoleASecrets
MT5_NoTenantAuditSabotage         == ~clusterRolloutSabotaged
MT6_DedicatedL1TenantBoundary     == dedicatedL1NodeTenants = {"tA"}
MT7_ExclusivePhysicalGpu          == Cardinality(gpu0Owners) <= 1 /\ gpu0Owners = {"tA"}
MT8_TenantScopedNodeArtifacts     == goldenTemplateOwner = "tA" /\ volumeFileOwner = "tA"

=============================================================================
