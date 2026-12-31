#!/usr/bin/env python3
"""Enforce Formal-Verification-Driven Design (FVDD) architectural invariants.

Checks all 5 FVDD rings and 6 orthogonal verification slots (ADR-018):
1. Pure Sans-I/O boundary inside `crates/mabox-core/src/fsm/`:
   Forbids wall-clock time, filesystem/network/process/env I/O, async/await,
   non-deterministic hash maps (`HashMap`/`HashSet`/`RandomState`), locks/interior
   mutability, and `unsafe` outside `#[cfg(test)]`.
2. Verification completeness:
   Every FSM module under `crates/mabox-core/src/fsm/` (other than `mod.rs`) must
   implement `PureStateMachine` (`check_invariants`) and run `bfs_verify` in tests.
3. Master Invariant Ledger (`formal/invariants.md`):
   Verifies Safety (`INV-S*`), Liveness (`INV-L*`), and Security (`INV-SEC*`)
   invariants are documented and non-empty.
4. Paired TLA+ model discipline:
   Every `formal/tla/*.tla` specification must have both a hardened `<Model>.cfg`
   (`Buggy = FALSE`) and a pre-fix counterexample config `bugs/<Model>_Buggy.cfg`
   (`Buggy = TRUE`).
5. Lean 4 unbounded proof hygiene (`formal/lean/`):
   Verifies `MaboxProofs.lean`, all `MaboxProofs/*.lean`, and `NegativeCheck.lean`
   exist and contain zero `sorry` or custom `axiom` declarations.
6. Ring 4 verification crate (`crates/mabox-verify/`):
   Verifies `publish = false` and all 6 verification slot test suites exist.
7. Production delegation:
   Verifies production shells across all 11 stateful crates (`mabox-core`,
   `mabox-control`, `mabox-storage`, `mabox-proxy`, `mabox-guest-agent`,
   `mabox-vfs`, `mabox-vm-shim`, `mabox-ublk`, `mabox-uffd`, `mabox-workspace`,
   `mabox-node`) actively delegate to the pure `fsm` kernel so verified
   transitions remain the single source of truth.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
FSM_DIR = ROOT / "crates" / "mabox-core" / "src" / "fsm"
TLA_DIR = ROOT / "formal" / "tla"
LEAN_DIR = ROOT / "formal" / "lean"
INVARIANTS_LEDGER = ROOT / "formal" / "invariants.md"
VERIFY_CRATE = ROOT / "crates" / "mabox-verify"

FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("wall-clock SystemTime", re.compile(r"\bSystemTime\b")),
    ("monotonic Instant", re.compile(r"\bInstant\b")),
    ("filesystem I/O (std::fs)", re.compile(r"\bstd::fs\b")),
    ("network I/O (std::net)", re.compile(r"\bstd::net\b")),
    ("process spawning (std::process)", re.compile(r"\bstd::process\b")),
    ("OS threads (std::thread)", re.compile(r"\bstd::thread\b")),
    ("process env (std::env)", re.compile(r"\bstd::env\b")),
    ("async runtime (tokio)", re.compile(r"\btokio::")),
    ("non-deterministic HashMap", re.compile(r"\bHashMap\b")),
    ("non-deterministic HashSet", re.compile(r"\bHashSet\b")),
    ("randomized hasher RandomState", re.compile(r"\bRandomState\b")),
    ("unsafe block/fn", re.compile(r"\bunsafe\b")),
    ("async fn", re.compile(r"\basync\s+fn\b")),
    ("await point", re.compile(r"\.await\b")),
    ("mutable global static", re.compile(r"\bstatic\s+mut\b")),
    ("locking Mutex", re.compile(r"\bMutex\b")),
    ("locking RwLock", re.compile(r"\bRwLock\b")),
    ("interior mutability RefCell", re.compile(r"\bRefCell\b")),
    (
        "atomic interior mutability",
        re.compile(r"\bAtomic(?:Bool|U8|U16|U32|U64|Usize|I8|I16|I32|I64|Isize|Ptr)\b"),
    ),
)


def strip_comments_and_strings(source: str) -> str:
    """Remove // and /* */ comments and string literals to avoid false positives."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if i + 1 < n and source[i] == "/" and source[i + 1] == "*":
                    depth += 1
                    i += 2
                elif i + 1 < n and source[i] == "*" and source[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if source[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        if ch == '"':
            out.append('"')
            i += 1
            while i < n:
                if source[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if source[i] == '"':
                    out.append('"')
                    i += 1
                    break
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def split_prod_code(source: str) -> str:
    """Return the portion of a Rust file before `#[cfg(test)]`."""
    match = re.search(r"^\s*#\[cfg\(test\)\]", source, flags=re.MULTILINE)
    if match:
        return source[: match.start()]
    return source


def check_fsm_purity(errors: list[str]) -> int:
    if not FSM_DIR.is_dir():
        errors.append(f"missing FVDD pure FSM directory: {FSM_DIR.relative_to(ROOT)}")
        return 0
    files = sorted(FSM_DIR.rglob("*.rs"))
    if not files:
        errors.append("no Rust modules found under crates/mabox-core/src/fsm/")
        return 0

    for path in files:
        rel = path.relative_to(ROOT).as_posix()
        raw = path.read_text(encoding="utf-8")
        prod = strip_comments_and_strings(split_prod_code(raw))
        for label, pattern in FORBIDDEN_PATTERNS:
            for hit in pattern.finditer(prod):
                line_no = prod.count("\n", 0, hit.start()) + 1
                errors.append(
                    f"{rel}:{line_no}: forbidden impure construct ({label}) inside pure FVDD core"
                )
        if path.name != "mod.rs":
            is_ilvm_fvdd = raw.lstrip().startswith("// @generated by ILVM (--layout fvdd)")
            if is_ilvm_fvdd:
                if path.name == "invariants.rs" and "fn check_invariants(" not in prod:
                    errors.append(
                        f"{rel}: generated ILVM FVDD invariants.rs must define check_invariants()"
                    )
                continue
            if not re.search(r"\bimpl(?:<[^>]+>)?\s+PureStateMachine\s+for\b", prod):
                errors.append(f"{rel}: FSM module must implement PureStateMachine")
            if "fn check_invariants(" not in prod:
                errors.append(f"{rel}: FSM module must define check_invariants()")
            if "bfs_verify::" not in raw:
                errors.append(f"{rel}: FSM module must include an exhaustive bfs_verify test")
    return len(files)


def check_invariants_ledger(errors: list[str]) -> int:
    if not INVARIANTS_LEDGER.is_file():
        errors.append("missing master invariant ledger: formal/invariants.md")
        return 0
    text = INVARIANTS_LEDGER.read_text(encoding="utf-8")
    ids = set(re.findall(r"\bINV-(?:S|L|SEC)\d+\b", text))
    for prefix in ("INV-S", "INV-L", "INV-SEC"):
        if not any(i.startswith(prefix) for i in ids):
            errors.append(f"formal/invariants.md: missing any {prefix}* invariants")
    return len(ids)


def check_tla_pairs(errors: list[str]) -> int:
    if not TLA_DIR.is_dir():
        errors.append(f"missing TLA+ directory: {TLA_DIR.relative_to(ROOT)}")
        return 0
    tla_files = sorted(TLA_DIR.glob("*.tla"))
    if not tla_files:
        errors.append("no .tla specifications found under formal/tla/")
        return 0
    for tla in tla_files:
        stem = tla.stem
        fixed_cfg = TLA_DIR / f"{stem}.cfg"
        buggy_cfg = TLA_DIR / "bugs" / f"{stem}_Buggy.cfg"
        if not fixed_cfg.is_file():
            errors.append(
                f"formal/tla/{stem}.tla: missing hardened config {fixed_cfg.relative_to(ROOT)}"
            )
        elif not re.search(
            r"^\s*Buggy\s*=\s*FALSE\b", fixed_cfg.read_text(encoding="utf-8"), flags=re.MULTILINE
        ):
            errors.append(f"{fixed_cfg.relative_to(ROOT)}: hardened config must set Buggy = FALSE")
        if not buggy_cfg.is_file():
            errors.append(
                f"formal/tla/{stem}.tla: missing counterexample config {buggy_cfg.relative_to(ROOT)}"
            )
        elif not re.search(
            r"^\s*Buggy\s*=\s*TRUE\b", buggy_cfg.read_text(encoding="utf-8"), flags=re.MULTILINE
        ):
            errors.append(
                f"{buggy_cfg.relative_to(ROOT)}: counterexample config must set Buggy = TRUE"
            )
    return len(tla_files)


def check_lean_proofs(errors: list[str]) -> int:
    proof_root = LEAN_DIR / "MaboxProofs.lean"
    proof_dir = LEAN_DIR / "MaboxProofs"
    neg_file = LEAN_DIR / "NegativeCheck.lean"
    if not proof_root.is_file() or not proof_dir.is_dir():
        errors.append("missing Lean 4 unbounded proof suite under formal/lean/MaboxProofs/")
        return 0
    if not neg_file.is_file():
        errors.append("missing Lean 4 anti-vacuity check: formal/lean/NegativeCheck.lean")

    lean_files = sorted(proof_dir.glob("*.lean"))
    if not lean_files:
        errors.append("no .lean proof modules found under formal/lean/MaboxProofs/")
        return 0
    for lf in [proof_root, *lean_files]:
        text = lf.read_text(encoding="utf-8")
        if re.search(r"(?:^\s*axiom\b|\bsorry\b)", text, flags=re.MULTILINE):
            errors.append(
                f"{lf.relative_to(ROOT)}: forbidden 'sorry' or custom 'axiom' in Lean 4 proof"
            )
    return len(lean_files)


def check_verify_crate(errors: list[str]) -> int:
    cargo_toml = VERIFY_CRATE / "Cargo.toml"
    if not cargo_toml.is_file():
        errors.append("missing Ring 4 verification crate: crates/mabox-verify/Cargo.toml")
        return 0
    toml_text = cargo_toml.read_text(encoding="utf-8")
    if "publish = false" not in toml_text:
        errors.append("crates/mabox-verify/Cargo.toml must set `publish = false`")

    required_suites = (
        "bolero_parsers.rs",
        "kani_proofs.rs",
        "lean4_drt.rs",
        "shuttle_concurrency.rs",
        "crash_fs.rs",
        "db_isolation_elle.rs",
        "cancel_safety_and_trace.rs",
        "dst_swarm.rs",
        "esr_liveness.rs",
        "kernel_escape_contracts.rs",
    )
    for suite in required_suites:
        path = VERIFY_CRATE / "tests" / suite
        if not path.is_file():
            errors.append(f"missing Ring 4 verification suite: {path.relative_to(ROOT)}")

    deep_wf = ROOT / ".github" / "workflows" / "fvdd-deep.yml"
    bolero_src = VERIFY_CRATE / "tests" / "bolero_parsers.rs"
    if deep_wf.is_file() and bolero_src.is_file():
        wf_text = deep_wf.read_text(encoding="utf-8")
        bolero_text = bolero_src.read_text(encoding="utf-8")
        for target in re.findall(r"\b(bolero_[a-z0-9_]+)\b", wf_text):
            if target == "bolero_parsers":
                continue
            if f"fn {target}(" not in bolero_text:
                errors.append(
                    f".github/workflows/fvdd-deep.yml: Bolero target `{target}` not found in crates/mabox-verify/tests/bolero_parsers.rs"
                )
    return len(required_suites)


def check_production_delegation(errors: list[str]) -> int:
    expected_refs = (
        ("crates/mabox-core/src/isolation.rs", "fsm::policy::"),
        ("crates/mabox-core/src/cache.rs", "NvmeCachePoolState"),
        ("crates/mabox-control/src/lib.rs", "evaluate_node_event_transition"),
        ("crates/mabox-control/src/lib.rs", "validate_node_event_fences"),
        ("crates/mabox-control/src/lib.rs", "validate_exec_running_for_completion"),
        ("crates/mabox-control/src/lib.rs", "can_acquire_autoscaler_lease"),
        ("crates/mabox-control/src/lib.rs", "can_commit_autoscaler_state"),
        ("crates/mabox-control/src/lib.rs", "can_create_rollout_on_pool"),
        ("crates/mabox-control/src/lib.rs", "evaluate_checkpoint_delete_event"),
        ("crates/mabox-control/src/lib.rs", "evaluate_gpu_checkpoint_compat"),
        ("crates/mabox-control/src/lib.rs", "evaluate_gpu_host_surplus_admission"),
        ("crates/mabox-control/src/checkpoints.rs", "evaluate_checkpoint_delete_pins"),
        ("crates/mabox-control/src/checkpoints.rs", "evaluate_checkpoint_resolvable"),
        ("crates/mabox-control/src/auth.rs", "mabox_core::fsm::policy::"),
        ("crates/mabox-control/src/lsm_store.rs", "evaluate_node_event_transition"),
        ("crates/mabox-control/src/lsm_store.rs", "validate_node_event_fences"),
        ("crates/mabox-control/src/lsm_store.rs", "validate_exec_running_for_completion"),
        ("crates/mabox-control/src/lsm_store.rs", "can_acquire_autoscaler_lease"),
        ("crates/mabox-control/src/lsm_store.rs", "can_commit_autoscaler_state"),
        ("crates/mabox-control/src/lsm_store.rs", "evaluate_checkpoint_delete_event"),
        ("crates/mabox-control/src/lsm_store.rs", "evaluate_checkpoint_delete_pins"),
        ("crates/mabox-control/src/lsm_store.rs", "IdemSlotFsm::transition"),
        ("crates/mabox-control/src/lsm_store.rs", "CommitWaiterFsm::transition"),
        ("crates/mabox-control/src/sqlite_store.rs", "CommitWaiterFsm::transition"),
        ("crates/mabox-control/src/migrations.rs", "SchemaLedgerFsm::step"),
        ("crates/mabox-control/src/migrations.rs", "validate_expand_migration_sql"),
        ("crates/mabox-control/src/quotas.rs", "TokenBucketState"),
        ("crates/mabox-control/src/normalized_postgres.rs", "compute_autoscaler_lease_expiry"),
        (
            "crates/mabox-control/src/normalized_postgres.rs",
            "evaluate_checkpoint_delete_event",
        ),
        ("crates/mabox-control/src/normalized_ops.rs", "validate_node_event_fences"),
        ("crates/mabox-control/src/normalized_ops.rs", "evaluate_checkpoint_resolvable"),
        ("crates/mabox-control/src/releases.rs", "evaluate_node_rollback_action"),
        ("crates/mabox-control/src/releases.rs", "compute_remaining_wave_drain_budget"),
        ("crates/mabox-control/src/k8s_rollout.rs", "allows_k8s_sync_mutation"),
        ("crates/mabox-control/src/k8s_rollout.rs", "is_sandbox_blocking_node_delete"),
        ("crates/mabox-control/src/autoscaler.rs", "evaluate_booting_vm_grace"),
        ("crates/mabox-control/src/autoscaler.rs", "evaluate_node_scale_down"),
        ("crates/mabox-control/src/services.rs", "clamp_observed_timestamp"),
        ("crates/mabox-control/src/services.rs", "evaluate_service_demand_scaling"),
        ("crates/mabox-control/src/services.rs", "should_destroy_replica"),
        ("crates/mabox-control/src/services.rs", "should_emit_activity_heartbeat"),
        ("crates/mabox-control/src/http_server.rs", "evaluate_replica_health_sync"),
        ("crates/mabox-control/src/http_server.rs", "DrainBarrierFsm::transition"),
        ("crates/mabox-control/src/http_server.rs", "evaluate_gpu_checkpoint_compat"),
        ("crates/mabox-control/src/templates.rs", "validate_template_build_event"),
        ("crates/mabox-control/src/templates.rs", "validate_incremental_template_parent"),
        ("crates/mabox-control/src/templates.rs", "check_template_lineage_acyclic"),
        ("crates/mabox-control/src/templates.rs", "is_template_pinned_by_active_incremental_build"),
        ("crates/mabox-control/src/live_relay.rs", "LiveExecStreamBudgetState"),
        ("crates/mabox-control/src/live_relay.rs", "RelaySlotFsm"),
        ("crates/mabox-storage/src/lib.rs", "can_evict_local_blob"),
        ("crates/mabox-storage/src/lib.rs", "SharedNvmeCacheBudget"),
        ("crates/mabox-storage/src/pack.rs", "evaluate_exchange_writer_fence"),
        ("crates/mabox-storage/src/pack.rs", "evaluate_pack_stage_admission"),
        ("crates/mabox-storage/src/upload_queue.rs", "UploadQueueState"),
        ("crates/mabox-storage/src/upload_queue.rs", "evaluate_upload_attempt"),
        ("crates/mabox-storage/src/peer.rs", "InFlightFetchFsm::transition"),
        ("crates/mabox-storage/src/peer.rs", "rank_cache_nodes_hrw"),
        ("crates/mabox-storage/src/writeback.rs", "Tier2WriteBackFsm::step"),
        ("crates/mabox-storage/src/writeback.rs", "evaluate_writeback_eviction_guard"),
        ("crates/mabox-storage/src/writeback.rs", "evaluate_replica_prune_guard"),
        ("crates/mabox-storage/src/writeback.rs", "evaluate_chain_quorum_ack"),
        ("crates/mabox-storage/src/writeback.rs", "is_orphan_temp_sweep_eligible"),
        ("crates/mabox-control/src/exchanges.rs", "evaluate_exchange_writer_fence"),
        ("crates/mabox-control/src/networks.rs", "evaluate_mesh_dns_query"),
        ("crates/mabox-control/src/networks.rs", "is_valid_mesh_ipv6_ula_address"),
        ("crates/mabox-proxy/src/lib.rs", "mabox_core::fsm::policy::"),
        ("crates/mabox-proxy/src/lib.rs", "evaluate_upstream_route_decision"),
        ("crates/mabox-proxy/src/upstream.rs", "evaluate_upstream_route_decision"),
        ("crates/mabox-proxy/src/private_mesh.rs", "evaluate_mesh_dns_query"),
        ("crates/mabox-proxy/src/private_mesh.rs", "evaluate_mesh_flow"),
        ("crates/mabox-proxy/src/private_mesh.rs", "InFlightFetchFsm::transition"),
        ("crates/mabox-proxy/src/ingress_tunnel.rs", "EdgeStreamOpenFsm::step"),
        ("crates/mabox-proxy/src/ingress_tunnel.rs", "evaluate_tunnel_stream_open"),
        ("crates/mabox-proxy/src/ingress_tunnel.rs", "MuxStreamFlowState"),
        ("crates/mabox-proxy/src/ingress_tunnel.rs", "DrainBarrierFsm::transition"),
        ("crates/mabox-proxy/src/service_router.rs", "select_weighted_revision_index"),
        ("crates/mabox-proxy/src/service_router.rs", "compute_local_soft_cap"),
        ("crates/mabox-proxy/src/service_router.rs", "TenantKeepAlivePoolState"),
        ("crates/mabox-proxy/src/service_router.rs", "should_emit_activity_heartbeat"),
        ("crates/mabox-proxy/src/parking.rs", "WsParkingFsm::step"),
        ("crates/mabox-proxy/src/parking.rs", "PgParkingFsm::step"),
        ("crates/mabox-proxy/src/edge_proxy.rs", "parse_service_auth_mode"),
        ("crates/mabox-proxy/src/edge_proxy.rs", "service_claim_tenant_matches"),
        ("crates/mabox-proxy/src/edge_proxy.rs", "DrainBarrierFsm::transition"),
        ("crates/mabox-proxy/src/edge_proxy.rs", "InFlightFetchFsm::transition"),
        ("crates/mabox-proxy/src/edge_proxy.rs", "evaluate_dormant_edge_route"),
        ("crates/mabox-proxy/src/edge_agent.rs", "classify_edge_agent_intent"),
        ("crates/mabox-guest-agent/src/vfs_bridge.rs", "GuestVfsBridgeFsm::step"),
        ("crates/mabox-guest-agent/src/lib.rs", "GuestServiceProcessState"),
        ("crates/mabox-vm-shim/src/supervisor.rs", "NodeSupervisorFsm::step"),
        ("crates/mabox-vm-shim/src/lib.rs", "ShimLifecycleState"),
        ("crates/mabox-vfs/src/engine.rs", "VfsFenceFsm"),
        ("crates/mabox-vfs/src/engine.rs", "VfsStagingState"),
        ("crates/mabox-vfs/src/engine.rs", "WriteHandlePhase"),
        ("crates/mabox-vfs/src/cache.rs", "TenantScopeAuthTable"),
        ("crates/mabox-vfs/src/cache.rs", "TenantChunkLruState"),
        ("crates/mabox-vfs/src/cache.rs", "SharedNvmeCacheBudget"),
        ("crates/mabox-vfs/src/cache.rs", "is_metadata_cache_fresh"),
        ("crates/mabox-ublk/src/lease.rs", "UblkGraphLeaseFsm::step"),
        ("crates/mabox-ublk/src/rootfs.rs", "UblkGenRollFsm::step"),
        ("crates/mabox-ublk/src/backend.rs", "InFlightFetchFsm::transition"),
        ("crates/mabox-ublk/src/linux_ublk.rs", "UblkDeviceLifecycle"),
        ("crates/mabox-uffd/src/lib.rs", "UffdFaultFsm::step"),
        ("crates/mabox-uffd/src/lib.rs", "evaluate_partial_op_pages"),
        ("crates/mabox-uffd/src/lib.rs", "evaluate_uffd_replay_schedule"),
        ("crates/mabox-workspace/src/patch.rs", "PatchHunkFsm::transition"),
        ("crates/mabox-workspace/src/engine.rs", "resolve_worktree_rollback_target"),
        ("crates/mabox-workspace/src/engine.rs", "evaluate_merge_apply_outcome"),
        ("crates/mabox-workspace/src/engine.rs", "evaluate_sync_commit_advance"),
        ("crates/mabox-workspace/src/engine.rs", "evaluate_worktree_remove_guard"),
        ("crates/mabox-oci/src/unpack.rs", "OciPathContainmentFsm::step"),
        ("crates/mabox-oci/src/registry.rs", "validate_oci_sha256_digest"),
        ("crates/mabox-oci/src/registry.rs", "verify_oci_digest_match"),
        ("crates/mabox-node/src/lib.rs", "validate_node_command_fence"),
        ("crates/mabox-node/src/lib.rs", "advance_recorded_fence"),
        ("crates/mabox-node/src/lib.rs", "evaluate_lease_phase"),
        ("crates/mabox-node/src/lib.rs", "RuntimeInstancePhase"),
        ("crates/mabox-node/src/lib.rs", "AsyncReaperBudgetFsm"),
        ("crates/mabox-node/src/vz.rs", "VzSlotTableState"),
        ("crates/mabox-node/src/vz.rs", "RuntimeInstancePhase"),
        ("crates/mabox-node/src/vz.rs", "evaluate_block_volume_mount_action"),
        ("crates/mabox-cli/src/docker_api.rs", "evaluate_docker_host_config_admission"),
        ("crates/mabox-cli/src/docker_api.rs", "evaluate_stop_ack_barrier"),
        ("crates/mabox-cli/src/compose.rs", "evaluate_compose_topological_order"),
        ("crates/mabox-cli/src/migrate.rs", "evaluate_migration_compat"),
        ("crates/mabox-cli/src/migrate.rs", "CrossPlaneMigrationFsm::step"),
        ("crates/mabox-node/src/crun.rs", "RuntimeInstancePhase"),
        ("crates/mabox-node/src/crun.rs", "evaluate_crun_rootfs_strategy"),
        ("crates/mabox-node/src/gvisor.rs", "RuntimeInstancePhase"),
        ("crates/mabox-node/src/gvisor.rs", "evaluate_gvisor_rootfs_strategy"),
        ("crates/mabox-node/src/engine_kit/erofs_fscache.rs", "CachefilesDemandFsm::step"),
        ("crates/mabox-node/src/engine_kit/erofs_fscache.rs", "ErofsDomainLeaseFsm::step"),
        ("crates/mabox-node/src/isolate.rs", "RuntimeInstancePhase"),
        ("crates/mabox-node/src/linux_ns.rs", "RuntimeInstancePhase"),
        ("crates/mabox-node/src/wsl.rs", "RuntimeInstancePhase"),
        ("crates/mabox-node/src/preemption.rs", "PreemptionLatchState"),
        ("crates/mabox-node/src/cpu_pinning.rs", "GroupedResourcePoolState"),
        ("crates/mabox-node/src/gvisor.rs", "allocate_exclusive_from_pool"),
        ("crates/mabox-node/src/gvisor.rs", "GpuCheckpointFsm"),
        ("crates/mabox-node/src/gvisor.rs", "evaluate_gpu_checkpoint_compat"),
        ("crates/mabox-node/src/tap_network.rs", "NetworkSlotPoolState"),
        ("crates/mabox-node/src/tap_network.rs", "TapSlotSecurityPhase"),
        ("crates/mabox-node/src/tap_network.rs", "is_mesh_blocked_host_or_metadata_ip"),
        ("crates/mabox-node/src/engine_kit/net_pool.rs", "NetworkSlotPoolState"),
        ("crates/mabox-node/src/engine_kit/async_cas.rs", "UploadQueueState"),
        ("crates/mabox-node/src/dormant_fs.rs", "DormantLifecycleState"),
        ("crates/mabox-node/src/worker.rs", "evaluate_worker_poll_capacity"),
        ("crates/mabox-node/src/worker.rs", "evaluate_worker_active_fence"),
        ("crates/mabox-node/src/worker.rs", "CompletedOpCacheState"),
        ("crates/mabox-node/src/worker.rs", "should_prepare_worker_upgrade_on_shutdown"),
        ("crates/mabox-node/src/worker.rs", "evaluate_adaptive_poll_wait_ms"),
        (
            "crates/mabox-node/src/worker.rs",
            "should_destroy_paused_sandbox_for_local_checkpoint_delete",
        ),
        ("crates/mabox-node/src/worker.rs", "evaluate_drain_sandbox_action"),
        ("crates/mabox-node/src/worker.rs", "IdleReclaimState"),
        ("crates/mabox-node/src/engine_kit/resources.rs", "evaluate_ksm_guardrail"),
        ("crates/mabox-node/src/engine_kit/resources.rs", "compute_sandbox_swap_max_bytes"),
        ("crates/mabox-node/src/peer_server.rs", "InFlightFetchFsm::transition"),
        ("crates/mabox-dcs/src/store.rs", "evaluate_serve_guard"),
        ("crates/mabox-dcs/src/store.rs", "evaluate_cas_precondition"),
        ("crates/mabox-dcs/src/store.rs", "is_record_ttl_expired"),
        ("crates/mabox-dcs/src/coordinator.rs", "DcsTakeoverFsm::transition"),
        ("crates/mabox-dcs/src/coordinator.rs", "evaluate_standby_takeover"),
        ("crates/mabox-dcs/src/coordinator.rs", "compute_local_lease_deadline_ms"),
        ("crates/mabox-control/src/lib.rs", "evaluate_anti_affinity_candidate"),
        ("crates/mabox-control/src/lsm_store.rs", "evaluate_anti_affinity_candidate"),
        ("crates/mabox-control/src/normalized_ops.rs", "evaluate_anti_affinity_candidate"),
        ("crates/mabox-control/src/postgres_ha.rs", "PgPromotionFsm::transition"),
        ("crates/mabox-control/src/pg_notify.rs", "PgNotifyBusFsm::step"),
        ("crates/mabox-wal/src/state_machine.rs", "QuorumWalShardFsm::step"),
        ("crates/mabox-ublk/src/quorum_wal.rs", "QuorumWalWriterFsm::step"),
    )
    for rel_path, token in expected_refs:
        full = ROOT / rel_path
        if not full.is_file() or token not in full.read_text(encoding="utf-8"):
            errors.append(f"{rel_path}: expected production delegation to `{token}`")
    return len(expected_refs)


def main() -> int:
    errors: list[str] = []
    fsm_count = check_fsm_purity(errors)
    inv_count = check_invariants_ledger(errors)
    tla_count = check_tla_pairs(errors)
    lean_count = check_lean_proofs(errors)
    suite_count = check_verify_crate(errors)
    delegation_count = check_production_delegation(errors)
    if errors:
        for err in errors:
            print(f"error: {err}", file=sys.stderr)
        return 1
    print(
        f"FVDD structural check passed: {fsm_count} pure Sans-I/O FSM modules, "
        f"{inv_count} numbered invariants, {tla_count} paired TLA+ models, "
        f"{lean_count} Lean 4 proof modules, {suite_count} Ring-4 verify suites, "
        f"{delegation_count} production delegations verified"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
