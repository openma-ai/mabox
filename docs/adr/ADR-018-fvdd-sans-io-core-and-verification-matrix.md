# ADR-018: Formal-Verification-Driven Design (FVDD), Pure Sans-I/O Core & 6-Slot Pareto Verification Matrix

- **Status**: Accepted & Fully Implemented (All 5 FVDD Rings & All 6 Pareto Verification Slots Gated in CI)
- **Date**: 2026-12-05
- **Prerequisites**: [ADR-017: TLA+ Formal Verification & Implicit State Machine Hardening](ADR-017-tla-formal-verification-and-state-machine-invariants.md)

## Context

In [ADR-017](ADR-017-tla-formal-verification-and-state-machine-invariants.md), we audited all 16 crates of `mabox`, formalized 11 TLA+ specifications verified with official TLC, and fixed every verified state-machine and cross-tenant isolation bug across the workspace.

However, maintaining mathematical specifications solely outside the Rust codebase creates a structural **Refinement Gap** (model-vs-code drift) and allows future changes to re-introduce I/O, wall-clock nondeterminism, or duplicated ad-hoc guards across our 4 control-plane storage backends (`MemoryStore`, `FileStore`, `SqliteStore`, `LsmStore`, plus `NormalizedPostgresStore`), worker agents, and host-managed VFS.

To make `mabox` permanently **formal-verification-friendly by construction** — without violating our Pareto-frontier rule against overlapping toolchains or adding gratuitous runtime dependencies — we adopt **Formal-Verification-Driven Design (FVDD)**.

## Decision

### 1. Pure Sans-I/O Functional Kernel (`crates/mabox-core/src/fsm/`)

All core state-transition logic lives in pure, deterministic, value-oriented Rust inside `crates/mabox-core/src/fsm/`:

- **Zero I/O & Zero Nondeterminism**: No `SystemTime`, `Instant`, `std::fs`, `std::net`, `std::process`, `std::thread`, `std::env`, `tokio`, `HashMap`, `HashSet`, `RandomState`, `Mutex`, `RwLock`, `RefCell`, `Atomic*`, `async fn`, `.await`, or `unsafe`.
- **Canonical Ordered State**: Every state type uses `BTreeMap` / `BTreeSet` and derives `Clone + Eq + Ord + Hash + Serialize + Deserialize`, enabling deterministic canonical state hashing and direct extraction by both **Stateright / Kani** and **Charon + Aeneas -> Lean 4** (avoiding complex cyclic borrows and interior mutability).
- **Explicit Side Effects**: Transitions implement `PureStateMachine::step(&State, &Event) -> Result<StepOutcome<State, Effect>, Error>`, returning explicit `Effect` intents for the thin impure I/O shell to execute.
- **Type-Level Isolation Boundaries**: `TenantScope`, `TenantScoped<T>`, and `FenceStamp` encode Goguen-Meseguer non-interference and monotonic fencing at the type level.
- **TigerBeetle-Style Production `invariant!`**: `mabox_core::invariant!` remains active in both debug and release builds so impossible safety violations fail fast instead of silently corrupting multi-tenant state.
- **Single Source of Truth**: Production shells (`mabox-control` across `lib.rs`, `auth.rs`, `lsm_store.rs`, `normalized_postgres.rs`, `releases.rs`, `k8s_rollout.rs`, `mabox-core/src/isolation.rs`, `mabox-proxy/src/{lib.rs,ingress_tunnel.rs}`, `mabox-guest-agent/src/vfs_bridge.rs`, and `mabox-vfs/src/engine.rs`) delegate directly to `mabox_core::fsm::{sandbox, checkpoint, rollout, vfs, policy, tunnel, guest_vfs, trace}` instead of duplicating transition or authorization guards.

### 2. Static Structural Architecture Gate (`scripts/check_fvdd.py` + `scripts/ci.sh fvdd`)

CI enforces FVDD boundaries automatically on every commit inside `scripts/ci.sh lint`, `scripts/ci.sh scripts`, and `scripts/ci.sh fvdd`:

1. Scans all 9 pure Sans-I/O modules under `crates/mabox-core/src/fsm/` and fails CI if any forbidden I/O, wall-clock, async, lock, `HashMap`, or `unsafe` construct is introduced.
2. Verifies every FSM module implements `PureStateMachine::check_invariants` and executes an exhaustive `bfs_verify` proof test.
3. Verifies the master invariant ledger [formal/invariants.md](../../formal/invariants.md) tracks all numbered safety, liveness, and security invariants (`INV-S1..S12`, `INV-L1..L4`, `INV-SEC1..SEC6`).
4. Verifies every `formal/tla/*.tla` model maintains paired hardened (`Buggy = FALSE`) and counterexample (`Buggy = TRUE`) configurations (auto-discovered by `scripts/verify-tla.sh`).
5. Audits `formal/lean/` for zero `sorry` / custom `axiom` tokens and required Lean 4 proof modules.
6. Verifies Ring-4 `crates/mabox-verify/` stays `publish = false` (zero production dependency bloat) with all 9 integration verification suites present.
7. Verifies all 11 production shell delegations to `mabox_core::fsm` remain intact (preventing disconnected model drift).

### 3. Ring-4 Dedicated Verification Crate (`crates/mabox-verify`, `publish = false`)

To keep production dependency graphs minimal while exercising heavyweight verification harnesses, all external verifier suites live in `crates/mabox-verify` (`publish = false`, dev-dependencies only) and run cleanly under `--locked` on every `cargo test`:

1. **`bolero_parsers.rs`**: Unified `Bolero` harnesses (1 harness -> `proptest` on PR, `libFuzzer` nightly, `Kani` symbolic) across `mabox-protocol`, `mabox-proxy`, `mabox-oci`, `mabox-vfs` S3 XML, `mabox-storage` dormant path normalizer, `mabox-workspace::patch`, and `mabox-core::fsm`.
2. **`kani_proofs.rs`**: `#[cfg(kani)]` bounded symbolic proofs over monotonic fencing, RBAC/tenant non-interference, isolation matching, and egress SSRF fail-closed guards (plus exhaustive boundary mirrors under regular `cargo test` and `Miri`).
3. **`lean4_drt.rs`**: 4,000-vector Differential Random Testing bridge comparing Rust `mabox_core::fsm::policy` bit-for-bit against the compiled Lean 4 executable oracle (`scripts/ci.sh lean`).
4. **`shuttle_concurrency.rs`**: AWS `Shuttle` randomized concurrency scheduler (200 iterations) over monotonic fencing, `GuestVfsBridgeFsm`, and `TunnelReplicaFsm`.
5. **`crash_fs.rs`**: Power-loss, torn-temp, and CAS bit-flip recovery across `FileStore`, `SqliteStore`, `LsmStore`, and `LayerStore`.
6. **`db_isolation_elle.rs`**: 8-thread concurrent CAS + 6-thread exclusive RW volume Write-Skew (`G2-item`) + Elle-style dependency graph cycle detector (with anti-vacuity injected-cycle verification) across `SqliteStore` and `LsmStore`.
7. **`cancel_safety_and_trace.rs`**: Lamport Live Trace Validation across `MemoryStore`, `SqliteStore`, and `LsmStore` (with anti-vacuity corrupted trace rejection) + `CancelAfterPolls` exhaustive `.await` drop-cancellation checks.
8. **`esr_liveness.rs`**: Anvil-inspired Eventually Stable Reconciliation (ESR) convergence assertions for expired leases, crashed nodes, autopause, and bottom-up 12-node Checkpoint DAG GC.
9. **`kernel_escape_contracts.rs`**: Cross-platform dormant/OCI/patch path-escape contracts plus live Linux `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)`, Landlock LSM, and Seccomp-BPF red-team syscall probes (preserving `#![forbid(unsafe_code)]`).

### 4. The 6-Slot Pareto-Pruned Verification Matrix

To prevent overlapping formal toolchains from creating maintenance debt, `mabox` assigns every verification layer to exactly one non-dominated Pareto slot:

| Slot | Role | Tooling / Implementation | Status |
|---|---|---|---|
| **1. Architecture Foundation** | Sans-I/O pure core, structural lints, capability/type boundaries, fail-fast invariants | `crates/mabox-core/src/fsm/` (9 modules), `TenantScoped<T>`, `FenceStamp`, `mabox_core::invariant!`, `formal/invariants.md`, `scripts/check_fvdd.py` | **Implemented & PR-Gated (`lint`, `fvdd`)** |
| **2. Protocol & State-Machine Exhaustion** | Code-level BFS over real Rust FSMs + cross-process/crash/liveness global specs | Built-in `bfs_verify` (all 8 FSMs) + 11 auto-discovered `formal/tla/*.tla` fixed + buggy models verified by TLC v2.19 (`scripts/ci.sh tla`) | **Implemented & PR-Gated (`tests`, `tla-formal-verification`)** |
| **3. Function & Parser Boundary Proofs** | Unified harness covering property testing, coverage-guided fuzzing, and bounded CBMC/Kani on wire/OCI/HTTP/S3-XML parsers | `Bolero` (`bolero_parsers.rs`) + `Kani` (`kani_proofs.rs`) in `crates/mabox-verify` | **Implemented & Gated (`tests` on PR; `bolero-libfuzzer` + `kani-symbolic` in `fvdd-deep.yml`)** |
| **4. Unbounded Mathematical Proofs** | Unbounded induction proofs for zero-tolerance security kernels (`auth`, `isolation`, `egress`, arbitrary-depth checkpoint DAG GC) | **Lean 4 v4.16.0** (`formal/lean/MaboxProofs/`, 21 theorems, zero `sorryAx`, `NegativeCheck.lean` anti-vacuity + 4,000-vector DRT; zero overlapping Dafny/Verus/Flux) | **Implemented & PR-Gated (`lean4-formal-verification`, `scripts/ci.sh lean`)** |
| **5. Concurrency, Crash & Refinement Gap** | In-process races, UB, async cancel safety, DB Write-Skew/CAS atomicity, crash recovery, live trace & multi-backend parity | 4-Backend Oracle + `CancelAfterPolls` + `Shuttle` + `CrashFs` + Elle `db_isolation_elle` + Live Trace Validation + `Miri` (`scripts/ci.sh miri`) + PG 16 live TCK | **Implemented & Gated (`tests`, `miri-ub-check` on PR; `postgres16-elle-tck` in `fvdd-deep.yml`)** |
| **6. Test Effectiveness & Kernel Escape Gates** | Mutation-testing gate + real OS/Linux `seccomp`/`landlock`/`openat2` red-team escape contracts + ESR liveness convergence | `cargo-mutants` (`.cargo/mutants.toml`, `scripts/ci.sh mutants`) + `kernel_escape_contracts.rs` + `esr_liveness.rs` | **Implemented & Gated (`tests`, `fvdd-mutants-core` on PR; `full-mutants-fsm` in `fvdd-deep.yml`)** |

## Consequences

- **Positive**: Critical state-machine invariants are now enforced by a single, pure, deterministic Rust core directly executed by production backends, verified exhaustively via BFS on every `cargo test`, cross-checked across 4 storage backends via differential fuzzing, and guarded from impure regressions by `scripts/check_fvdd.py`.
- **Positive**: Because `crates/mabox-core/src/fsm/` forbids I/O, locks, `HashMap`, `async`, and `unsafe`, it is immediately ready for **Stateright**, **Kani**, and **Charon + Aeneas -> Lean 4** extraction without rewriting production code.
- **Trade-offs**: New core state transitions must first be designed as pure functions in `mabox-core::fsm` and kept aligned with their corresponding TLA+ model under `formal/tla/`.
