# ILVM Formal Verification Evidence Ledger (`formal/ilvm/evidence/`)

This directory stores versioned, machine-readable evidence records linking every `mabox` ILVM specification (`formal/ilvm/*.ilvm`) and pure Sans-I/O Rust FSM (`crates/mabox-core/src/fsm/*.rs`) to reproducible verification metrics, pre-merge bugs caught, hardware-escaped bugs, and downstream feedback for upstream `hrhrng/ilvm`.

Every record serves two simultaneous goals:
1. **Paper-grade artifact provenance** across `mabox` and `ilvm` publications (`paper_tracks` supports multiple papers slicing the same ground-truth archive).
2. **Closed-loop feedback to `hrhrng/ilvm`**: rollup exports from this directory feed directly into `hrhrng/ilvm`'s `benchmarks/oss_eval/mabox/` evaluation suite.

## Golden Rule: Never Discard Pre-Merge ILVM Catches

When ILVM finds a counterexample, invariant violation, or missing state transition **before** a PR merges, **record it in `bugs_caught_by_ilvm` before fixing the code**. Never silently squash away a real design flaw caught by verification — those counterexamples are primary empirical evidence for both reliability audits and ILVM research papers.

## File Naming & Pinned Version

- Pinned upstream ILVM release: [`../ILVM_VERSION`](../ILVM_VERSION).
- One JSON file per verified module: `formal/ilvm/evidence/<module>.json` matching `formal/ilvm/<module>.ilvm`.

## Evidence JSON Schema

```json
{
  "schema_version": 1,
  "module": "flat_rootfs_gc",
  "ilvm_version": "v1.0.0",
  "recorded_at_utc": "2026-12-11T00:00:00Z",
  "git_sha": "<commit-sha>",
  "spec_path": "formal/ilvm/flat_rootfs_gc.ilvm",
  "rust_fsm_path": "crates/mabox-core/src/fsm/flat_rootfs_gc.rs",
  "paper_tracks": ["ilvm", "storage"],
  "spec_loc": 240,
  "rust_fsm_loc": 560,
  "invariants": {
    "safety": ["INV-S28"],
    "liveness": ["INV-L15"]
  },
  "verification": {
    "states_explored": 12450,
    "verification_wall_ms": 180,
    "tla_cross_check_passed": true,
    "lean_proof_status": "verified",
    "mutant_kill": {
      "killed": 42,
      "total": 42
    }
  },
  "modeling_effort_minutes": 45,
  "bugs_caught_by_ilvm": [
    {
      "id": "BUG-EXAMPLE-1",
      "category": "fencing | concurrency | reclaim | liveness | leak | protocol",
      "stage": "pre_merge | post_merge_audit",
      "counterexample_summary": "Concise trace showing how the bug manifested before the fix.",
      "fix_pr": 209,
      "fix_commit": "<sha>"
    }
  ],
  "hardware_escaped_bugs": [
    {
      "id": "HW-EXAMPLE-1",
      "summary": "Real-hardware failure not yet captured in the model.",
      "modeling_gap": "Why the spec missed it and what was added to close the gap.",
      "pr": 134
    }
  ],
  "upstream_ilvm_feedback": [
    {
      "kind": "expressiveness | scalability | tooling | benchmark_rollup",
      "summary": "Actionable request or observation for hrhrng/ilvm.",
      "ilvm_issue_url": null
    }
  ],
  "repro_command": "scripts/ci.sh mutants"
}
```

## Cross-Repo Rollup Protocol (`mabox` -> `hrhrng/ilvm`)

1. Daily PRs in `mabox` update `formal/ilvm/evidence/<module>.json` against the pinned [`../ILVM_VERSION`](../ILVM_VERSION) without blocking on upstream ILVM releases.
2. Whenever modeling hits an ILVM expressiveness limit, state-space bottleneck, or unmodelable hardware failure, file a minimal `.ilvm` reproducer issue on `hrhrng/ilvm` and link its URL in `upstream_ilvm_feedback`.
3. At each milestone boundary, aggregate all `formal/ilvm/evidence/*.json` files into a reproducible rollup snapshot for `hrhrng/ilvm` (`benchmarks/oss_eval/mabox/`).
