# mabox Agent & Architecture Guidelines

## 1. Stay on the Pareto Frontier

Every runtime tier, storage primitive, sync mode, and transport in `mabox` must occupy a **strictly non-dominated point on the Pareto frontier** across isolation, latency, throughput, cost, and durability semantics:

- **Do not add dominated or overlapping primitives.** If an existing primitive already solves a workload cleanly, route users to it instead of emulating it badly inside another layer:
  - Heavy random-write POSIX (`sqlite`, `git`, `cargo`, `npm`) belongs on sandbox local rootfs (block-level CoW `ext4` + `Checkpoint` / `RestoreMode::Disk`), **never** emulated with read-modify-write loops inside `MountKind::ObjectStore`.
  - Block-level snapshots and clones belong to sandbox rootfs `Checkpoint` / `Fork` / `RestoreMode::Disk`, **never** bolted onto `ObjectStore` as a "snapshot mount mode".
  - `MountKind::ObjectStore` exists solely for live, remote, TB-scale object storage with explicit streaming-write / barrier-sync semantics.
- **Offer presets where a strong frontier exists, while keeping configuration disciplined.** A named preset or mode (`Dormant | L1 | L2 | L3`, `WriteThrough | BarrierSync`, `Shadow | ObjectStore | OciImage`) is justified when there is a sharp structural discontinuity across isolation, semantics, or data model — users can still configure the underlying frontier parameters directly rather than being locked into opaque magic. Conversely, do **not** wrap smooth, hardware- or workload-dependent numbers in arbitrary marketing presets (`Fast / Balanced / Safe`).
- **Auto-promote strictly superior implementations.** When a transport or kernel fast path strictly dominates an older path without regressing safety or compatibility (for example, Linux 6.9+ `FUSE_PASSTHROUGH` for cached reads, automatic S3/OSS region & addressing-style detection, or direct `lisafs` UDS for `gVisor`), **auto-negotiate it by probing runtime capabilities** rather than forcing manual setup.
- **Every tier must earn its keep.** L0 (`Dormant`), L1 (`crun` / `LinuxNamespace`), L2 (`gVisor`), and L3 (`Firecracker` / `Apple VZ`) exist because each represents an irreducible point on the `(isolation, cold-start, density)` frontier. Never blur their security guarantees or downgrade a tier silently.
- **Derive frontiers formally before picking defaults.** For multi-objective storage, scheduling, or caching policies, prove strict-dominance boundaries and closed-form marginal tradeoffs first, separate distribution-free invariants from distribution-dependent operating points, and pick a minimax-regret zero-config default instead of ad-hoc heuristics (see [ADR-019](docs/adr/ADR-019-memory-layer-compaction-pareto-frontier.md) as the worked exemplar).

## 2. Minimize Configuration Without Breaking Real Deployments

Treat every configuration field, flag, and environment variable as permanent complexity debt — while respecting real-world hardware, network, and gateway diversity:

- **Zero-config by default.** The common path must require only minimal intent (for example, `endpoint` + `bucket`, or `image_ref`). Derive regions, addressing styles, buffer sizes, protocol versions, and kernel fast paths automatically so 95% of users never touch optional settings.
- **Follow Kubernetes-grade API discipline — stay strictly restrained.** Learn from Kubernetes's core API design (`VolumeSource`, `ResourceRequirements`, `KEP` API reviews): keep primitives orthogonal and composable, treat every field as permanent API debt, and require a proven, irreducible operational need before exposing any knob:
  - **Delete** strictly redundant fields (e.g., a `provider` enum duplicated by `endpoint` + `addressing_style`, or a separate `pinned_digest` field duplicated by standard OCI `image_ref@sha256:...`) and pure internal plumbing.
  - **Keep only proven, omitted-by-default overrides** (`#[serde(default)]` / `Option<T>`) for deployment- and environment-dependent boundaries whose compatible or optimal value genuinely varies across user machines and gateways (e.g., `addressing_style` for custom-domain S3/OSS proxies, `region` for custom VPC `SigV4` gateways, `use_if_match` for legacy S3 gateways lacking conditional `PutObject`, `cache_ttl_ms`, tenant `quotas` / `commit_guard`, `soft_delete_prefix` for non-versioned buckets, or `max_unpacked_bytes` for >4 GiB ML OCI images).
- **Fail closed with safe defaults.** Security-critical boundaries (outbound SSRF validation, tenant cache isolation, read-only object-store mounts, `RuntimeCapability` gating) must default to the safest posture without requiring users to opt into safety.
- **No silent heuristics.** Never hide surprising behavior behind magic filename lists or implicit ignore rules (e.g., silently dropping `node_modules/` or `target/`). If an operation is unsupported on a mount, return an explicit POSIX error (`-EOPNOTSUPP`, `-EROFS`, `-ENOSPC`, `-EDQUOT`) so agents and callers can react deterministically.

## 3. Repository Guardrails

- **Cross-platform workspace**: The workspace compiles on Linux, macOS, and Windows with `--locked`. Gate OS-specific syscalls (`libc`, `/dev/fuse`, `vsock`, `seccomp`, `landlock`) behind `#[cfg(target_os = "...")]` with clean fallbacks.
- **Zero gratuitous dependencies**: Reuse workspace crates (`mabox-core`, `mabox-control`, `mabox-protocol`, `mabox-storage`, `mabox-oci`, `mabox-vfs`) and respect [deny.toml](deny.toml).
- **Strict lints**: Keep `unsafe_code = "forbid"` workspace-wide (only narrow, audited exceptions in FFI crates with `unsafe_op_in_unsafe_fn = "deny"`), and pass `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`.
- **Docs & ADRs**: Record settled architectural decisions under `docs/adr/` and verify links with [scripts/check_docs.py](scripts/check_docs.py) and `scripts/ci.sh all`.
