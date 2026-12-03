# ADR-008 Shared template and lazy memory fast path

## Status

Proposed for the next performance prototype. The current durable memory-layer
chain remains the portable implementation until this path passes restore,
crash, fork, and cross-node tests.

## Context

AgentENV already combines Firecracker state, OverlayBD memory layers, a ublk
read path, and node-local page-cache sharing. CubeSandbox contributes a useful
dirty-page model based on Linux soft-dirty tracking and CoW volume clones.
Mabox can combine these ideas around its own checkpoint manifest and control
semantics.

The performance objective is to remove repeated work for sandboxes created from
one template. A new sandbox should share immutable rootfs and memory data,
checkpoint should export only changed pages, and a fork should create metadata
and private writable state without copying the memory base. Remote durability
still completes before `pause` returns.

## Decision

Add a capability-gated fast path with four cooperating layers.

### Shared template graph

The first full checkpoint creates an immutable template graph containing the
Firecracker VM state, rootfs layers, memory base, and a digest-addressed layer
index. Each subsequent checkpoint adds an ordered dirty layer and a new VM
state object. A fork records the parent checkpoint reference and creates a
new writable rootfs and lifecycle generation. It does not copy the memory
base.

The graph is addressed by a stable manifest digest. A node-local runtime cache
maps that digest to one shared memory backend lease. The control plane stores
the checkpoint reference and generation, while the node owns the lease and
cache residency.

### Dirty-page export

The runtime first uses Firecracker's diff snapshot and KVM dirty logging when
available. The node reads dirty ranges with bounded batched I/O and stores
page runs as immutable CAS chunks. A soft-dirty and `process_vm_readv` path is
an alternate implementation for hosts where KVM dirty logging cannot provide
the required ranges. Soft-dirty state is cleared only after the checkpoint
input has been sealed, so a failed export leaves the previous checkpoint
valid.

The storage index keeps guest offsets, lengths, and chunk digests. Small runs
are coalesced before upload. The index preserves page-level lookup while the
remote representation may use packed immutable objects for efficient multipart
publication. A chain-depth or read-amplification limit triggers a full rebase
and starts a new base layer.

### Shared lazy restore

On Linux nodes with `/dev/ublk-control`, a memory-layer daemon exposes the
resolved graph through a read-only ublk device. The device resolves a page by
checking the newest layer first and walking toward the base. Missing chunks
are fetched into the node cache, verified against their digest, and served
through the same page cache to every sandbox using that graph. Firecracker
continues to use its file-backed memory interface with the ublk device path.

The daemon keeps a reference-counted lease for each graph digest. A running
sandbox, fork child, paused checkpoint, and in-flight restore hold explicit
references. Daemon restart invalidates leases and reconstructs them from the
manifest graph before a sandbox is resumed.

### Batched durable publication

The checkpoint lease is created before chunk publication. New chunks are
uploaded concurrently through bounded streams (capped at 8 lock-free workers
coordinated by `AtomicUsize`), with local NVMe staging and
`io_uring` used where available. The remote CAS adapter uses provider-native
metadata checks to skip immutable objects already known to be durable.
`ObjectArtifactBackend::with_positive_existence_cache()` implements the
process-local positive existence cache over a lock-free `papaya` concurrent map
and invalidates entries on `remove_blob` and backend errors (`mabox-node-agent`
enables it by default). The manifest barrier is committed only after every new
chunk, packed index, VM state, and rootfs object has passed length and digest
verification.

The transport compressor can consume the import stream directly through the
bounded upload channel. A backend without streaming support uses the existing
staged-file fallback. A published manifest never points to a remote object
that is still in a provider upload session.

Remote CAS publication also exposes a conditional `put_if_absent` primitive.
The native GCS adapter uses `ifGenerationMatch=0`, so a new object does not
need a preceding metadata request. Stores without a conditional-write API
retain the compatibility `contains` plus upload sequence. The manifest barrier
and digest verification are unchanged.

## Lifecycle semantics

`pause` seals the dirty layer, commits the durable manifest, and then releases
the VM lease. `resume` acquires the graph lease before starting Firecracker.
`fork` shares the graph and creates a child generation with private writable
state. `autopause` follows the same pause operation after the explicit renewal
window. TTL and lease expiry can mark a sandbox ineligible for new work, while
active restore and graph leases keep referenced data from garbage collection.

The guest cannot extend a hard TTL or create a control-plane identity. A
guest-visible lifecycle hook can request renewal through the authenticated
runtime channel, subject to the control-plane policy and renewal window.

## Capability selection and fallback

Each worker reports capabilities for KVM dirty logging, soft-dirty tracking,
`process_vm_readv`, ublk, `io_uring`, reflink, and local NVMe. The runtime
selects the strongest path that satisfies the manifest and host contract.

The materialized rebase path remains available when ublk is missing, a remote
chunk cannot be fetched, a chain exceeds its depth limit, or a device lease
cannot be recreated. A failed fast-path attempt is recorded in the audit
event and retries through the portable full or materialized representation.
The control plane exposes one checkpoint reference across these choices.

## Measurement plan

The prototype must report these values for cold and warm restore, checkpoint,
fork, and autopause workloads.

- guest bytes scanned and dirty bytes exported
- local bytes written and remote bytes uploaded
- `checkpoint_commit` p50 and inclusive p95
- first guest exec latency after cold and warm restore
- ublk page-cache hit and remote-miss counts
- fork child start latency and memory-copy bytes
- manifest publication and graph-lease recovery failures

The current GKE repeat harness and timing summary provide the checkpoint
baseline. The new path is accepted only after it preserves the existing fork
marker, cross-node restore, autopause, TTL, and durable-manifest evidence.

## Current implementation boundary

The node exposes observational capability probes for ublk, io_uring, soft-dirty,
`process_vm_readv`, and NVMe, together with the `UnixLazyMemoryProvider` client
(`MABOX_LAZY_MEMORY_SOCKET`). Restore attempts the provider client automatically
when the host advertises ublk and io_uring, and falls back transparently to
`mabox-uffd` or materialized restore when the socket, provider, or capability
check is unavailable.

The `mabox-ublk` crate and `mabox-ublk-daemon` binary implement the ADR-008
node-local shared-memory provider daemon:
- Speaks the newline-delimited JSON v1 protocol (`acquire`, `release`, `status`,
  `list_leases`) over `MABOX_LAZY_MEMORY_SOCKET`.
- Content-addresses immutable template memory graphs (`compute_graph_digest`
  over base memory, chunk index, and ordered incremental layers) and maintains
  reference-counted leases with CAS owner pins (`ublk:<graph_digest>`).
- Implements the native Linux 6.0+ `/dev/ublk-control` + `io_uring` read-only
  block device backend (`UBLK_ATTR_READ_ONLY`, `/dev/ublkb<id>`) backed by a
  bounded shared chunk cache over `MemorySnapshotView`, plus a portable
  deduplicated read-only page-cache file backend (`--backend shared-file|auto`)
  for non-ublk kernels and CI tests.
- Exposes Prometheus `/metrics` & `/healthz` (`MABOX_UBLK_METRICS_ADDR`) and a
  reproducible RAM density benchmark (`mabox-ublk-daemon bench`) comparing
  per-VM private UFFD memory against shared-memory ublk page-cache sharing.
- The Helm chart (`deploy/helm/mabox`) can deploy `mabox-ublk-daemon` as a
  privileged sidecar alongside `mabox-node-agent` when `node.lazyMemory.enabled`
  and `node.lazyMemory.deployDaemon` are set.

The portable restore path now separates prepare from finish. Prepare verifies
and pins the immutable graph without materializing guest memory. A lazy
provider can take that hand-off, while the fallback materializes a private
caller-owned memory file using the already verified CAS objects. This removes
duplicate full-file hashing for the writable layer and for the base memory
image used to rebase sparse memory layers. The first verification, remote
refetch, pin update, and durable manifest contract remain unchanged.

The object-store path now uses a conditional CAS write when the selected
backend supports it. GCS can skip the `HEAD` request for immutable objects,
while S3-compatible stores and the local filesystem use the conservative
compatibility implementation until their conditional-write contracts are
enabled.

FICLONE materialization remains a separate prototype. It needs a safe Rust
filesystem adapter, capability detection, platform-specific implementations,
and parent/child write-isolation tests before it can replace the atomic copy
fallback.

## Expected advantage

The combined path can beat a design that performs a full guest-memory export
per checkpoint because template memory is read once, dirty export scales with
changed pages, and several sandboxes share the same resolved page cache. The
remote path can also avoid repeated upload of base objects and overlap
compression with network transfer. The expected gain is a hypothesis for the
next benchmark, not a promised latency number.

## Competitive performance hypothesis

AgentENV's published runtime path already shares a read-only OverlayBD/ublk
memory device between sandboxes and uses `process_vm_readv` for dirty memory
export. CubeSandbox adds XFS reflink clones and soft-dirty incremental state.
The mabox fast path can combine those mechanisms while keeping one digest-
addressed graph and one durable manifest. The likely win is less per-sandbox
runtime materialization and fewer index/configuration translations on the
hot path. A second win comes from selecting the dirty-page method per host,
using KVM dirty logging when Firecracker supplies it and soft-dirty only as a
fallback.

CubeSandbox's public benchmark reports roughly 54 ms snapshot p95 and
66–85 ms create-from-snapshot p95 on a bare-metal XFS host. Those numbers are
reference targets, not a direct comparison with the current GKE pd-balanced
benchmark, which uses a different storage and network path. The next Linux/KVM
benchmark must report the same workload dimensions before making a speed claim.

## References

- AgentENV architecture and shared OverlayBD/ublk memory path: <https://github.com/kvcache-ai/AgentENV/blob/main/docs/src/internals/architecture.md>
- AgentENV durable artifact inventory: <https://github.com/kvcache-ai/AgentENV/blob/main/docs/src/internals/persistence-artifact-inventory.md>
- CubeSandbox architecture and soft-dirty snapshot model: <https://github.com/TencentCloud/CubeSandbox/blob/master/docs/architecture/overview.md>
- E2B Runtime lazy memory and template model: <https://github.com/e2b-dev/runtime/blob/main/docs/ARCHITECTURE.md>
- Firecracker snapshot support and diff contract: <https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md>
