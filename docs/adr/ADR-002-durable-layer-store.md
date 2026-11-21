# ADR-002 Durable local layer store

## Status

Accepted for the 0.2 storage vertical slice.

## Context

The Firecracker runtime needs a durable boundary for rootfs layers and VM
checkpoints. Copying an image into a sandbox directory makes every launch pay
the full image cost, leaves checkpoint files coupled to one runtime process,
and gives garbage collection no reliable ownership model. The same storage
primitive must work on one node and remain usable when a cloud control plane
places many sandboxes on that node.

The baseline must work on ordinary local filesystems. It must not require a
filesystem-specific kernel module, a remote object store, or a Kubernetes
resource. Firecracker remains the only isolation backend.

## Decision

`mabox-storage` provides a local content-addressed store with four durable
areas. It also exposes an `ObjectStore` contract and an `ArtifactBackend`
adapter. The contract uses immutable object keys, atomic file upload/download,
manifest publication, and prefix listing. S3, OSS, and GCS clients can satisfy
that contract. The built-in S3-compatible adapter is optional at compile time,
so deployments that use an internal blob gateway can provide another adapter.
`FilesystemObjectStore` and `LayerStore` implement the contract for local and
single-node operation. `S3ObjectStore` provides the cloud path over S3
compatible endpoints, including OSS and MinIO, without changing the runtime
or manifest protocol.

- Immutable blobs live under `objects/sha256/<prefix>/<digest-suffix>`.
- Hot and warm cache tiers use hard links when the filesystem supports them and
  copy files when it does not.
- Sandbox writable layers are materialized under `writable/<owner>` and are
  private regular files consumed by Firecracker as writable root devices.
- Checkpoint manifests and active pins are small JSON records. A manifest names
  the base layer, writable layer, Firecracker VM state, and memory backend by
  digest.

Blob publication writes and fsyncs a staging file before an atomic rename. A
checkpoint imports all referenced files before publishing its manifest. A
manifest is therefore either absent or complete after a process crash. Runtime
checkpoint references contain only the caller-provided opaque checkpoint ID.

Reference counts are derived from manifests and active sandbox pins. All
mutations and GC take one filesystem lock, so a checkpoint publication cannot
race a sweep that is rebuilding references. GC rebuilds the reference index
and removes unreferenced blobs older than the configured grace period. The lock
has stale-owner recovery so a dead node process does not permanently disable
collection. Cache entries are removed when their durable object has been
collected.

Firecracker launch imports the configured rootfs once, creates a private
writable materialization, and uses that path as the VM root device. Snapshot
first writes Firecracker output to staging files, then commits those files to
the layer store. Restore resolves and verifies the manifest before starting a
new Firecracker process. The storage API also supports restoring a source
manifest under a different owner, which gives the future fork operation an
independent writable materialization and pin set. Destroy removes the active
sandbox pin while keeping checkpoint-referenced data available.

When a remote artifact backend is configured, the remote CAS upload and
manifest commit form the checkpoint durability barrier. The node avoids an
earlier full-memory fsync on the freshly written Firecracker memory image,
then verifies local CAS objects on restore and refetches a damaged local copy
from the remote CAS. Local-only stores retain the local fsync barrier.

## Consequences

The first implementation has a portable copy-based writable layer. It provides
strong ownership and recovery semantics on ext4, XFS, APFS, and similar
filesystems, while avoiding an early dependency on OverlayFS, reflink ioctls,
ublk, or a custom filesystem. A large rootfs still incurs one materialization
copy on launch and restore. Reflink or block-level CoW can be added behind the
same `WritableLayer` API after measuring real workloads.

The hot tier is node-local and capacity bounded. The warm tier is also local,
which keeps cache behavior predictable. `ObjectArtifactBackend` uses the same
digest and manifest key layout over a remote object service, so a node can
fetch a missing blob into its local cache without changing the Firecracker
lifecycle contract. `LayerStore::with_backend` and
`FirecrackerRuntime::new_with_backend` inject either the built-in
`S3ObjectStore` or another implementation. The default constructors remain
local-only.

The store currently uses full-file SHA-256 blobs for writable disks and VM
state. Incremental chunk manifests, dirty-page memory transfer, and remote
replication are follow-up ADRs. Keeping those concerns out of the first commit
makes the durability and recovery invariants testable on a normal developer
machine.

## Rejected alternatives

Using the host rootfs path directly would let one sandbox mutate another
sandbox's input and would make lifecycle cleanup unsafe.

Writing checkpoint files directly under a runtime directory would make restore
depend on a previous process layout and would bypass content deduplication.

Making OverlayFS or a specialized filesystem mandatory would improve some
workloads but would violate the portable ordinary-filesystem baseline.
