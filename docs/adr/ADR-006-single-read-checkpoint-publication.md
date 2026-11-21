# ADR-006 Single-read checkpoint publication

## Status

Proposed for the durable checkpoint fast path.

## Context

The cloud checkpoint path currently performs three independent operations on a
large Firecracker memory image. The node hashes the image into the local CAS,
the object-store adapter reads the CAS file again to compress and upload it,
and the adapter may read the compressed temporary file once more while sending
it to the object service. The v8 GKE benchmark reduced the 256 MiB snapshot
p95 from 4.552 seconds to 2.988 seconds by removing the local network-disk
writeback barrier before remote publication. The remaining phases were about
1.226 seconds for memory import and 0.63 to 0.89 seconds for remote publish.

The checkpoint must remain visible only after every referenced blob and the
manifest are durable. A fast path cannot return a provisional checkpoint while
claiming that it is ready for cross-node restore. Local and cloud deployments
must expose the same checkpoint, restore, fork, and failure semantics.

## Decision

Add a staged publication capability below `ArtifactBackend` and keep the
existing path-based `ObjectStore` methods as the compatibility fallback.

The staged protocol is:

```text
begin checkpoint lease
  stream Firecracker output once
    update SHA-256 digest
    write immutable local CAS link
    optionally encode zstd into a prepared transport file
    upload bytes to a lease-scoped staging object
  finish stream and obtain digest, raw length, and encoded length
  server-side copy or rewrite staging object to its content-addressed key
  publish manifest
  remove staging lease
```

The stream is the only host read of the Firecracker memory image. The final
CAS object is selected only after the digest is known. S3-compatible backends
use `CopyObject`, and GCS uses `rewrite` or an equivalent provider-side copy,
so finalization does not download the staging object back to the node. A
backend that cannot provide provider-side copy keeps the current two-pass
fallback and the same durable manifest protocol.

The prepared transport file is an optimization of the object-store adapter.
The manifest continues to reference the raw SHA-256 digest and raw byte count.
Restore always materializes the raw bytes, so compression remains invisible to
Firecracker and old manifests remain readable.

The lease is created before the first staged upload. Failed streams leave only
lease-scoped objects, which remote garbage collection can reclaim. The
manifest is still the only visibility point for a checkpoint. A node crash
after staged upload and before manifest publication therefore cannot create a
restorable partial checkpoint.

## Consequences

The dominant memory-image read can overlap SHA-256, compression, and network
transfer. The expected benefit is bounded by the slower of local read/hash and
remote upload rather than their sum. The implementation must retain a bounded
buffer and backpressure the provider upload so memory use does not scale with
guest RAM.

The staged capability is optional and does not change the `ObjectStore`
contract for existing adapters. Filesystem, S3-compatible, and GCS adapters
can share one `ArtifactBackend` state machine. The single-node file-backed
adapter can exercise the same staging and manifest protocol without requiring
Kubernetes.

## Rejected alternatives

Returning after a local snapshot and asynchronously promoting it would change
the current `pause` contract and make immediate cross-node restore
non-deterministic. It remains a separate `pause_local` primitive if a caller
explicitly requests local durability.

Uploading directly to the final CAS key before the digest is known would make
deduplication and idempotent retry unsafe. A checkpoint-scoped staging key is
required until the digest has been verified.

Changing the manifest to store compressed bytes would couple Firecracker restore
to transport encoding and break compatibility with existing checkpoints.
