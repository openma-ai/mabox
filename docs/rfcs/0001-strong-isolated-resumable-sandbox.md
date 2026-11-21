# RFC-0001 Strong-Isolated Resumable Sandbox

- Status: In progress
- Owners: mabox maintainers
- Target: 0.1
- Related decision: [ADR-001](../adr/ADR-001-sandbox-runtime-architecture.md)

## Summary

The first public feature is a single-node sandbox that runs an untrusted workload inside a Firecracker microVM, exposes command execution over a guest agent, and supports pause and resume with guest memory included.

The single-node deployment uses the same control-plane and node-agent contract intended for a cloud deployment. The runtime and state-machine libraries are implemented, while the native daemon and transport wiring remain in progress. It does not provide a LocalProcess fallback.

## User story

An operator can create a sandbox from a base image, execute a command, pause it, resume it later, and destroy it while preserving the documented state and isolation guarantees.

## Proposed API

```text
CreateSandbox(spec) -> sandbox_id
Exec(sandbox_id, request) -> result
Pause(sandbox_id) -> checkpoint_ref
Resume(sandbox_id, checkpoint_ref) -> result
Renew(sandbox_id, request) -> lease_result
GetStatus(sandbox_id) -> status
Destroy(sandbox_id) -> result
```

The API exposes lifecycle state and operation errors. It does not expose host process identifiers, host paths, or backend-specific snapshot filenames.

## Runtime boundary

- Firecracker is the only runtime backend in the first milestone.
- The guest uses a normal ext4 or XFS filesystem.
- The root disk is connected through a virtual block device.
- The guest agent communicates with the node agent over vsock.
- The first guest-agent wire format is a versioned JSON payload with a
  four-byte length prefix.
- The host never executes workload commands outside the microVM.
- The node agent owns the Firecracker process and the local checkpoint files.

## State semantics

Pause must capture guest memory and the writable disk state needed for resume. The first milestone supports both resuming the paused Firecracker process and loading the checkpoint into a fresh Firecracker process with the same opaque checkpoint reference.

The first milestone uses local checkpoint storage. The checkpoint reference is opaque so a remote store can be added without changing the API. The local vertical slice accepts an absolute host rootfs path as the image reference and copies it into a sandbox-owned writable disk before attaching it to Firecracker. OCI resolution and efficient CoW layer materialization are subsequent storage work.

Hard TTL is enforced by the node-side lifecycle gate. A soft lease can enter an explicit renewal window before it expires. A renewal request is advisory and cannot extend the hard limit, resource quota, network policy, Vault access, or another sandbox's state. Expiry rejects new work while leaving status and explicit destroy available for controller cleanup. It does not silently destroy a sandbox.

## Security requirements

- Workloads run only inside Firecracker.
- The guest cannot access host paths through the first milestone API.
- The node agent validates sandbox identity and generation on every lifecycle operation.
- Checkpoint and resume operations use compare-and-swap semantics on the sandbox generation.
- Failed or expired operations leave the sandbox in a recoverable terminal state.

## Non-goals

The first milestone does not include live fork, distributed storage, 3FS, L7 proxying, Vault integration, OSS mounts, Kubernetes resources, or multi-node placement.

## Acceptance criteria

1. An untrusted guest cannot read or modify host files through the public API.
2. A standard guest filesystem supports shell commands and ordinary file operations.
3. A paused sandbox resumes with the expected process and file state.
4. A fresh node runtime can restore a checkpoint and preserve guest process state.
5. Lease status exposes active, renewal-window, expired, and hard-expired phases.
6. Renewal requests are clamped to the hard deadline and expired leases reject renewal.
7. Expired leases do not silently delete a sandbox during an active operation.
8. The test suite records boot, exec, pause, and resume latency with reproducible inputs.

## Open questions

- Which Firecracker snapshot format and version become part of the 0.1 compatibility contract?
- Which base image format gives the best balance between ordinary guest filesystem compatibility and lazy layer loading?
