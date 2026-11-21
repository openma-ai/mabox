# ADR-003 Native mabox control plane

## Status

Accepted for the cloud-first control-plane milestone.

## Context

mabox targets a cloud runtime with a strong Firecracker isolation boundary,
durable sandbox state, multi-node placement, and agent-service lifecycle
primitives. OpenSandbox and E2B are useful compatibility surfaces, but they
must not become dependencies of the runtime state machine or the artifact
store. Kubernetes is a deployment option and does not own sandbox lifecycle
state.

The existing node agent already owns Firecracker processes, guest execution,
pause/resume, leases, and local durable artifacts. A native control plane needs
to coordinate those node agents without moving backend-specific paths or
resource objects into the public API.

## Decision

mabox owns a native control plane and a native node protocol.

The control plane is the semantic authority for tenant-scoped sandbox intent,
generation, leases, operation idempotency, placement, checkpoint references,
and terminal lifecycle state. A node agent is the execution authority for one
generation on one node. The control plane never treats a Firecracker process,
Kubernetes object, or local file path as durable public state.

The native boundary is split into three contracts.

```text
Native API
  create / get / renew / pause / resume / checkpoint / fork / destroy

Control-to-node protocol
  assign / start / exec / pause / restore / checkpoint / stop / heartbeat

Artifact protocol
  resolve manifest / pin / publish / materialize / release
```

Every mutating operation carries a sandbox ID, expected generation, operation
ID, and deadline. The node rejects an operation whose generation is stale. The
control plane records the operation outcome before allowing a retry to create a
second runtime. A node heartbeat reports capacity, cache residency, runtime
generation, and health without becoming the source of truth for tenant intent.

The cloud deployment uses a durable metadata backend and a remote artifact
backend. The single-node deployment embeds the same control state machine and
uses the existing local layer store and Firecracker node agent. The API and
protocol remain the same across both modes.

Runtime, artifact, scheduler, and network implementations remain internal
adapters behind native interfaces. The control-plane semantics stay stable
when an implementation changes from local files to OSS, from a local scheduler
to a multi-node scheduler, or from a copy-based writable layer to reflink or
OverlayBD.

OpenSandbox compatibility is a later edge adapter. It can translate its
public lifecycle and exec contracts into the native protocol without becoming
the authority for mabox runtime state. E2B compatibility follows the same
adapter pattern.

## State ownership

| Concern | Native authority |
| --- | --- |
| tenant, auth, public metadata | mabox control plane |
| lifecycle intent and generation | mabox control plane |
| node process and VM state | mabox node agent |
| rootfs, memory, drive, and volume artifacts | mabox artifact store |
| network slot and enforcement | mabox network backend |
| public endpoint | mabox gateway, backed by node endpoint resolution |
| rollout and service policy | caller-owned controller using native primitives |

Rollout and agent service controllers compose create, fork, checkpoint,
renew, autopause, resume, promote, and discard. The sandbox runtime does not
need to know which controller issued an operation.

## Consequences

The native protocol is the product contract and can support capabilities that
generic compatibility APIs do not expose yet, including live fork, typed
checkpoint durability, renewal windows, guest lifecycle guards, and service
handoff. Compatibility adapters can intentionally expose a smaller surface.

The first native control-plane slice can use a single process and local file
metadata. Its interfaces must already carry operation IDs, generations,
durability classes, and artifact references so the cloud backend does not need
an API migration later.

The control plane must not synchronously wait for VM boot, artifact upload, or
remote restore. Long operations return an operation reference and converge via
durable state and node heartbeats.

## Rejected alternatives

Making OpenSandbox the internal source of truth would couple mabox runtime
semantics to an external control-plane schema and make live fork, durable
agent-service state, and native artifact ownership harder to evolve.

Treating Kubernetes CRDs as the lifecycle database would make single-node
operation and non-Kubernetes deployment second-class paths.

Exposing node-local files or Firecracker API details would prevent artifact
relocation and allow stale runtime generations to mutate a newer sandbox.
