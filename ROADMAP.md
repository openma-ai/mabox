# Roadmap

The roadmap is organized around externally testable capabilities.

## 0.1 Strong-isolated resumable sandbox — delivered

- Firecracker-only runtime
- Standard ext4 or XFS guest filesystem
- vsock command execution
- Single-node control plane and node agent
- Pause and resume with guest memory
- Hard TTL, soft lease, and explicit renewal window
- Isolation, recovery, and performance tests
- Native single-node daemon over stdio or Unix-socket JSONL
- Mandatory KVM host preflight with no weaker runtime fallback

## 0.2 Durable state and layer cache — delivered as the cloud MVP baseline

- Content-addressed immutable layers (implemented in `mabox-storage`)
- Local hot and warm cache tiers with capacity enforcement
- Sandbox-private writable disk layer
- Checkpoint manifests with VM state and memory blobs
- Reference-derived GC with grace period and stale-lock recovery
- Remote checkpoint store with S3-compatible adapter
- Incremental disk and memory checkpoint manifests
- Node restart reattachment and runtime reconciliation

## 0.3 Branching execution — delivered as the cloud MVP baseline

- Fork from a sealed checkpoint
- Parent and child writable-layer references
- Promote, discard, and garbage collection
- Rollout-aware cache admission

## 0.4 AgentService primitives — control semantics delivered

- Durable service volumes
- Renewal windows and guest lifecycle requests
- Autopause with grace periods
- Wake tickets and drain handoff
- Stable network identity

## 0.5 Cloud integrations — control and deployment contracts delivered

- OSS and S3 backends
- L7 network policy and audit contracts
- Vault and POSIX/object-backed mount contracts
- Multi-node placement
- Kubernetes adapter

## 0.6 Native cloud control plane — delivered

- Native lifecycle and node protocol
- Durable PostgreSQL sandbox metadata with operation idempotency and generation fencing
- Single-node embedded mode using the cloud API contract
- Multi-node placement and node heartbeat boundary
- OpenSandbox and E2B compatibility adapters as optional edges

The current cloud MVP persists and transports network, Vault, and mount policy
as durable sandbox intent. Runtime-specific enforcement adapters for those
policies remain the next implementation lane. The production lifecycle path
already requires Firecracker and a remote object backend, while in-cluster
PostgreSQL is retained only for low-cost validation.
