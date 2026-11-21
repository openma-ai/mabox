# ADR-005 Durable cloud control metadata

## Status

Accepted for the pure-cloud semantic MVP.

## Context

The native control plane owns lifecycle intent, operation idempotency, fencing,
lease windows, checkpoints, forks, and audit records. A process-local memory
store or a file shared by multiple replicas cannot provide a transactional
commit boundary for those semantics. Kubernetes resources are deployment
objects and are not the lifecycle database.

## Decision

The cloud control server uses `PostgresStore`. It stores the versioned
`ControlState` as one JSONB document in `mabox_control_state`, together with a
BIGINT revision and update timestamp. A mutation reads the document, applies
the state machine, increments the revision, then commits an optimistic update
inside a PostgreSQL transaction. A concurrent writer receives a conflict and
must reload before retrying. The operation and event records remain in the same
commit boundary as the sandbox state.

`ControlStore` remains the replacement boundary. The single-node and unit-test
paths may use `FileStore` or `MemoryStore`, while cloud startup rejects a
missing `MABOX_DATABASE_DSN`. The JSONB document is intentionally a small
initial schema. A future adapter can normalize high-volume event or operation
tables without changing native API semantics.

## Consequences

Cloud deployments can restart or scale the control service without losing
operation, lease, checkpoint, fork, or audit metadata. PostgreSQL becomes a
required cloud dependency and must be backed up and monitored. Optimistic
conflicts are explicit control errors, so callers need retry handling with a
fresh state revision. The current synchronous PostgreSQL client is adequate for
the semantic MVP. Connection pooling and split tables are follow-up
performance work.

## Rejected alternatives

Using a Kubernetes CRD as the metadata store would couple lifecycle semantics
to cluster availability and make the single-node path second-class. A shared
FileStore would permit torn or last-writer-wins updates across replicas. A
large relational schema in the first milestone would add migration and
consistency surface before throughput requirements are measured.
