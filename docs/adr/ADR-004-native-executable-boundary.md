# ADR-004 Native executable boundary

## Status

Accepted for the single-node runtime milestone.

## Context

The control and node state machines must be usable without Kubernetes. A
library-only implementation cannot be started by an operator or composed into
a cloud worker. A daemon restart also cannot claim that an in-memory runtime
map survived unless the Firecracker process has been reattached safely.

## Decision

`mabox-daemon` is the native single-node executable. It combines the durable
control store, Firecracker runtime, and loopback node adapter. It exposes a
newline-delimited JSON protocol over stdio or a mode-600 Unix socket.

`mabox-node-agent` is the worker executable. It accepts the same native node
command values over a newline-delimited stdio protocol and performs mandatory
KVM preflight before accepting work.

Firecracker child PIDs are recorded under each sandbox state directory. On
startup the runtime terminates only a recorded PID whose current command name
is Firecracker. The control plane then increments the runtime generation and
fence token, marks active sandboxes assigned to that node as failed, and
releases their assignment. A later controller must explicitly place a fresh
launch or restore operation.

The JSONL boundary is a transport adapter. Cloud deployments can carry the
same command and event values over authenticated mTLS without changing
lifecycle semantics.

## Consequences

The first executable path is easy to run on one Linux KVM host and can be
tested without Kubernetes. Durable intent remains separate from process
state. Runtime reattach is a later optimization with an explicit protocol
contract instead of an implicit assumption.

