# Native daemon

`mabox-daemon` is the single-node JSONL entry point. It combines the durable
native control state machine (`SqliteStore` by default, or `LsmStore` /
`FileStore` via `ControlStore` dependency inversion) with a loopback node
runtime (`FirecrackerRuntime` by default; local non-cloud setups can opt into
`MABOX_RUNTIME=auto|apple-vz|linux-ns|wsl|container|in-memory`). It does not
create Kubernetes objects and never falls back to an unisolated host process.

For interactive local development with the full cloud-identical HTTP API,
`@mabox/sdk` compatibility, and developer CLI commands, prefer `mabox dev`
documented in [Local development](local-dev.md).

The daemon requires a Linux host with read/write `/dev/kvm`, a Firecracker
binary, and a guest kernel image. Runtime state and control metadata are kept
under `MABOX_STATE_DIR`.

```bash
export MABOX_FIRECRACKER_BIN=/opt/firecracker/firecracker
export MABOX_KERNEL_IMAGE=/opt/mabox/vmlinux
export MABOX_STATE_DIR=/var/lib/mabox
cargo run -p mabox-daemon -- stdio
```

The stdio and Unix socket modes use the same newline-delimited JSON protocol.
Each request has an `op` field and each response has `ok` plus `result` or
`error`.

The worker also exposes `serve-framed-stdio`. It uses the shared native
length-delimited `NodeWireMessage` protocol with a bounded 16 MiB frame size.
That framing is transport-neutral and can be carried by a future authenticated
TCP or mTLS adapter without changing node lifecycle semantics.

```json
{"op":"health"}
```

The native lifecycle path is `create`, `heartbeat`, `assign`, and `apply`.
`pause`, `resume`, `destroy`, and `fork` combine the control mutation with
the loopback node command and commit the resulting node event. `exec` is
allowed only for a sandbox assigned to this daemon's node identity.

The Unix socket mode is useful for a local client or a future gateway.

```bash
cargo run -p mabox-daemon -- unix /run/mabox/mabox.sock
```

The worker also exposes a length-delimited framed stdio mode. It uses the
transport-neutral `NodeWireMessage` contract and a 16 MiB frame limit, which
lets a future authenticated stream adapter connect remote workers without
changing command or event semantics.

```bash
cargo run -p mabox-node --bin mabox-node-agent -- serve-framed-stdio
```

Cloud workers can use `serve-control` to poll the native control server. The
worker sends its heartbeat to `/v1/node/poll`, applies durable commands, and
posts `NodeEvent` results to `/v1/event`.

```bash
export MABOX_CONTROL_ENDPOINT=http://mabox-control:8080
export MABOX_NODE_ID=node-a
cargo run -p mabox-node --bin mabox-node-agent -- serve-control
```

The JSONL transport is intentionally a development and single-node transport.
The cloud polling transport carries the same `NodeCommand` and `NodeEvent`
values. It is plain HTTP in this milestone and should run on a private network
or behind an authenticated mTLS gateway.

On startup the daemon removes only orphaned processes whose recorded PID still
identifies a Firecracker process. Durable sandboxes assigned to that node are
then marked failed and unassigned until a controller explicitly places a fresh
launch or restore operation. This fail-closed path avoids claiming that an
in-memory runtime survived a daemon restart.

