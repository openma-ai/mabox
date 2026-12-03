# RFC-0002 Isolated Agent Worktree (`mabox-workspace`)

- Status: Draft
- Owners: mabox maintainers
- Target: Upper-layer application over `mabox` (`mabox worktree` / `mabox wt` CLI + `@mabox/sdk`)
- Related decisions:
  - [RFC-0001](0001-strong-isolated-resumable-sandbox.md) (Strong-Isolated Resumable Sandbox)
  - [ADR-010](../adr/ADR-010-local-dev-parity.md) (Cloud-Native & Cross-Platform Local-Dev Parity)
  - [ADR-011](../adr/ADR-011-oci-template-builder.md) (Pure-Rust OCI Template Builder & Dynamic Template Registry)

## Summary

This RFC defines **Isolated Agent Worktree (`mabox-workspace`)**, an upper-layer
application crate (`crates/mabox-workspace`) exposed through the
`mabox worktree` (short alias `mabox wt`) CLI and `@mabox/sdk`
(`WorkspaceProject` / `Workspace`).

Its goal is to deliver a **LayerFS-class coding-agent worktree experience** —
zero-install isolated branches per task or agent, instant branching from warm
dependencies, step-level rewind, clean diff inspection, multi-agent merge, and
safe publishing back to Git — while keeping `mabox`'s core sandbox engine
strictly untouched.

Instead of building a custom user-space FUSE filesystem with file-level merge
inside `mabox-storage`, `mabox-workspace` composes primitives that `mabox`
already ships:

- **O(1) local shadow mounts** (`MountKind::Shadow`: read-only `VirtioFS +
  overlayfs` with `hide_paths` secret masking) so host `node_modules`,
  `target/`, `.venv`, and `.git` are immediately usable inside an isolated
  microVM with zero copying and zero host mutation;
- **Host-side secret residency (`mabox-proxy`)**: local private keys, `.env`
  files, `~/.ssh`, and API tokens stay strictly on the host while guests
  authenticate outbound requests via placeholder injection and domain
  allowlists;
- **Cloud warm templates** (`ADR-011` `Template` + Golden Snapshots) for the
  exact same workflow on remote Firecracker KVM fleets;
- **CoW VM `checkpoint()` / `fork()` / `restore()` / `transaction()`** when a
  branch needs to clone live processes, databases, dev servers, or full memory;
- **Standard Git 3-way merge & temp-index publishing** for clean,
  hook-safe source integration without build-artifact conflict noise.

## Motivation

Coding agents and multi-agent orchestrators (Claude Code, Codex, DSH, Best-of-N
runners, parallel subagents) face a painful three-way tradeoff today:

| Approach | Warm deps & caches | Real OS / local secret isolation | Live services & DBs | Native ext4 build speed | Clean Git / PR integration |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Plain `git worktree`** | No (reinstalls `node_modules` / rebuilds `target/`) | None (shares host OS, `.env`, SSH keys) | Shared host ports | Yes | Yes |
| **User-space versioned FS (e.g. LayerFS)** | Yes | Requires external container/VM; no built-in secret proxy | No (files only; no memory/process checkpoints) | FUSE / loopback NFS overhead; omits sockets/FIFOs | Must maintain `.lww` rules for build artifacts or split projects |
| **`mabox` core alone** | Yes (`Mount.shadow` / Golden Snapshots) | Strong (Apple VZ / Firecracker + `--hide` + secret proxy + egress allowlist) | Yes (full VM memory + disk checkpoints) | Yes (native kernel ext4) | **Missing**: changes stay trapped inside VM overlay/disk; verbose CLI setup |
| **`mabox-workspace` (this RFC)** | **Yes (local Shadow + cloud Template)** | **Yes (inherited verbatim from `mabox`)** | **Yes (VM-level `fork` & `rollback --vm`)** | **Yes** | **Yes (`wt diff`, `wt merge`, `wt publish`)** |

`mabox` already implements the hardest 80% of this stack (`MountKind::Shadow`,
`hide_paths`, `mabox-proxy` placeholder secrets, cross-platform zero-Docker
runtimes, APFS/XFS CoW reflinks, and OCI `Template` baking). What is missing is
the **last-mile coding workflow** wrapped cleanly above the sandbox layer:

1. Zero-ceremony lifecycle (auto-create & auto-exit local `mabox dev` on demand
   with sensible repo security defaults);
2. Safe, host-validated export of source changes (`wt diff`, `wt publish`);
3. Cheap code-level savepoints (`wt step`, `wt rollback`) distinct from
   heavyweight VM checkpoints;
4. Multi-agent branch integration inside warm VMs (`wt merge`).

## Core Design Principles

1. **Strict Upper-Layer Boundary**:
   - `crates/mabox-workspace` MUST communicate with `mabox` exclusively through
     its public HTTP control/edge API (abstracted behind a typed client trait)
     plus standard `git` tooling.
   - `mabox-workspace` MUST NOT depend on `mabox-storage`, `mabox-node`,
     `mabox-firecracker`, `mabox-uffd`, or control-plane database internals.
   - Core `mabox` remains free of Git or coding-workflow semantics.
2. **Local-First Zero Cloud Friction, Cloud-Identical Semantics**:
   - On a developer's laptop (macOS Apple VZ, Linux KVM/namespaces, Windows
     WSL2), worktrees run 100% locally via `MountKind::Shadow` and local CoW
     storage — zero cloud sync, zero remote latency, and local secrets never
     leave the host.
   - Pointing `MABOX_ENDPOINT` at a cloud cluster keeps the exact same
     `mabox worktree` (`wt`) commands and `@mabox/sdk` API, switching the base
     backing from local `Shadow` mounts to warm `Template` Golden Snapshots.
   - Hybrid cloud-compute / local-key workflows work out of the box: run heavy
     agent builds in cloud sandboxes, then `wt diff` / `wt publish` clean
     source patches back to the laptop's local Git repository.
3. **Right Primitive for the Right Granularity**:
   - **High-frequency code edits & undo** -> in-VM Git commits (milliseconds,
     kilobytes).
   - **Environment/service/memory branching & cloud pause** -> `mabox` VM
     checkpoints & CoW `fork`.
   - **Never take a full VM checkpoint on every single file edit.**
4. **Transparent Runtime Efficiency (No Implementation-Detail Knobs)**:
   - Deferring microVM creation until the first command execution (`exec` /
     `shell` / `preview`) is an internal runtime optimization, not a
     user-facing boolean config flag.
   - Keep `mabox-guest-agent` (PID 1) minimal in Phase 1; reuse existing
     Zero-DB Edge/VSOCK `read_file` / `write_file` and pressure-triggered
     `virtio-balloon` rather than expanding PID 1 attack surface prematurely.
5. **Fail-Closed Host Safety**:
   - Untrusted guest code MUST NEVER be able to overwrite host `.env` files,
     `.git/hooks`, `.git/config`, symlinks escaping the repo, or trigger host
     Git hooks during `diff`, `merge`, or `publish`.

## Terminology Alignment

To eliminate ambiguity across `mabox` core and `mabox-workspace`, this RFC
adopts four distinct terms:

| Term | Owner | Scope & Meaning | Typical Lifetime / Frequency |
| :--- | :--- | :--- | :--- |
| **`Worktree`** (`mabox worktree` / `wt`) | `mabox-workspace` | One named isolated coding branch for a repository, backed by a frozen base tree + a `mabox` sandbox mounted at `/repo`. | Per task / per agent |
| **`Step`** | `mabox-workspace` | A lightweight **code-only savepoint** stored as an in-VM Git commit on `refs/mabox/wt/<name>`. Used for cheap rewind (`wt rollback`) and clean patch generation. | High frequency (per edit batch or test pass; ms, KB) |
| **`Checkpoint`** | `mabox` core | A **sandbox-scoped full VM state** (guest memory + writable disk + VM registers) created by `pause` (stops VM) or `checkpoint` (keeps VM running). Used for VM-level `fork`, `transaction`, `restore --vm`, and cloud `autopause`. | Low-to-medium frequency (pre-fork, high-risk op, cloud idle) |
| **`Snapshot`** (Golden / Template Snapshot) | `mabox` core (`Template`) | A **sandbox-independent, reusable read-only base** baked via `mabox template build` (ADR-011) or promoted from a warm checkpoint for 0->N sandbox creation. | Infrequent (per template/dependency refresh) |

> **Companion Core Cleanup (Prerequisite / Phase 0)**:
> In `mabox-control`, `CommandRequest::Snapshot` currently aliases
> `CommandRequest::Pause` and transitions the sandbox to `DesiredState::Paused`,
> while CLI uses `mabox snapshot ls|inspect|rm` for `/v1/checkpoints`. Before
> `mabox-workspace` ships, `mabox` core should align:
> - `pause`: stops the sandbox (`DesiredState::Paused`) and commits a checkpoint;
> - `checkpoint` (non-stopping): commits a checkpoint while keeping the sandbox
>   `Running`;
> - CLI management commands clearly aligned with `checkpoint` vs. template
>   `snapshot`.

## Architecture

```text
+-------------------------------------------------------------------+
| Frontends                                                         |
|   mabox worktree | wt (mabox-cli)  WorkspaceProject (@mabox/sdk)  |
|   [Future: mabox worktree mcp      / TUI dashboard]               |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
| crates/mabox-workspace  (#![forbid(unsafe_code)])                 |
|   - Project config (.mabox/workspace.toml)                        |
|   - Worktree registry (~/.mabox/worktrees/<repo-id>/state.json)   |
|   - Auto-create / auto-exit local `mabox dev` lifecycle manager   |
|   - Deferred VM materialization (frozen CoW base + manifest stage)|
|   - Host-side patch validator & temp-index Git publisher          |
|   - Guest Git step/diff/3-way-merge orchestrator                  |
+---------------------------------+---------------------------------+
                                  | Public HTTP / Edge API only
                                  v
+-------------------------------------------------------------------+
| mabox Control + Runtime Layer (unchanged)                         |
|   Local: `mabox dev` (Apple VZ / Firecracker / Linux-NS / WSL2)   |
|          + MountKind::Shadow (VirtioFS ro + overlayfs + hide)     |
|          + APFS / XFS CoW reflinks + evict_on_pause               |
|   Cloud: `mabox-control-server` + Firecracker KVM nodes           |
|          + ADR-011 Template (Golden Snapshot) + S3/GCS CAS        |
+-------------------------------------------------------------------+
```

### Crate Placement & Dependencies

- Add `crates/mabox-workspace` to the workspace `Cargo.toml` with
  `#![forbid(unsafe_code)]` and workspace Clippy pedantic lints.
- `crates/mabox-cli` depends on `mabox-workspace` to expose `mabox worktree`
  with short alias `mabox wt`.
- `sdk/ts/src/workspace.ts` implements the matching `WorkspaceProject` and
  `Workspace` TypeScript facade directly on top of `MaboxClient` and `Sandbox`
  (zero new runtime dependencies).

### Project Configuration & Local State

#### 1. Project Config (`.mabox/workspace.toml`, optional & shareable)

```toml
version = 1

# Guest mount path for the repository (default: "/repo")
workdir = "/repo"

# Default base for `mabox wt fork` when --base is omitted:
#   "working-tree" | "HEAD" | "origin/main" | any git ref
default_base = "working-tree"

# Default Git branch prefix for `mabox wt publish --mode branch`
publish_branch_prefix = "mabox/"

# Optional cloud/local OCI template (ADR-011); omitted in local mode uses default rootfs
# template = "my-app-dev"

# Default command used by `wt merge --verify` and `wt publish --verify`
# test_cmd = "cargo test --workspace"

[runtime]
# Local idle eviction: after N seconds with zero active execs, PTYs,
# port-forwards, or background services, pause + evict VM to 0 MiB host RAM.
# Set 0 to keep VMs resident until explicitly removed.
idle_evict_secs = 120

[shadow]
# Merged with built-in non-overridable security defaults unless explicitly relaxed
hide = [
  ".env",
  ".env.*",
  ".git/hooks",
  "*.pem",
  "*.key",
]

[network]
# Default: deny all egress unless allowlisted
allow_hosts = [
  "api.github.com",
  "registry.npmjs.org",
  "crates.io",
]

[secrets]
# Placeholder-injected via mabox-proxy; real value never enters guest.
# Local dev uses env:// or file://; cloud deployments swap to vault://.
# GITHUB_TOKEN = { ref = "env://GITHUB_TOKEN", hosts = ["api.github.com", "github.com"] }
```

#### 2. Local Worktree Registry (`~/.mabox/worktrees/<repo-hash>/state.json`)

Stored **outside** the host repository so `git status` in the user's repo stays
100% clean. Tracks per-project worktree records:

```json
{
  "schema_version": 1,
  "repo_root": "/Users/dev/projects/my-app",
  "endpoint": "http://127.0.0.1:8080",
  "tenant": "default",
  "worktrees": {
    "feat-api": {
      "sandbox_id": "wt-my-app-feat-api-9f2a",
      "state": "running",
      "parent_worktree": null,
      "base_spec": "working-tree",
      "base_commit": "8752f173283e2730a64e4c73eec2c8c2bcf646c7",
      "mount_path": "/repo",
      "mode": "local_shadow",
      "frozen_lowerdir": "/Users/dev/.mabox/worktrees/<repo-hash>/bases/feat-api",
      "hide_paths": [".env", ".env.*", ".git/hooks", "*.pem", "*.key"],
      "created_at_unix_ms": 1796245200000
    }
  }
}
```

Reconciliation invariant: `wt ls` and mutating commands cross-check the local
registry against live `GET /v1/sandboxes` state and mark externally destroyed
sandboxes as `orphaned` / stale rather than failing opaquely.

### Auto-Create & Auto-Exit Local Daemon

When targeting the default local endpoint (`http://127.0.0.1:8080`, with no
explicit remote `MABOX_ENDPOINT`):

1. **Auto-Create**:
   - `mabox wt` probes `GET /healthz` with a short timeout (~150 ms).
   - If unreachable, it acquires `~/.mabox/state/dev.spawn.lock`, spawns a
     detached `mabox dev --quiet --auto-exit-idle-secs 300` process logging to
     `~/.mabox/state/dev.log`, and waits up to 10 s for `/healthz` + at least
     one healthy local node.
2. **Auto-Exit (Zero Background Bloat)**:
   - Only applies to auto-spawned background `mabox dev` instances (an explicit
     foreground `mabox dev` invoked by the user NEVER auto-exits).
   - Once **zero active/paused sandboxes remain** AND no HTTP/VSOCK activity
     occurs for `--auto-exit-idle-secs` (default `300` s), `mabox dev` shuts
     down cleanly and releases its PID/lock file.
   - The next `mabox wt` call transparently auto-spawns it again.
3. Users can disable auto-spawn with `MABOX_NO_AUTO_DEV=1` or override the idle
   timeout with `MABOX_DEV_IDLE_EXIT_SECS`.

## Base Selection & Transparent Deferred VM Materialization

### Flexible `--base` Selection

`mabox wt fork <name>` supports every common branching base explicitly:

| Base Form | Example | Semantics |
| :--- | :--- | :--- |
| **`working-tree`** (default) | `mabox wt fork a` | Freezes the host's exact directory tree at fork time (including uncommitted edits and warm deps). `refs/mabox/base` anchors to that frozen tree so `wt diff` shows **strictly the agent's delta**. |
| **Local Git ref / commit** | `mabox wt fork a --base HEAD`<br>`mabox wt fork a --base main`<br>`mabox wt fork a --base <sha>` | Checks out the exact tracked tree of `<ref>` inside the isolated `/repo` while still inheriting warm ignored dependencies (`node_modules`/`target/`) from the frozen shadow base (or cloud Template). Unaffected by dirty host edits. |
| **Remote tracking ref** | `mabox wt fork a --base origin/main` | Optionally fetches (`--fetch`) and starts cleanly from `origin/main` while preserving warm dependency caches. |
| **Another live worktree** | `mabox wt fork b --from a` | Captures a non-stopping VM checkpoint on `a` (if materialized) and runs `op: "fork"` (APFS/XFS CoW + overlay preservation), cloning both in-progress edits and warm services/memory. |

`mabox wt diff <name>` defaults to diffing against the worktree's own
`refs/mabox/base`, and also accepts `--base HEAD`, `--base origin/main`, or
`--base <other-wt>` for full branch comparison.

### Transparent Deferred VM Creation (Zero-RAM Pre-Exec Stage)

Because VM launch timing is an internal implementation detail, `mabox-workspace`
may defer microVM startup until the first execution requires a VM — with
**zero user-facing config flag** and **strict semantic equivalence**:

1. At local `wt fork`, `mabox-workspace` immediately freezes an immutable
   CoW `lowerdir` (APFS `clonefile` / XFS `FICLONE`, O(1), 0 MiB RAM) so host
   edits after fork never cause drift.
2. While the worktree stays in `staged` (pre-VM) state, file-only operations
   (`read` / `write` / `edit` / `diff`) read through `frozen_lowerdir` overlaid
   by a host-side **case-sensitive manifest + content-hashed staging store**
   (avoiding macOS APFS case-insensitivity bugs and enforcing the exact same
   `hide_paths` rules).
3. The first `wt exec`, `wt shell`, `wt preview`, `--vm` step, or access
   outside `/repo` transparently boots the microVM from Golden Snapshot,
   mounts `frozen_lowerdir` via `VirtioFS + overlayfs`, replays the small
   staged manifest (typically a handful of source files, < 2 ms) into the
   guest's native ext4 `upperdir`, and transitions state to `running`.
4. Worktrees bound to a `Template` with a `start_cmd` background service boot
   eagerly on `wt fork` so services are ready immediately.

### Idle Resource Guardrails

- **Local `idle_evict_secs`**: Reuses `mabox`'s existing `evict_on_pause` to
  reclaim idle worktree RAM to `0 MiB` on local SSD + CoW when an agent is
  thinking or waiting for human review.
- **Safety Invariants (Never Auto-Evict When)**:
  - An `exec` command is actively running;
  - An interactive `shell` PTY is attached;
  - A `port-forward` / `preview` TCP connection is active;
  - The worktree was launched from a template with a `start_cmd` background
    service (unless explicitly overridden).
- **Minimal PID 1 Discipline**: Phase 1 uses `mabox-guest-agent`'s existing
  Zero-DB Edge/VSOCK `read_file` / `write_file` / `stat` / `list_dir` and
  `exec` primitives plus existing pressure-triggered `virtio-balloon`
  (64 MiB floor). Additional guest-agent RPCs (`batch_read`, `edit`, `grep`)
  will only be considered if measured end-to-end benchmarks prove they are a
  bottleneck.

## Local Mode vs. Cloud Mode Mechanics

| Lifecycle Operation | Local Mode (`127.0.0.1:8080`) | Cloud Mode (`https://...`) |
| :--- | :--- | :--- |
| **`wt fork <name>` (from repo)** | Freezes `MountKind::Shadow` (`$REPO_ROOT:/repo`, `ephemeral`, `hide_paths`). O(1) via `VirtioFS + overlayfs`; inherits host `node_modules`/`target/` immediately. | Creates sandbox from project's `Template` (Golden Snapshot with pre-installed deps). Applies selected `--base` delta cleanly via guest FS + `git apply`, then tags `refs/mabox/base`. |
| **`wt fork <child> --from <parent>`** | Non-stopping local VM checkpoint on `<parent>` + `op: "fork"` (APFS/XFS CoW + overlay preservation). | Non-stopping checkpoint on `<parent>` + `op: "fork"` (with optional `policy_override`). |
| **`wt step` / `wt rollback`** | In-VM Git commit/reset on `refs/mabox/wt/<name>` (~10 ms, KB-scale). Optional `--vm` uses `mabox` checkpoint/restore. | Identical. |
| **`wt diff` / `wt merge`** | Extracts clean source patch from guest `/repo` relative to `refs/mabox/base`; validates on host; applies via Git 3-way merge inside target VM. | Identical. |
| **`wt publish`** | Applies validated patch into host Git repo via temp-index `git update-ref` (`--mode branch`), working tree (`--mode working-tree`), or stdout patch (`--mode patch`). | Applies back to developer's local host Git repo (hybrid mode: cloud compute, local private keys stay on laptop) OR pushes from cloud sandbox via Vault-backed `mabox-proxy` (`--mode pr` / `--push`). |
| **`wt refresh`** | No-op for shadow mounts (host working tree is live); optional rebuild if using a local template. | Re-bakes the project's warm Golden Snapshot from latest `origin/main` + incremental dependency install (`ADR-011`). |

> **Shadow-Mount Git Isolation Detail**:
> Inside a local `Shadow` mount, `/repo/.git` is also overlaid by `overlayfs`.
> Any `git commit`, `git reset`, or `refs/mabox/wt/<name>` ref created inside
> the VM writes strictly to the VM's private `overlayfs` upper layer — **zero
> bytes are written to the host's `.git` directory**.

## CLI Command Surface (`mabox worktree` / `mabox wt`)

All commands support `--json` for deterministic script/agent parsing, and
global `--endpoint`, `--token`, `--tenant` flags inherited from `mabox`.

| Command | Arguments & Key Flags | Behavior |
| :--- | :--- | :--- |
| `mabox wt init` | `[dir] [--template T] [--test-cmd CMD] [--default-base REF]` | Initializes `.mabox/workspace.toml` (idempotent), checks local host readiness (`doctor` / `init` hint), records repo defaults. |
| `mabox wt fork` | `<name> [--base working-tree\|HEAD\|origin/main\|<ref>] [--fetch] [--from <wt>] [--template T] [--allow-host H]... [--secret SPEC]... [--hide P]... [--exec CMD]` | Creates an isolated worktree `<name>`. Supports any `--base` (default `working-tree`) or VM-level CoW cloning from another live worktree (`--from <wt>`). Optional `--exec` runs an initial command immediately. |
| `mabox wt ls` | `[--all-projects]` | Lists worktrees for the current repo: name, state (`Staged`/`Running`/`Paused`/`Orphaned`), base/parent, modified file count, step count, preview port. |
| `mabox wt exec` | `<name> [--cwd PATH] [--env K=V]... [--] <cmd...>` | Runs a command inside `<name>` (default `cwd = /repo`), streaming stdout/stderr and propagating exact exit code. Transparently materializes VM if still `Staged` or `Paused`. |
| `mabox wt shell` | `<name> [--cwd PATH]` | Attaches an interactive PTY shell inside `<name>` at `/repo` over VSOCK. |
| `mabox wt preview` | `<name> <host_port:guest_port>` | Local: opens VSOCK `port-forward`. Cloud: mints authenticated `previewUrl`. |
| `mabox wt step` | `<name> -m <msg> [--vm]` | Creates a lightweight code savepoint (`refs/mabox/wt/<name>`) inside `/repo`. With `--vm`, also commits a full `mabox` VM checkpoint and links it in step metadata. |
| `mabox wt log` | `<name> [--limit N]` | Displays step history (commit hash, message, file stats, optional linked VM checkpoint ID). |
| `mabox wt rollback` | `<name> [--step <ref>] [--vm <checkpoint_id>]` | Default: rewinds `/repo` code to previous step (or `--step`) via in-VM Git reset (~10 ms). With `--vm`: rolls back the entire microVM (memory + processes + disk) via `mabox restore`. |
| `mabox wt diff` | `<name> [--base <ref\|wt>] [--stat] [--name-only]` | Returns clean source diff of `<name>` vs. its base (or explicit `--base`), filtered through the host-side safety validator. |
| `mabox wt merge` | `<target> <source> [--verify] [--keep-source]` | Exports validated source patch from `<source>` and performs a Git 3-way merge inside `<target>`'s warm VM (keeping `<target>`'s warm build cache). With `--verify`, runs `test_cmd` after a clean merge. On conflict, leaves markers inside `<target>` and returns structured conflict paths. |
| `mabox wt publish` | `<name> [--mode branch\|working-tree\|patch] [--branch B] [--message M] [--verify] [--force]` | Promotes validated source changes out of `<name>` (default `--mode branch`, creating/updating `refs/heads/mabox/<name>` or `--branch` without touching the user's host working tree). |
| `mabox wt sync` | `<name> [--from <ref>]` | Exports delta from `<ref>` (default `HEAD`, also supports `origin/main`) and merges it into `<name>`'s warm VM without losing installed deps or build caches. |
| `mabox wt rm` | `<name> [--all] [--force]` | Destroys the worktree's sandbox, removes frozen lowerdir & staging data, and prunes registry entry. Refuses if `<name>` has unpublished source changes unless `--force`. |
| `mabox wt refresh` | `[--template T]` | (Template / cloud mode) Re-bakes the project's warm Golden Snapshot from latest `origin/main` + incremental dependency install. |

### Ergonomic Example Flow

```bash
# In any local git repository (auto-spawns `mabox dev`, auto-exits when idle):
mabox wt init

# Launch parallel isolated agent worktrees from different bases:
mabox wt fork feat-api                       # from current working tree (warm deps, .env hidden)
mabox wt fork feat-ui --base origin/main     # cleanly from origin/main (still warm deps)

# Agents work independently inside isolated microVMs:
mabox wt exec feat-api -- cargo test -p api
mabox wt exec feat-ui  -- pnpm test

# Mid-task Best-of-N sub-fork (clones live overlay + warm services/memory):
mabox wt fork feat-api-alt --from feat-api

# Inspect clean diffs without touching the host directory:
mabox wt diff feat-api --stat
mabox wt diff feat-ui --base origin/main --stat

# Merge feat-ui into feat-api's warm VM and verify combined build:
mabox wt merge feat-api feat-ui --verify

# Publish directly to a clean Git branch on host (even if host working tree is dirty):
mabox wt publish feat-api --branch feat/combined

# Clean up (background `mabox dev` auto-exits after idle window):
mabox wt rm --all --force
```

## TypeScript SDK Surface (`@mabox/sdk`)

`sdk/ts/src/workspace.ts` exposes the same workflow idiomatically for Node/TS
agent harnesses and orchestrators:

```ts
export interface WorkspaceProjectOptions {
  client?: MaboxClient;
  endpoint?: string;
  token?: string;
  tenant?: string;
  template?: string;
  workdir?: string;
  defaultBase?: string;
  publishBranchPrefix?: string;
  idleEvictSecs?: number;
  hide?: string[];
  allowHosts?: string[];
  secrets?: Record<string, SecretConfig>;
  testCmd?: string;
}

export interface WorkspaceForkOptions {
  base?: "working-tree" | "HEAD" | string;
  fetch?: boolean;
  from?: Workspace | string;
  template?: string;
  allowHosts?: string[];
  secrets?: Record<string, SecretConfig>;
  hide?: string[];
}

export interface WorkspaceMergeResult {
  status: "clean" | "conflict" | "verify_failed";
  stepCommit?: string;
  conflicts: string[];
  verifyExitCode?: number;
  verifyOutput?: string;
}

export interface WorkspacePublishOptions {
  mode?: "branch" | "working-tree" | "patch";
  branch?: string;
  message?: string;
  verify?: boolean;
  force?: boolean;
}

export class WorkspaceProject {
  static open(repoDir: string, options?: WorkspaceProjectOptions): Promise<WorkspaceProject>;

  fork(name: string, options?: WorkspaceForkOptions): Promise<Workspace>;
  list(): Promise<WorkspaceSummary[]>;
  get(name: string): Promise<Workspace>;
  remove(name: string, options?: { force?: boolean }): Promise<void>;
  refreshTemplate(): Promise<TemplateRecordView>;

  /** Ready-to-wire tool definitions for LLM agents & future MCP server. */
  asTools(): AgentToolDefinition[];
}

export class Workspace {
  readonly name: string;
  readonly sandbox: Sandbox | null;

  exec(command: string | string[], options?: ExecOptions): Promise<ExecResult>;
  fork(childName: string, options?: WorkspaceForkOptions): Promise<Workspace>;
  step(message: string, options?: { vmCheckpoint?: boolean }): Promise<WorkspaceStepView>;
  log(options?: { limit?: number }): Promise<WorkspaceStepView[]>;
  rollback(options?: { step?: string; vmCheckpointId?: string }): Promise<void>;
  diff(options?: { base?: string; stat?: boolean; nameOnly?: boolean }): Promise<string>;
  mergeFrom(source: Workspace | string, options?: { verify?: boolean }): Promise<WorkspaceMergeResult>;
  publish(options?: WorkspacePublishOptions): Promise<WorkspacePublishResult>;
  sync(options?: { fromRef?: string }): Promise<WorkspaceMergeResult>;
  remove(options?: { force?: boolean }): Promise<void>;
}
```

## Clean Source Export & Security Invariants

Because the microVM runs untrusted agent code, the **host-side boundary** on
`wt diff`, `wt merge`, and `wt publish` MUST treat every byte coming out of the
guest as untrusted input:

1. **Patch-Only Export (Never Raw Overlay Copy-Back)**:
   - Changes are extracted as a canonical Git diff (`git diff --binary
     refs/mabox/base`) plus non-ignored untracked files staged in a temporary
     in-VM index (`GIT_INDEX_FILE=/tmp/mabox-export.idx git add -A` followed by
     `git diff --cached --binary refs/mabox/base`).
   - `.gitignore` rules automatically exclude `node_modules`, `target/`,
     `.venv`, and build caches from source patches.
2. **Host-Side Patch & Path Validation (Fail-Closed)**:
   - Before any patch is printed, applied, or committed on the host, the
     host-side Rust/TS validator parses every diff header (`diff --git`,
     `---`, `+++`, `rename from/to`, `GIT binary patch`) and **rejects** the
     entire operation if any path:
     - is absolute, contains `..`, NUL bytes, or Windows drive prefixes;
     - targets `.git` or `.git/**` (including `.git/hooks`, `.git/config`,
       `.git/modules`, or case-insensitive equivalents on macOS/Windows);
     - matches any configured `hide_paths` pattern (`.env`, `.env.*`, `*.pem`,
       `*.key`, etc.);
     - creates a symlink whose target is absolute or escapes the repository
       root;
     - exceeds configurable max patch size (default `32 MiB`, overridable via
       `--max-patch-bytes`) to prevent host memory/disk DoS.
3. **Zero Host Git Hook Execution**:
   - Every host-side `git` invocation MUST pass:
     `-c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.autocrlf=false`
     (and `-c protocol.file.allow=never` where applicable), ensuring a guest
     can never trigger code execution on the host via planted hooks or repo
     config.
4. **Non-Destructive Host Branch Publishing (Temp-Index Commit)**:
   - `wt publish --mode branch` builds the new commit using an isolated
     temporary index (`GIT_INDEX_FILE=<tmp>`):
     1. `git read-tree <base_commit>`
     2. `git apply --cached --3way` (or clean `git apply --cached`)
     3. `tree=$(git write-tree)`
     4. `commit=$(git commit-tree $tree -p <base_commit> -m <msg>)`
     5. `git update-ref refs/heads/<branch> $commit` (atomic CAS if branch
        exists, refusing non-fast-forward unless `--force`).
   - This guarantees publishing **never touches, stashes, or conflicts with the
     developer's active host working tree**.
5. **Working-Tree Mode Atomicity**:
   - `wt publish --mode working-tree` runs `git apply --check` first and aborts
     with zero host edits if any hunk fails to apply cleanly.

## Non-Goals

- **No custom FUSE/NFS filesystem inside `mabox`**: Native kernel ext4 +
  `MountKind::Shadow` + Git remain the storage layers.
- **No `--shared-vm` (multi-worktree shared VM)**: Breaks port isolation,
  `/tmp` and system-package isolation, OOM isolation, and per-worktree
  `rollback --vm`. Every worktree owns its own isolated VM boundary.
- **No binary/build-artifact 3-way merging (`.lww`)**: Build outputs and
  installed dependencies stay per-VM (inherited at O(1) on fork) and are never
  merged across branches.
- **No premature `mabox-guest-agent` bloat in Phase 1**: Do not add regex/grep
  or complex editors into PID 1 until real benchmarks prove existing VSOCK
  `fs` + `exec` are insufficient.
- **No replacement of `mabox` core commands**: `mabox create`, `exec`, `pause`,
  `resume`, `fork`, `restore`, `template` remain first-class low-level sandbox
  primitives for RL rollouts, cloud services, and custom orchestrators.
- **No built-in TUI or MCP server in Phase 1**: Both are thin adapters over
  `mabox-workspace` and `WorkspaceProject.asTools()` in Phase 4.

## Phased Delivery Plan

### Phase 0 — Core Terminology & Non-Stopping Checkpoint Alignment
- Split stopping `op: "pause"` (`DesiredState::Paused`) from non-stopping
  `checkpoint` (`DesiredState::Running`) in `mabox-control`.
- Align `mabox checkpoint` vs. template `golden_snapshot` naming across CLI,
  HTTP docs, and SDK.

### Phase 1 — Rust Core Crate & Local Closed Loop (`crates/mabox-workspace` + `mabox worktree` / `wt`)
- Create `crates/mabox-workspace` with HTTP client trait, `.mabox/workspace.toml`
  loader, `~/.mabox/worktrees/<repo-id>/state.json` registry, and auto-create /
  auto-exit local `mabox dev` lifecycle manager.
- Implement host-side patch parser & security validator (path traversal,
  `.git/**`, `hide_paths`, symlink escapes, size cap) and temp-index Git
  branch publisher (`-c core.hooksPath=/dev/null`).
- Wire `mabox worktree` (alias `mabox wt`) subcommands
  `init|fork|ls|exec|shell|preview|diff|publish|rm` into `crates/mabox-cli`,
  supporting `--base working-tree|HEAD|origin/main|<ref>` and `--from <wt>`.
- Integration tests covering Apple VZ / Firecracker / Linux-NS / container
  shadow mounts, hidden `.env` protection, malicious `.git/hooks` patch
  rejection, dirty-host-worktree branch publishing, and auto-exit of idle
  background `mabox dev`.

### Phase 2 — Steps, Rewind, Warm Merge & Deferred VM Materialization
- Implement `wt step`, `wt log`, `wt rollback` (both Git code rewind and
  `--vm` full checkpoint restore), `wt sync`, and `wt merge <dst> <src>
  [--verify]`.
- Add structured JSON output for clean merges, merge conflicts, and test
  verification failures.
- Implement transparent deferred VM materialization (frozen CoW lowerdir +
  case-sensitive manifest staging -> ext4 replay on first `exec`) and guarded
  `idle_evict_secs` local RAM reclamation.

### Phase 3 — TypeScript SDK Parity & Cloud Warm-Template Mode
- Add `sdk/ts/src/workspace.ts` (`WorkspaceProject`, `Workspace`,
  `asTools()`) matching the Rust crate's behavior and wire protocol.
- Add cloud template mode (`wt init --template`, automatic base delta
  injection on cloud `wt fork`, hybrid local-key `wt publish`, and
  `wt refresh`).

### Phase 4 — Agent Ecosystem Adapters & Local Storage Fast Paths (Follow-Up)
- Thin MCP server (`mabox wt mcp`) exposing the exact `worktree` call table to
  Claude Code, Codex, Cursor, and DSH.
- Optional lightweight local TUI for watching parallel agent worktrees,
  inspecting diffs, and one-key publish/discard.
- **Zero-redundancy local CoW optimization (default path, priority)**:
  - Keep `VirtioFS (ro) + overlayfs (redirect_dir=on)` as the default local
    data plane: zero redundant repo-sized disk copy (shares APFS physical
    extents with the host repo), O(1) lowerdir directory renames via
    `redirect_dir=on`, native ext4 write/delete speed inside the VM, and
    single-file VM checkpoint/fork via `rootfs.ext4`.
  - Eliminate the redundant second host-side `clonefile` walk between
    `mabox-workspace`'s frozen base and `AppleVzRuntime`'s `stage/shadow_*`,
    and use directory-level APFS `clonefile` for clean subtrees that contain no
    `hide_paths` matches — cutting 10k-file `fork + boot` without adding disk
    redundancy.
- **Optional native cache disk (`base.ext4` + `virtio-blk`, explicit opt-in)**:
  - For very large monorepos (100k+ files), high-fanout parallel agents
    (10+ concurrent worktrees), or heavy in-place large-binary edits where
    eliminating VirtioFS/overlayfs entirely matters more than disk footprint,
    allow opt-in per-repo or per-directory `base.ext4` block-image caching
    (built from a chosen root/subdir with `hide_paths` excluded, cloned via O(1)
    APFS `clonefile(base.ext4, wt.ext4)` and attached as a second `virtio-blk`
    disk, applying only the small dirty host delta on fork).
  - Explicitly a **1× disk-space-for-speed trade-off** (one GC-able cached disk
    image per opted-in repo, shared block-for-block across all worktrees via
    APFS sparse CoW), therefore never forced by default; shares the exact same
    `virtio-blk` mount model as cloud volumes/Firecracker.

## Acceptance Criteria

1. Running `mabox wt init && mabox wt fork a` inside a local Git repository
   automatically starts background `mabox dev` (if needed) and yields an
   isolated worktree with host dependencies immediately accessible at `/repo`
   and `.env` invisible inside the guest; after `mabox wt rm a --force` and the
   idle window elapses, auto-spawned `mabox dev` exits cleanly.
2. `mabox wt fork b --base origin/main` starts from clean `origin/main`
   unaffected by dirty host files, while `mabox wt fork c --from a` clones
   `a`'s in-progress edits and live VM state without mutating `a` or the host.
3. `mabox wt diff a` produces a clean patch excluding `.gitignore` artifacts and
   fails closed if the guest attempts to touch `.git/hooks`, `.env`, or escape
   `/repo` via symlinks/`..`.
4. `mabox wt merge a b --verify` merges `b`'s source changes into `a`'s warm VM
   via Git 3-way merge, preserves `a`'s warm build cache, and surfaces
   structured conflict paths when overlapping edits occur.
5. `mabox wt publish a --branch feat/agent-a` creates/updates the host Git
   branch atomically even when the developer's host working directory has
   uncommitted local edits, with zero host Git hook execution.
6. The exact same `mabox wt` commands and `@mabox/sdk` `WorkspaceProject` calls
   run unchanged against both local `mabox dev` and a remote cloud
   `mabox-control-server` (backed by an ADR-011 `Template`).
7. `crates/mabox-workspace` compiles with `#![forbid(unsafe_code)]`, passes
   `clippy::pedantic`, and has zero Cargo dependencies on `mabox-storage`,
   `mabox-node`, or `mabox-firecracker`.
