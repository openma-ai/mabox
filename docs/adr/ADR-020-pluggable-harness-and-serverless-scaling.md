# ADR-020: Pluggable Versioned Harness Catalog, Stdio ACP Proxy, and Serverless Agent Scaling

- **Status**: Accepted (Stages A, B, and C implemented)
- **Date**: 2026-12-06
- **Prerequisites**: [ADR-008](./ADR-008-shared-template-lazy-memory-fast-path.md), [ADR-011](./ADR-011-oci-template-builder.md), [ADR-013](./ADR-013-production-fast-path-snapshot-network-and-defaults.md), [ADR-014](./ADR-014-abstract-isolation-tiers-and-serverless-services.md), [ADR-015](./ADR-015-host-managed-vfs.md), [ADR-019](./ADR-019-memory-layer-compaction-pareto-frontier.md)

---

## 1. Context & First-Principles Positioning

Migrating and scaling existing local-first coding harnesses (OpenMA, Codex, Pi, Claude Code, OpenCode, Gemini CLI, Cline CLI) onto cloud and local sandboxes surfaces three structural bottlenecks:

1. **`N x M` Image Explosion & Runtime Install Tax**:
   - Users bring thousands of arbitrary business or evaluation OCI images (monorepo CI images, SWE-bench, Harbor / Terminal-Bench tasks). Some images are clean; others already contain pre-baked, older harness binaries (such as `/usr/local/bin/codex`).
   - Rebuilding `N x M` combined images explodes storage and cache churn; running `apt` / `npm install` inside each sandbox at runtime costs `30–90 s` per trial, breaks offline/air-gapped evals, hits registry rate limits at high concurrency, and fails across heterogeneous Linux distros (Alpine musl, older Ubuntu glibc, missing Node versions).
2. **Wait-Time Compute Tax (80–90% LLM/Human Waiting)**:
   - Agents spend most wall-clock time waiting on LLM inference, user reading/approvals, or pure file read/search/edit operations rather than running heavy POSIX commands.
3. **Universal Stdio ACP Client Interoperability**:
   - Modern IDE and orchestrator clients (Zed, T3 Code, Antigravity, JetBrains, custom agent orchestrators) standardize on **ACP (Agent Client Protocol) over NDJSON `stdio`** (`JSON-RPC 2.0` newline-delimited frames on `stdin`/`stdout`, with `stderr` strictly isolated for diagnostics).
   - Wrapping a remote sandbox over a PTY corrupts ACP JSON-RPC framing (mixing `stderr` into `stdout`, echoing input, translating `\n` to `\r\n`); wrapping over SSH breaks serverless auto-pause/auto-resume and adds unnecessary daemon/key complexity.

### Non-Negotiable Architectural Invariants

1. **Never modify model-facing tools**: Never rename built-in tools or alter their JSON schemas, descriptions, truncation rules, or error formats. Modifying tools breaks post-training/RL distributions and prompt caching. Execution decoupling is permitted **only below the tool layer** (`Operations` / execution protocol) or transparently on the **stdio ACP transport wire**.
2. **Stay strictly on the Pareto frontier ([AGENTS.md](../../AGENTS.md))**:
   - **Reject "small container + reverse FUSE + shell shim" illusions** for closed-source monolithic harnesses.
   - **Reject PTY or SSH for ACP / agent stdio transport**: use native 8-bit-clean **3-pipe (`stdin`/`stdout`/`stderr` separated)** WebSocket / `vsock:1024` streams.
   - **Converge on two clean, non-overlapping Pareto tracks**:
     - **Track A (Native Brain-Hand Split)**: Tool-call-level `Dormant` (0 compute) + Minimal Pushdown + `coalesce_auto_wake` for harnesses with native below-tool seams (Codex `codex-exec-server`, Pi `*Operations`).
     - **Track B (Single-Sandbox Physical Elasticity + ACP Turn-Aware Auto-Pause)**: High-ratio `overcommit_cpu`, `mabox-ublk` 256 KiB lazy rootfs & shared template pages, `mabox-uffd`, `virtio-balloon`/`free_page_reporting`, [ADR-019](./ADR-019-memory-layer-compaction-pareto-frontier.md) template-pinned & fork-shared memory layers, ACP turn-boundary `autopause` / auto-resume, and `RestoreMode::Disk` vertical resize / harness version upgrade.
3. **Keep `mabox` core 100% harness-agnostic**: Core crates (`mabox-core`, `mabox-control`, `mabox-node`, `mabox-guest-agent`, `mabox-proxy`) implement only generic infrastructure primitives (read-only bundle mounts, two-step `MS_BIND | MS_REMOUNT | MS_RDONLY` path overrides, `cgroup v2 freezer`, clean 3-pipe stdio streaming, and generic JSON-RPC NDJSON ACP proxy/lifecycle FSM). Harness-specific flags, trajectory parsers, and ecosystem packages live strictly in `HarnessCatalog` metadata and thin outer packages.

---

## 2. Per-Harness Compatibility & Optimization Matrix

| Tier | Harness | Native Seam / Protocol | Primary Scaling Track | `mabox` Native Deliverable |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 0 (First-Party Flagship)** | **OpenMA** (`Brain` external, `tool-worker` in sandbox) | Brain/EventLog external; ACP stdio & `tool-worker` | Brain on `L0 wasmtime` / stateless service; `tool-worker` on Track B | `HarnessCatalog` versioned `openma-worker` mount; `MountKind::ObjectStore` (`BarrierSync`) for Memory; `mabox-proxy` token injection; `RestoreMode::Disk` OOM self-healing |
| **Tier 1 (Native Brain-Hand Deep Optimization)** | **Codex** (`openai/codex`) | `codex-exec-server-protocol` (WS JSON-RPC 2.0) + `codex-acp` stdio | **Track A** (scaling) & **Track B** (offline evals / `mabox acp`) | `HarnessCatalog` static musl bundle; `mabox acp` stdio proxy; `L1 crun` + `cgroup v2 freezer` for shared `codex app-server`; native `mabox-edge-proxy` `codex-exec-server` WS endpoint |
| **Tier 1 (Native Brain-Hand Deep Optimization)** | **Pi** (`pi-coding-agent`) | 7 pluggable `*Operations` (`Read`/`Write`/`Edit`/`Ls`/`Grep`/`Find`/`Bash`) | **Track A** | Thin `@mabox/pi-extension` binding 6 FS/Search interfaces to `Dormant` 0 compute and `BashOperations` to `/exec/stream` + `/exec/signal` |
| **Tier 2 (First-Class Generic Compatibility)** | **Claude Code / Agent SDK**, **OpenCode**, **Gemini CLI**, **Cline CLI** | ACP stdio (`opencode acp`, `gemini --experimental-acp`, `cline --acp`, `claude-code-acp`) / NDJSON `spawnClaudeCodeProcess` | **Track B** | `HarnessCatalog` self-contained read-only bundle + universal `mabox acp` stdio proxy over 3-pipe `/_mabox/agent/{sandbox}/stdio` (zero PTY, zero SSH) |
| **Tier 3 (Open Plugin Standard)** | **Custom / Private Harnesses** | User-defined ACP or CLI | Track A or B | Register any self-contained OCI/CAS bundle via `/v1/harnesses` or pass raw `cas://`/`oci://...@sha256:...` |

---

## 3. Decision 1: Pluggable Versioned `HarnessCatalog` & Zero-Rebuild Injection

Users deliver pure business or evaluation OCI images without installing or pinning any agent harness inside their Dockerfiles. `mabox` delivers versioned harnesses as orthogonal, read-only runtime plugins.

### 3.1 `HarnessCatalog` Contract (`crates/mabox-control/src/harness.rs`, parallel to `ProfileCatalog`)

- Routes:
  - `GET /v1/harnesses` — list all registered manifests (readable by all authenticated roles);
  - `GET /v1/harnesses/{id_or_ref}` — inspect by canonical `id@version` or bare `id` (resolves latest registered version);
  - `POST /v1/harnesses` — register/update a validated `HarnessManifest` (**Admin-only**);
  - `DELETE /v1/harnesses/{id_or_ref}` — remove one manifest by `id@version` or all versions of `id` (**Admin-only**);
  - Static bootstrap via `MABOX_HARNESSES_JSON` (same ergonomics as `MABOX_PROFILES_JSON`).
- Minimal declarative `HarnessManifest` fields:
  - `id` & `version` (addressed as `codex@0.48.0`, `claude-code@2.1.4`, `openma-worker@1.2.0`, bare `codex`, or raw digest-pinned `oci://...@sha256:...` / `cas://<sha256>`);
  - `artifacts_by_arch: BTreeMap<String, String>` (`linux/amd64`, `linux/arm64` immutable `cas://` or `oci://` refs);
  - `mount_path` (default `/.mabox/harness`, strictly outside `/` and `/workspace`);
  - `bin_rel_path` (default `bin`, prepended to `PATH` via `template_env` across all 7 runtimes);
  - `override_paths: Vec<String>` (e.g., `["/usr/local/bin/codex", "/usr/bin/codex"]`);
  - `env_defaults: BTreeMap<String, String>` (e.g., `CODEX_HOME=/.mabox/harness-home` — applied without overwriting explicit user env);
  - `default_egress_hosts: Vec<String>` and `secret_slots: Vec<String>` (advisory metadata; never silently weakens fail-closed `NetworkAction::Deny` sandboxes);
  - `acp_command: Vec<String>` (optional default ACP stdio server command launched by `mabox acp`, e.g. `["codex-acp"]`, `["opencode", "acp"]`).
- **Self-contained bundle rule**: Rust/Go harnesses ship as static musl binaries; Node/Bun/Python harnesses ship with a private portable runtime inside `/.mabox/harness`. Bundles MUST NOT depend on guest `glibc`, `node`, `python`, or `npm`, and MUST NOT write into `/workspace`.

### 3.2 Read-Only Delivery & Conflict-Free `override_paths`

- **Shared Read-Only Mount (`crates/mabox-node/src/storage_mounts.rs`)**:
  - `cas://<sha256>` (or local `.ext4` / directory packed once): attached as a shared read-only `virtio-blk` drive (`BlkGuestMountMode::ReadOnly` at `mount_path`) — `<1 ms` attach, 100% shared host page cache across concurrent VMs, zero writable-layer disk usage.
  - `oci://...`: materialized via read-only `OciImage` VFS mount at `mount_path`.
- **Two-Step Linux Read-Only Bind Overrides (`mabox.bind=src:dst`)**:
  - When `harness` is omitted on `create` / `Template`, `mabox` leaves any pre-installed binary inside the user OCI untouched (zero silent magic).
  - When `harness` is specified, `mabox-guest-agent` PID 1 mounts `mount_path` read-only and applies **two-step Linux read-only bind mounts** (`MS_BIND` followed by `MS_BIND | MS_REMOUNT | MS_RDONLY`) from `<mount_path>/<bin_rel_path>/<basename>` onto each `override_paths` target (falling back to symlinks only when unprivileged, and cleanly skipping absent source binaries). Hardcoded `/usr/local/bin/codex` invocations hit the selected version and cannot be overwritten by stray install scripts.

### 3.3 Zero-Data-Loss Harness Upgrades & `restore` `policy_override`

- `RestoreOptions` and `POST /v1/command` `op: "restore"` accept `policy_override: Option<Box<SandboxPolicy>>` alongside `RestoreMode::Disk` / `RestoreMode::Auto`.
- Structural changes (`harness`, `mounts`, `disk_size_mib`, or VM shape resize) fail closed under strict `RestoreMode::Memory` and succeed seamlessly under `RestoreMode::Disk` / `RestoreMode::Auto` — upgrading `codex@0.48.0 -> codex@0.49.0` or recovering from OOM while preserving 100% of `/workspace` `ext4` blocks and keeping `sandbox_id` unchanged.

### 3.4 `cgroup v2 freezer` for Shared `L1 crun` Brain Containers

- `crates/mabox-node/src/engine_kit/resources.rs` exposes `set_cgroup_v2_frozen` / `read_cgroup_v2_frozen` and `CrunRuntime` exposes `freeze_sandbox` / `thaw_sandbox` / `is_sandbox_frozen`, enabling `0.05–0.2 ms` zero-CPU idle freeze/thaw for shared `L1 crun` harnesses (e.g., `codex app-server`).

---

## 4. Decision 2: Universal Stdio ACP Proxy (`mabox acp`) & Clean 3-Pipe Transport

```text
[User ACP Client]   <-- clean NDJSON stdio -->   [mabox acp (Local ACP Proxy)]   <-- 3-pipe WSS / vsock -->   [Sandbox ACP Harness]
(Zed / T3 Code /      stdin / stdout clean        • Acts as stdio ACP server       • Cloud: /_mabox/agent/      (codex-acp / opencode acp /
 Antigravity / etc.)  stderr = diagnostics        • Resolves --harness command       {sandbox}/stdio (WSS)       claude-code-acp / gemini /
                                                  • local_cwd <-> /workspace       • Local: vsock:1024           cline --acp / custom)
                                                  • Turn-aware auto-pause/resume     InteractiveStart 3-pipe
```

### 4.1 Clean 3-Pipe Stdio WebSocket Endpoint (`GET /_mabox/agent/{sandbox}/stdio`) & Guest Runtime Defaults

- Bridges RFC 6455 binary WebSocket frames over existing `MaboxMux` (`GUEST_AGENT_MUX_PORT = 0`) to `mabox-guest-agent`'s already-separated 3-pipe `InteractiveStart` / `InteractiveInput` / `InteractiveEof` / `ExecOutput { stream: Stdout | Stderr }` / `ExecFinished` frames (zero control-plane DB writes, strict `scope == "agent"` auth).
- Minimal 1-byte binary frame tag preserves 8-bit cleanliness and strict `stdout`/`stderr` isolation:
  - Client -> Edge: `0x00 || payload` (`stdin`), `0x03` (`stdin` EOF)
  - Edge -> Client: `0x01 || payload` (`stdout`), `0x02 || payload` (`stderr`), `0x04 || exit_code_i32_be` (`exit`), `0x05 || utf8_msg` (`error`)
- MicroVM runtimes (`Firecracker` and `Apple VZ`) push per-sandbox `template_env` (including resolved harness `PATH` and `env_defaults`), egress `proxy_env` (including secret placeholders), and `template_workdir` into `mabox-guest-agent` memory via `Payload::ConfigureDefaults` on boot, restore, reattach, and resume, so direct data-plane streams (`/exec`, `/pty`, `/stdio`, and raw `--vsock`) inherit the exact same environment and bare-binary `PATH` resolution as control-plane exec calls.

### 4.2 Pure Sans-I/O ACP Proxy Core (`crates/mabox-protocol/src/acp.rs`)

- **NDJSON JSON-RPC 2.0 framer & classifier**: tracks `initialize` params, active `sessionId`, and in-flight `session/prompt` request IDs without altering any tool definitions or schemas.
- **Fail-closed capability isolation**: by default, `AcpSessionFsm` rewrites `initialize.params.clientCapabilities.fs.{readTextFile,writeTextFile}` and `clientCapabilities.terminal` to `false` (including across reconnect replays) so sandboxed agents run file and shell tools strictly inside the sandbox while still passing `session/request_permission` through to the local client; callers can opt out explicitly via `--delegate-local-fs`.
- **Bidirectional path translation**: rewrites `cwd` and `file://` URI prefixes between `local_cwd` and `guest_workdir` (e.g. `/workspace`) so local IDE jump-to-file, diffs, and permission prompts map transparently into the sandbox.
- **Turn-aware serverless lifecycle FSM (`AcpSessionFsm`)**:
  - Keeps the local client's stdio ACP connection open across remote idle `pause` (`0 vCPU / 0 RAM`) once `in_flight_prompts == 0` for `idle_pause_ms`.
  - On the next `session/prompt` from the client, transparently wakes/resumes the sandbox, reconnects the 3-pipe stream, replays cached `initialize` + `session/load(sessionId)` if the guest ACP process restarted across disk restore / preemption / OOM recovery, and forwards the prompt without dropping the user's session.

### 4.3 `mabox acp` & `mabox stdio` CLI Entrypoints (`crates/mabox-cli`)

- Standard drop-in stdio ACP server for any ACP client:
  - `mabox acp --sandbox <id> [--harness <id@ver>] [--local-cwd <dir>] [--guest-cwd /workspace] [--idle-pause-ms <ms>] [--delegate-local-fs] [--raw] [-- <cmd> [args...]]`
  - Auto-selects cloud Edge WSS (`/_mabox/agent/{sandbox}/stdio`) or local `vsock:1024` 3-pipe transport.
- Protocol-agnostic raw 3-pipe stdio passthrough for non-ACP agent protocols (Claude Agent SDK `stream-json`, OpenAI `codex app-server`, Pi `--mode rpc`, MCP, LSP):
  - `mabox stdio --sandbox <id> [--guest-cwd /workspace] [--local-cwd <dir>] -- <cmd> [args...]` (alias for `mabox acp --raw`).
  - Forwards raw 8-bit `stdin`/`stdout`/`stderr` bytes and remote exit codes untouched by default, with optional bidirectional NDJSON path translation when `--local-cwd` is explicitly passed.

---

## 5. Security Invariants & Non-Goals

- **Fail-closed RBAC**: `POST/DELETE /v1/harnesses` are strictly `Role::Admin`-only; tenants cannot poison cluster harness manifests.
- **No silent egress weakening**: `HarnessManifest.default_egress_hosts` is advisory metadata; air-gapped `NetworkAction::Deny` sandboxes stay fail-closed unless explicitly allowlisted by caller policy.
- **No plaintext secrets in harnesses or snapshots**: LLM API keys and Git tokens remain exclusively in host `mabox-proxy` placeholder injection.
- **No silent binary hijacking**: `MS_BIND | MS_REMOUNT | MS_RDONLY` overrides run only when `harness` is explicitly set.

---

## 6. Phased Rollout Plan

1. **Stage A (PR #77)**: `ADR-020`, `HarnessCatalog` (`/v1/harnesses`, `MABOX_HARNESSES_JSON`, `SandboxPolicy.harness`, `TemplateSpec.harness`), `RestoreOptions.policy_override` on `op: "restore"`, Firecracker/PID 1 read-only harness mount & two-step `MS_BIND | MS_REMOUNT | MS_RDONLY` `override_paths`, and `cgroup v2 freezer` (`engine_kit/resources.rs` + `crun.rs`).
2. **Stage B (PR #78 & follow-up)**: `mabox-edge-proxy` 3-pipe `/_mabox/agent/{sandbox}/stdio` WebSocket endpoint, pure Sans-I/O `mabox-protocol::acp` (`AcpSessionFsm` with fail-closed `clientCapabilities` isolation, NDJSON classifier, bidirectional path rewriter), `mabox acp` & `mabox stdio` CLI (cloud WSS + local `vsock:1024` 3-pipe + turn-aware auto-pause/auto-resume + raw 3-pipe passthrough), `Payload::ConfigureDefaults` runtime environment injection into `mabox-guest-agent`, and thin TS/Python SDK helpers.
3. **Stage C (Issue #122)**: Intent-aware `Dormant` Edge routing (`DormantEdgeRoutingFsm` + `evaluate_dormant_edge_route` + `coalesce_auto_wake`), minimal FS pushdown (range `ReadFile(offset, max_bytes)` across host & `Ext4Reader`, bounded `Walk`/`Glob`, bounded `Grep`, optimistic CAS `WriteFile(expected_sha256)` with `409 Conflict` / `cas_conflict`), `Payload::ExecFinished.oom_killed` (never misclassifying operator `SIGKILL`), O(1) `Dormant` fork (`op: "fork"` cloning `dormant_upper/` via CoW `reflink` with zero VM boot), and native `mabox-edge-proxy` `GET /_mabox/agent/{sandbox}/codex-exec-server` JSON-RPC 2.0 WebSocket endpoint.
