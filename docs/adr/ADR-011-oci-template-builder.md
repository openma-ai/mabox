# ADR-011 Pure-Rust OCI Template Builder & Dynamic Template Registry

- Status: Accepted
- Date: 2026-12-02

## Context

Previously, `mabox` supported launching sandboxes only from a pre-staged static
`ext4` rootfs artifact (`/rootfs.ext4`) or a handful of static
`RuntimeProfile` presets configured via `MABOX_PROFILES_JSON`.

Production AI-agent and code-execution platforms require users to bring arbitrary
OCI images (`python:3.12-slim`, `node:22-bookworm`, private `ghcr.io/...` or
`gcr.io/...` images), run declarative dependency-installation steps (`pip`,
`npm`, `apt-get`, `COPY`, `ENV`, `WORKDIR`, `start_cmd`, `ready_cmd`), and boot
sandboxes from those custom templates in tens of milliseconds — **without**
deploying Docker or BuildKit daemons inside the sandbox runtime fleet, and
**without** leaking build-time registry/package-index network permissions into
untrusted runtime sandboxes.

## Decision

Introduce a first-class, zero-Docker, zero-BuildKit OCI template build pipeline
and dynamic multi-tenant template registry across `mabox-oci`, `mabox-storage`,
`mabox-control`, `mabox-guest-agent`, `mabox-node`, `mabox-cli`, and
`@mabox/sdk`:

1. **Pure-Rust OCI Image Ingestion & Rootfs Conversion (`crates/mabox-oci`)**:
   - `#![forbid(unsafe_code)]` OCI Distribution API v2 client supporting
     anonymous and Bearer/Basic auth (`Www-Authenticate` challenge parsing,
     `env://` and `file://` host secret references, Docker Hub `library/`
     normalization), OCI Image Index / Docker Manifest List multi-arch selection
     (`linux/amd64`, `linux/arm64`), and offline `oci-layout://` directories.
   - SHA-256 verified blob caching and streaming OCI layer unpacker supporting
     gzip, zstd, and uncompressed tar layers, OCI `.wh.<name>` and `.wh..wh..opq`
     opaque whiteouts, strict path-traversal (`ZipSlip`) rejection, and symlink
     safety checks.
   - Automatic `mabox` guest runtime injection: installs static
     `mabox-guest-agent` at `/sbin/mabox-init` (preserving the image's original
     `/sbin/init`), writes `/etc/mabox/image-config.json` (OCI `Env`,
     `WorkingDir`, `User`, `Entrypoint`, `Cmd`), and writes `/etc/resolv.conf`.
   - Packs the unpacked rootfs into a sparse, deterministically sized `ext4`
     image via `mke2fs -t ext4 -d` (no root/loop mount required, configurable via
     `MABOX_EXT4_PACKER`).

2. **Content-Addressed `cas://` Rootfs Launch (`crates/mabox-storage`)**:
   - `mabox-storage` exposes `format_cas_ref` / `parse_cas_ref` (`cas://<sha256>`)
     and `LayerStore::ensure_blob_local(&digest)` which verifies the local CAS
     cache or transparently fetches and SHA-256-verifies the rootfs blob from
     S3/GCS (`ArtifactBackend`).
   - Cloud-only control planes (`MABOX_CLOUD_ONLY=true`) allow `cas://<sha256>`
     references exclusively when resolved server-side from a `Ready`
     `TemplateRecord`, preventing arbitrary path injection.

3. **Dynamic Multi-Tenant Template Registry (`crates/mabox-control`)**:
   - Every `ControlRepository` backend (`NormalizedPostgresStore`, `SqliteStore`,
     `LsmStore`, and `ControlStoreRepository` / `FileStore` / JSONB) persists
     `TemplateRecord` (status: `pending` -> `building` -> `ready` | `failed` |
     `deleting`, version, alias, `TemplateSpec`, `resolved_oci_digest`,
     `rootfs_digest`, `golden_snapshot`, `init_path`, `oci_metadata`,
     `cache_key`, `build_logs`, `error`).
   - HTTP API routes:
     - `POST /v1/templates[?wait_ms=...]` — enqueue a template build (`202`) or
       register a pre-built template (`200`), with optional long-poll waiting.
     - `GET /v1/templates[?tenant=...]` — list tenant templates.
     - `GET /v1/templates/{id_or_alias}[?tenant=...&wait_ms=...]` — inspect or
       long-poll build completion.
     - `DELETE /v1/templates/{id_or_alias}[?tenant=...]` — delete template metadata.
     - `POST /v1/templates/event` — authenticated worker build progress/completion
       callback (wakes long-poll waiters via `RuntimeState::notify_template`).
   - Worker `/v1/node/poll` atomically claims eligible `pending` builds matching
     the worker's `pool` (PostgreSQL `FOR UPDATE SKIP LOCKED`, SQLite/LSM/File
     atomic claim) and dispatches `template_builds`.

4. **Strict Build-Time vs. Runtime Policy Decoupling**:
   - During template builds, workers boot an ephemeral build microVM with an
     isolated build-only `SandboxPolicy`: egress is strictly restricted to
     `TemplateSpec::build_network_allowed_hosts` (or completely air-gapped if
     empty), with zero tenant runtime secrets or host mounts attached.
   - If `bake_snapshot` is true, the worker executes `run`/`env`/`workdir`/`copy`/
     `start_cmd`/`ready_cmd` steps inside the build microVM, pauses it, commits
     a durable Golden Snapshot (`CheckpointRef`) to `LayerStore`, and destroys
     the ephemeral build VM.
   - When `POST /v1/command` (`op: "create"`) specifies `"template": "<id_or_alias>"`,
     the control plane resolves the `Ready` template's `cas://<rootfs_digest>`,
     `template_snapshot`, `template_env`, `template_workdir`, and
     `template_init_path` (`init=/sbin/mabox-init`) while preserving the
     caller's runtime `SandboxPolicy` untouched (`build_network_allowed_hosts`
     and `registry_auth_ref` are never copied onto sandboxes).
   - `op: "fork"` accepts optional `policy_override` so forked sandboxes can
     also launch from any checkpoint with fresh network rules, secrets, and
     mounts.

5. **Guest Runtime, CLI & TypeScript SDK Parity**:
   - `mabox-guest-agent` loads `/etc/mabox/image-config.json` defaults once at
     startup and layers them underneath per-exec environment variables and `cwd`.
   - All `ManagedRuntime` backends (`FirecrackerRuntime`, `AppleVzRuntime`,
     `LinuxNamespaceRuntime`, `ContainerRuntime`, `InMemoryRuntime`) and both
     cloud `mabox-node-agent` and embedded `mabox dev` (`DirectControlTransport`)
     implement `build_template` and template-backed launches.
   - `mabox-cli` adds `mabox template build|ls|inspect|rm` and `--template` on
     `mabox create` / `mabox run`.
   - `@mabox/sdk` adds the fluent `Template.fromImage(...).runCmd(...).env(...).workdir(...).copy(...).startCmd(...).readyCmd(...).allowBuildHosts(...).build(...)`
     API plus `Sandbox.create({ template })` and `checkpoint.fork({ policyOverride })`.

## Consequences

- Teams can run arbitrary Python, Node.js, Rust, Go, browser, or custom private
  OCI images inside Firecracker/Apple VZ microVMs without running Docker or
  BuildKit on worker nodes.
- Custom templates inherit `mabox`'s sub-50ms Golden Snapshot + UFFD lazy-memory
  clone path and CAS deduplication across S3/GCS and local APFS/reflink storage.
- Build-time supply-chain privileges (registry credentials, PyPI/npm/apt egress)
  are structurally incapable of leaking into untrusted runtime sandboxes.
