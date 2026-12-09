# `mabox-git-server` BYOC / Private VPC Deployment

`mabox-git-server` is a standalone, pure-Rust upper-layer forge (RFC-0003) that communicates with `mabox` strictly through its public HTTP / Edge / ACP APIs — zero database or crate intrusion into `mabox-control`, `mabox-node`, or `mabox-storage`.

See [RFC-0003](../../docs/rfcs/0003-mabox-git-ai-first-forge.md) and [schema.sql](../../crates/mabox-git/schema.sql) for the full architecture and independent PostgreSQL 17 DDL.

## 1. Local `mabox dev` Parity (Zero External Services)

Run identically on a developer laptop against local `mabox dev`:

```bash
# Terminal 1: start local mabox dev control plane + node
mabox dev

# Terminal 2: start standalone mabox-git-server (SQLite WAL + local CAS + CHBL cache)
cargo run --locked --bin mabox-git-server -- \
  --addr 127.0.0.1:8090 \
  --mabox-endpoint http://127.0.0.1:8080 \
  --mabox-tenant default
```

Smart HTTP Git endpoints are immediately available at `http://127.0.0.1:8090/git/<owner>/<repo>.git`:

- `GET  /git/{owner}/{repo}.git/info/refs?service=git-upload-pack|git-receive-pack`
- `POST /git/{owner}/{repo}.git/git-upload-pack`
- `POST /git/{owner}/{repo}.git/git-receive-pack`

Forge & Post-Training APIs:

- `POST /v1/changes/{id}/merge` (`mabox git merge <mr>`)
- `POST /v1/datasets/export` (`mabox git dataset export --format rlvr,dpo,sft --since 7d --out ./exports`)

## 2. Cloud / Private VPC BYOC Deployment

1. Copy [byoc.env.example](byoc.env.example) to `byoc.env` and populate your VPC endpoints and secret-manager credentials.
2. Apply the isolated `mabox_git` PostgreSQL 17 schema from [schema.sql](../../crates/mabox-git/schema.sql) to an independent database or schema (never modifying `mabox-control` tables):

```bash
psql "$MABOX_GIT_DATABASE_URL" -f crates/mabox-git/schema.sql
```

3. Start `mabox-git-server` with `byoc.env` loaded:

```bash
set -a && source deploy/mabox-git/byoc.env && set +a
mabox-git-server
```

### Storage & Privacy Invariants

- **Continuity + Pando storage**: Immutable packfiles live under `git/packs/<sha256>.pack` in S3/GCS (`MABOX_GIT_CAS_ENDPOINT` / `MABOX_GIT_CAS_BUCKET`), while local NVMe is strictly a bounded evictable CHBL hot cache (`MABOX_GIT_PACK_CACHE_MAX_BYTES`, **0 B local footprint** for cold repositories).
- **Per-Ref CAS**: Ref updates run atomically in `git_refs` + `git_wal` with zero `.git/packed-refs` file locking.
- **Fail-closed post-training privacy**: `training_opt_in` defaults to `false` on every repository and trajectory, dataset exports enforce strict single-tenant isolation, and a final secret-redaction audit pass blocks any raw secret leak.
