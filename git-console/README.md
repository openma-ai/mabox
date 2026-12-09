# `git-console` — `mabox git` Executable Forge Web UI

Dedicated Web Frontend for [RFC-0003 (`mabox git`)](../docs/rfcs/0003-mabox-git-ai-first-forge.md), sharing `mabox`'s pitch-black obsidian Linear-density design language while remaining strictly decoupled from `mabox` core crates.

## Views

1. **Living Repos & GitHub Mirrors (`/`, `g r`)** — Mirror inventory, bidirectional/pull-only sync modes, `main` Golden Snapshot `template_id` & ADR-011 policy-isolation badge, `Add Mirror` dialog, and 1-click incremental `Bake Snapshot`.
2. **Evidence-First Merge Requests (`/changes` & `/changes/:id`, `g m`)** — Cryptographic Ed25519 attestation & egress audit card, Scale-to-Zero live preview & 1-click `L3 → L0 Distill` / `Service` deploy with `--canary` traffic slider, Human ACP takeover & Git link commands, stacked MR chain & fail-closed conflict merge guard, and color-coded unified diff viewer.
3. **Multi-Harness Parallel Issue Runner (`/issues`, `g i`)** — Launch Best-of-N parallel runs across `codex`, `claude-code`, `openma`, `gemini`, and `pi` on a shared Golden Snapshot with side-by-side comparison.
4. **Speculative CoW Merge Queue (`/queue`, `g q`)** — Live `main+MR1`, `main+MR1+MR2` speculative fork chains, evicted failing MRs, and Per-Ref CAS `main` OID/version telemetry.
5. **Trajectories & RLVR / DPO Dataset Studio (`/trajectories`, `g t`)** — Interactive exploration tree replay, `refs/notes/mabox` (`Agent Trace` / `Entire`) JSON pointer inspector, human takeover DPO preference pairs, and fail-closed `RLVR` / `DPO` / `SFT` dataset export.
6. **Git Refs & Pack WAL Explorer (`/refs`, `g b`)** — Per-Ref CAS refs (`refs/heads/*`, `refs/changes/*`, virtual 0-VM `refs/live/*`, `refs/notes/mabox`), immutable `git_wal` log, and CHBL hot pack cache telemetry.

## Quickstart

```bash
cd git-console
pnpm install

# Development server (proxies /v1, /git, /healthz -> http://127.0.0.1:8090)
pnpm dev

# Production build (auto-discovered and served by `mabox-git-server`)
pnpm build

# Typecheck & unit/component tests
pnpm typecheck
pnpm test
```

When running `mabox-git-server`, `git-console/dist` is auto-discovered automatically (or override with `--ui-dir <path>` / `MABOX_GIT_UI_DIR`, or disable with `--no-ui`). You can also toggle **Live Demo / Seed Preview Mode** inside the Connection Dialog to explore every screen without a running backend.
