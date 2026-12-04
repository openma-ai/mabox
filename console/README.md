# mabox console

Pitch-black obsidian control console for `mabox`, built on openma's Linear-density console shell skeleton (React 19, React Router 7, TanStack Query, TanStack Table, Radix UI, Tailwind CSS v4).

## Quick start

### 1. Build & serve directly from `mabox dev`

```bash
cd console
pnpm install
pnpm build
cd ..
cargo run -p mabox-cli --bin mabox -- dev
```

`mabox dev` automatically discovers `console/dist` and serves the console on `http://127.0.0.1:8080/` alongside the `/v1/*` API (use `--console-dir <path>` to point elsewhere, or `--no-console` to disable).

For `mabox-control-server`, set `MABOX_CONSOLE_DIR=/path/to/console/dist`.

### 2. Frontend dev server with HMR

```bash
# Terminal 1: start mabox dev on :8080
cargo run -p mabox-cli --bin mabox -- dev

# Terminal 2: start Vite dev server (proxies /v1, /healthz, /readyz -> 127.0.0.1:8080)
cd console
pnpm dev
```

To point the Vite dev proxy at a remote control plane:

```bash
VITE_API_TARGET=https://mabox-control.example.com pnpm dev
```

## Keyboard shortcuts

- `⌘K` / `Ctrl+K` — Command palette
- `⌘\` / `Ctrl+\` — Toggle sidebar
- `g d` — Overview
- `g s` — Sandboxes
- `g t` — Templates
- `g p` — Profiles
- `g c` — Checkpoints
- `g v` — Volumes
- `g n` — Nodes & Fleet
- `g r` — Releases & Rollouts
- `g o` — Operations & Audit
- `g u` — Usage & Quotas
- `g k` — API Keys
