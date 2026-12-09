# ADR-021: OSS BDP-Adaptive Coalescing, 0-Copy Generational Packing, & Range-Only Compaction GC

## Status

Accepted and implemented across `crates/mabox-storage/src/bdp.rs`, [crates/mabox-storage/src/pack.rs](../../crates/mabox-storage/src/pack.rs), and [crates/mabox-storage/src/lib.rs](../../crates/mabox-storage/src/lib.rs), with safety and liveness verified in [formal/ilvm/generational_gc_and_compaction.ilvm](../../formal/ilvm/generational_gc_and_compaction.ilvm), [formal/ilvm/demand_readahead_bdp.ilvm](../../formal/ilvm/demand_readahead_bdp.ilvm), and [formal/ilvm/oss_bdp_estimator.ilvm](../../formal/ilvm/oss_bdp_estimator.ilvm).

This ADR extends [ADR-019](ADR-019-memory-layer-compaction-pareto-frontier.md) from per-sandbox checkpoint delta chains to the **cluster-wide object-store data plane** (read coalescing, edge CDN caching, cross-sandbox coalesced packing, remote garbage collection, and dead-space compaction).

## Context

Real-hardware ablations on L0 bare metal (`ewr`) against Cloudflare R2 (`ENAM`), AWS S3, and local NVMe Peer CAS exposed a **100x+ latency span** across supported object stores:

| Storage Tier | Typical TTFB ($L$) | Stream Bandwidth ($B$) | BDP ($L \cdot B$) | Cost Structure |
| :--- | :---: | :---: | :---: | :--- |
| Same-AZ Peer CAS / NVMe | `0.5–5 ms` | `1–4 GB/s` | `1–4 MiB` | Zero OSS request/egress cost |
| AWS S3 Express One Zone / MinIO LAN | `1–3 ms` | `1–2 GB/s` | `2–4 MiB` | Low per-request latency |
| Same-Region AWS S3 / GCS Standard | `15–40 ms` | `300–800 MB/s` | `8–16 MiB` | Moderate per-request latency |
| Cloudflare R2 (`ENAM` via Bandwidth Alliance) | `100–200 ms` | `40–100 MB/s` | `8–20 MiB` | `$0` egress, high TTFB, Class A/B per-op fees |
| R2 Custom Domain + Cloudflare CDN (immutable hot reads) | `5–15 ms` | `100–500 MB/s` | `1–4 MiB` | `$0` egress, `$0` R2 Class B on edge HIT |

Static, one-size-fits-all storage policies fall strictly off the Pareto frontier:

1. **Fixed demand `lookahead_chunks`**: too small on R2 (`L = 150 ms`) wastes seconds in serialized TTFB stalls; too large on S3 Express (`L = 2 ms`) wastes bandwidth on unread adjacent chunks.
2. **Double-copy pack sealing & mixed-lifetime packs**: copying partition staging files into a second merged file doubles local disk write amplification, while mixing ephemeral (`1h`) and long-lived (`30d`) artifacts in one immutable pack causes indefinite GC pinning.
3. **Full-bucket $O(M + B)$ remote GC with serial `DELETE` and no cross-node grace window**: downloading every remote manifest and deleting dead blobs one by one scales poorly past $10^4$ objects and risks deleting newly uploaded uncommitted blobs from peer nodes.
4. **Binary whole-blob GC with zero compaction**: once packs support item-level SHA-256 deduplication pointers, partially dead long-lived packs need a closed-form Range-only compaction boundary to reclaim dead bytes without excessive rewrite amplification.

## Mathematical Derivation

### 1. BDP-Optimal Demand Coalescing Window $k^*(\hat{L}, \hat{B})$

Let an object store exhibit measured TTFB $\hat{L}$ (seconds) and streaming bandwidth $\hat{B}$ (bytes/s), with compressed chunk wire size $s_w$ (typically $\approx 100\text{ KiB}$ for a `256 KiB` logical chunk). Fetching $k \ge 1$ contiguous chunks in one HTTP `Range-GET` takes:

$$T_{\text{req}}(k) = \hat{L} + \frac{k \cdot s_w}{\hat{B}}.$$

With spatial hit fraction $\alpha(k) \in (0, 1]$, the effective latency per useful chunk is:

$$T_{\text{eff}}(k) = \frac{\hat{L}}{k \cdot \alpha(k)} + \frac{s_w}{\hat{B} \cdot \alpha(k)}.$$

Define the dimensionless bandwidth-delay product in chunks $\text{BDP}_{\text{chunks}} = \dfrac{\hat{L} \cdot \hat{B}}{s_w}$.

- **Strict dominance boundary**: For $k \ll \text{BDP}_{\text{chunks}}$, transfer time $k s_w / \hat{B} \ll \hat{L}$, so increasing $k$ adds negligible per-request wall time while cutting TTFB amortization and HTTP request count by $k\times$.
- **Minimax-regret, zero-feedback operating point**: `OssBdpTelemetry` strictly decouples fixed TTFB measurement (small transfers $\le 256\text{ KiB}$ or explicit probes) from streaming bandwidth measurement (large transfers $\ge 512\text{ KiB}$ — **never** feeding large-batch duration back into TTFB). Using a continuous, Lipschitz-smooth, hard-clamped formula with effective speculation bandwidth $\hat{B}_{\text{eff}} = \text{clamp}(\hat{B}, 20\text{ MB/s}, 120\text{ MB/s})$ (zero discrete tier cliffs), `mabox-storage` computes:

$$k^*(\hat{L}, \hat{B}) = \text{clamp}\!\left(\left\lfloor \gamma \cdot \frac{\hat{L} \cdot \hat{B}_{\text{eff}}}{s_w} \right\rfloor,\ k_{\min},\ k_{\max}\right),$$

where $\gamma = 0.5$ targets transferring half a BDP per demand fault (and pack sizing targets $1.5 \cdot \hat{L} \cdot \hat{B}_{\text{eff}}$), configurable via omitted-by-default `OssBdpPolicy` (including `OssBdpPolicy::disabled()` for controlled OFF-vs-ON cluster load sweeps):

- S3 Express / LAN ($\hat{L} \approx 2\text{ ms}$): $k^* \in [2, 4]$ chunks (`0.5–1 MiB`).
- Standard S3 / GCS ($\hat{L} \approx 25\text{ ms}$): $k^* \in [8, 16]$ chunks (`2–4 MiB`).
- High-TTFB R2 ($\hat{L} \approx 150\text{ ms}$): $k^* \in [16, 32]$ chunks (`4–8 MiB`), capped by `MAX_COALESCED_WIRE_BYTES`.

### 2. Four-Tier Non-Dominated Read Frontier

For an immutable CAS artifact with same-AZ reuse $R_{\text{az}}$, global reuse $R_{\text{global}}$, and OSS TTFB $\hat{L}$:

1. **$R_{\text{az}} \ge 2$**: Same-AZ Peer CAS / Tier-2 NVMe (`#85`, `1–40 ms`, `0` OSS ops, tenant-isolated).
2. **$R_{\text{az}} = 1,\ R_{\text{global}} \ge 2,\ \hat{L} \ge 50\text{ ms}$**: Optional read-only **Edge CDN URL** (`cdn_read_base_url`, e.g. R2 Custom Domain with Cloudflare CDN cache, `5–15 ms`, `$0` egress, `$0` R2 Class B on HIT, strict SHA-256 verification + automatic fail-over to authoritative SigV4 S3/R2 on miss/error/tamper).
3. **$R = 1$ with recorded `WorkingSetProfile`**: `#92` single contiguous working-set stream (collapsing $N$ random TTFBs into 1 stream).
4. **$R = 1$ cold miss**: BDP-adaptive Range-GET with $k^*(\hat{L}, \hat{B})$.

### 3. Zero-Copy Generational Packing & Item-SHA256 Deduplication

Stripping away solvable engineering overheads (replacing double-copy local merges with a **0-copy chained streaming reader** over partition staging files, and preserving cross-pack dedup via an **`item_sha256 -> (pack_digest, offset, len)`** Range pointer index), the two **irreducible** pack trade-offs are:

1. **Batching wait / uncommitted exposure window ($T_{\text{wait}}$ vs RPO)** — bounded by anchoring target pack size to $\sim 1\text{–}2 \times \text{BDP}(\hat{L}, \hat{B})$ and sealing immediately on explicit barriers.
2. **GC pinning & space amplification** — eliminated for short-lived workloads by **Generational TTL Cohorts**:
   - `Ephemeral1h` (`ttl <= 1h` -> prefix `ephemeral/`)
   - `Session24h` (`1h < ttl <= 24h` -> prefix `session/`)
   - `LongLived` (`ttl > 24h` or `None` -> prefix `long-lived/`)

Co-located items within `Ephemeral1h` or `Session24h` expire together, allowing whole-pack deletion (or `$0` cloud bucket Lifecycle Rules) with **zero compaction write amplification**.

### 4. Closed-Form Range-Only Live Compaction Threshold $\rho^*$

For a `LongLived` pack of total size $S$ whose surviving live bytes are $L_{\text{live}} = \rho S$ ($\rho \in [0, 1]$) and dead bytes are $D = (1 - \rho) S$:

- Because `mabox-storage` reads surviving items via **verified `Range-GET`**, compaction **never downloads dead bytes**. Its rewrite amplification is strictly:

$$W_{\text{compact}}(\rho) = \frac{\rho S}{(1 - \rho) S} = \frac{\rho}{1 - \rho}.$$

- Holding the dead space for remaining lifetime $T_{\text{rem}}$ (months) at storage price $p_{\text{gb}}$ costs $D \cdot p_{\text{gb}} \cdot T_{\text{rem}}$. Rewriting costs $C_{\text{rw}}(\rho S)$. Compaction is strictly Pareto-improving if and only if:

$$\rho < \rho^* \quad \text{AND} \quad (1 - \rho) S \ge D_{\min},$$

with zero-config minimax-regret defaults $\rho^* = 0.35$ (rewrite amplification $W_{\text{compact}} \le 0.54\times$, reclaiming $\ge 65\%$ dead space per compaction) and $D_{\min} = 4\text{ MiB}$ (configurable for tests/deployments).

### 5. Two-Phase Cross-Node Safe $O(\Delta)$ Batch Remote GC

To prevent multi-node upload-vs-GC races and eliminate $O(M)$ full-bucket manifest scans:

1. **Authoritative Control-Plane Mark ($O(\Delta)$)**: `gc_remote_with_authoritative_live_set(live_digests, now_unix_ms)` accepts the control-plane DB's reachable digest set directly (**0 remote manifest GETs**), unioned with local pins and active exchange pins.
2. **Cross-Node Grace Window (`INV-S3` / `generational_gc_and_compaction.ilvm`)**: Remote blobs with `now_unix_ms - last_modified_unix_ms < gc_grace_ms` are **never deleted**, closing concurrent upload/compaction windows across independent worker nodes.
3. **Batch `DeleteObjects`**: S3/R2 deletion uses native `POST /?delete` (`Content-MD5` signed XML) in chunks of up to **1,000 keys per request**, reducing remote sweep latency and Class A request overhead by up to `1000x`.

## Consequences

- **Zero mandatory config, full cluster load-sweep configurability**: All BDP tuning, TTL cohort classification, and batch deletion activate automatically with minimax-regret defaults, while `OssBdpPolicy` (`#[serde(default)]`, `auto_bdp`, bounded min/max clamps) and `PackCompactionPolicy` let operators sweep real clusters or pin static caps fail-closed.
- **Strict safety invariants**: Formally verified in [formal/ilvm/generational_gc_and_compaction.ilvm](../../formal/ilvm/generational_gc_and_compaction.ilvm), [formal/ilvm/demand_readahead_bdp.ilvm](../../formal/ilvm/demand_readahead_bdp.ilvm), and [formal/ilvm/oss_bdp_estimator.ilvm](../../formal/ilvm/oss_bdp_estimator.ilvm) (`100%` mutant kill score) and covered by end-to-end Rust unit and integration tests.
