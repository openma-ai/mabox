# ADR-019: Memory-Layer Compaction on the Pareto Frontier

## Status

Accepted and implemented across [crates/mabox-storage/src/lib.rs](../../crates/mabox-storage/src/lib.rs) (base-pinning delta compaction in PR #74, followed by fork shared-prefix preservation, deterministic CAS prefix compaction, snapshot segment compaction, and size-tiered suffix compaction).

This ADR also serves as the repository's canonical worked example of [AGENTS.md](../../AGENTS.md) Section 1 (*Stay on the Pareto Frontier*): separating **distribution-free dominance theorems** from **distribution-dependent operating points**.

## Context

Incremental Firecracker checkpoints store an ordered chain of sparse dirty-memory delta layers on top of a full base memory image (typically a Template Golden Snapshot with a seekable `MemoryChunkIndex`, see [ADR-007](ADR-007-incremental-memory-baseline.md) and [ADR-008](ADR-008-shared-template-lazy-memory-fast-path.md)):

```text
Template base M_T (+ memory_chunk_index)
  -> L_0 -> L_1 -> ... -> L_{m-1}
```

When a sandbox pauses repeatedly (`m > max_memory_layers`, default `8`), automatic compaction must bound `m <= max_memory_layers`. Naive policies fall strictly off the Pareto frontier across four competing objectives:

1. **Sharing / deduplication** across the Template base, fork trees (`Parent -> N Children`), and milestone snapshots.
2. **Cold-restore read amplification ($R$)** — redundant bytes fetched over the network for pages already overwritten by newer layers.
3. **Compaction write & upload amplification ($W$)** — bytes re-packed, hashed, stored, and uploaded during pause.
4. **Layer chain depth ($K \le \text{max}$)** — bounded manifest size and cold-restore object count.

Two naive extremes are both dominated:

- **Flatten `M_T + L_0..L_{m-1}` into a fresh full base** (pre-PR #74 behavior): rewrites and re-uploads multi-GiB guest RAM on every compaction wave and permanently detaches the sandbox from the shared Template `MemoryChunkIndex`, `LazyChunkedMemory` cache, and `mabox-ublk` page cache.
- **Merge all `L_0..L_{m-1}` blindly into one blob** (PR #74 baseline alone): solves Template sharing and gives `1.0x` read amplification on single-sandbox hot heaps, but:
  - In a fork fan-out (`Template -> Parent P (150 MiB) -> 50 Children`), every child that exceeds `max_memory_layers` absorbs `P`'s 150 MiB into its own private blob (50x storage & upload duplication).
  - In a "cold large warmup + tiny hot pauses" workload (`L_0 = 200 MiB`, `L_1..L_8 = 2 MiB`), every compaction rewrites 216 MiB to collapse 16 MiB (13.5x write amplification).
- **Unconditional time-bucket / LSM slicing without dead-page bounds**: on a hot heap modifying the same 50 MiB on every pause, retaining 8 unmerged time slices creates 4x–8x storage and cold-restore read amplification.

## Mathematical Derivation

### Model

Let the ordered dirty layers above Template base $M_T$ be $L_0, L_1, \dots, L_{m-1}$, where layer $L_i$ covers logical byte-address set $A_i \subseteq [0, V)$ of byte length $s_i = |A_i| > 0$.

Consider a **suffix compaction cut** $c \in \{0, \dots, m-1\}$ that keeps prefix layers $L_0, \dots, L_{c-1}$ intact and merges suffix layers $L_c, \dots, L_{m-1}$ into a single packed delta layer $M_c$ covering:

$$U_c = \bigcup_{j=c}^{m-1} A_j, \qquad |M_c| = |U_c|.$$

For the boundary layer $L_{c-1}$ immediately left of the cut, partition its bytes into:

- **Dead (shadowed) bytes**: $d_{c-1} = |A_{c-1} \cap U_c|$, with dead ratio $\delta_{c-1} = \dfrac{d_{c-1}}{s_{c-1}} \in [0, 1]$.
- **Live (visible) bytes**: $a_{c-1} = s_{c-1} - d_{c-1} = (1 - \delta_{c-1}) s_{c-1}$.

Because `MemoryLayerRef.chunks` stores exact `(offset_bytes, length)` intervals in manifest metadata, $s_i$, $d_i$, and $a_i$ are computed exactly in $O(\sum |\text{chunks}| \log |\text{chunks}|)$ with **zero disk or network I/O**.

### Part 1: Distribution-Free Structural Theorems

These results hold for **every** workload distribution.

#### Theorem 1 — Exact Single-Step Marginal Tradeoff

Moving the cut one layer left from $c$ to $c - 1$ (absorbing $L_{c-1}$ into the merged suffix):

1. **Cold-restore read reduction**:
   $$\Delta R = R(c) - R(c-1) = \big(s_{c-1} + |U_c|\big) - \big(|U_c| + a_{c-1}\big) = d_{c-1} = \delta_{c-1} s_{c-1} \ge 0.$$
2. **Extra compaction write & private storage duplication** (since $L_{c-1}$ already exists in CAS/remote storage):
   $$\Delta W = W(c-1) - W(c) = \big(|U_c| + a_{c-1}\big) - |U_c| = a_{c-1} = (1 - \delta_{c-1}) s_{c-1} \ge 0.$$

Immediate strict-dominance corollaries:

- **100% shadowed layer ($\delta_{c-1} = 1$)**: $\Delta W = 0$, $\Delta R = s_{c-1} > 0$, and layer count drops by 1 $\implies$ keeping $L_{c-1}$ is **strictly Pareto-dominated**; always absorb.
- **Disjoint layer ($\delta_{c-1} = 0$) with layer headroom ($c + 1 \le \text{max}$)**: $\Delta R = 0$, $\Delta W = s_{c-1} > 0$ $\implies$ greedily absorbing $L_{c-1}$ is **strictly Pareto-dominated** on single-step $(R, W)$.
- **Template base $M_T$ under lazy chunked restore (`memory_chunk_index`)**: `MemorySnapshotView::read_at` resolves shadowed dirty extents from `memory_layers` *before* touching `base_source`, so shadowed pages of $M_T$ are never fetched over HTTP Range-GET. Hence $\Delta R_{\text{lazy}}(M_T) = 0$ while $\Delta W(M_T) = |M_T \setminus U_0| > 0$ $\implies$ **flattening $M_T$ during automatic compaction is strictly Pareto-dominated**. Explicit full flattening (`compact_checkpoint()`) remains a separate frontier point solely for minting standalone 0-layer Templates (enabling local read-only `MAP_PRIVATE` zero-UFFD fast paths).

#### Theorem 2 — Closed-Form Marginal Absorption Threshold

For intermediate $0 < \delta_{c-1} < 1$, the exact marginal Pareto exchange rate (read saved per unit write/sharing lost) is:

$$\left|\frac{\Delta R}{\Delta W}\right| = \frac{d_{c-1}}{a_{c-1}} = \frac{\delta_{c-1}}{1 - \delta_{c-1}}.$$

Under convex linear scalarization $\min_c \big(R(c) + \lambda W(c)\big)$ with relative write/sharing weight $\lambda > 0$, absorbing $L_{c-1}$ improves the objective if and only if:

$$\Delta R \ge \lambda \Delta W \iff \frac{\delta_{c-1}}{1 - \delta_{c-1}} \ge \lambda \iff \delta_{c-1} \ge \delta^*(\lambda) = \frac{\lambda}{1 + \lambda}.$$

#### Theorem 3 — Multi-Step Amortized RUM Geometric Tiering Bound

Single-step $(R, W)$ minimization alone fails on disjoint append streams ($\delta_i \equiv 0$): repeatedly merging only the rightmost pair produces an inverted pyramid `[2, 2, ..., 2, 2N]` with $O(N^2)$ amortized write amplification.

Enforcing the classic LSM/RUM geometric size invariant on unpinned private layers — preserving an unpinned layer $L_{c-1}$ only when it is both mostly live ($\delta_{c-1} < 50\%$) **and** at least $R\times$ larger than the merged suffix above it ($s_{c-1} \ge R \cdot |U_c|$) — maintains a monotone big-on-left pyramid with:

- **Amortized write amplification**: $O(\log_R N)$ instead of $O(N)$.
- **Worst-case unpinned read amplification**: bounded by the geometric series $\sum_{t=0}^{\infty} R^{-t} = \dfrac{R}{R - 1}$ (for $R = 4$, strictly $\le 1.33\times$).
- **Unpinned tier depth**: $O(\log_R(\text{RAM} / \Delta_{\min}))$, naturally bounded within `DEFAULT_MAX_MEMORY_LAYERS = 8`.

### Part 2: Distribution-Dependent Operating Points & Minimax Defaults

While Theorems 1–3 define the **distribution-free frontier geometry**, the optimal point $(\lambda^*, R^*)$ **moves along that frontier** depending on the workload distribution.

Let a layer $L_{c-1}$ have:

- $f \ge 1$: live sharing fan-out (parent + forked siblings + retained snapshots referencing $L_{c-1}$).
- $r_{\text{cold}} \ge 0$: expected remaining cross-node cold restores of this sandbox (warm same-node cache hits incur near-zero network read cost).
- $\alpha_{\text{put}}, \alpha_{\text{get}}, \alpha_{\text{sto}}$: unit costs of pause upload, cold restore fetch, and duplicated persistent storage.

Comparing expected read savings $r_{\text{cold}} \alpha_{\text{get}} d_{c-1}$ against immediate write + duplicated storage cost $(\alpha_{\text{put}} + \mathbf{1}_{f > 1}\alpha_{\text{sto}}) a_{c-1}$ yields the distribution-dependent optimal weight:

$$\lambda^* = \frac{\alpha_{\text{put}} + \mathbf{1}_{f > 1}\alpha_{\text{sto}}}{r_{\text{cold}} \cdot \alpha_{\text{get}}}, \qquad \delta^* = \frac{\lambda^*}{1 + \lambda^*}.$$

| Workload Distribution | $(f, r_{\text{cold}})$ Regime | Optimal Operating Point |
|---|---|---|
| High-fanout short-lived RL / agent rollouts | $f \gg 1$, $r_{\text{cold}} \approx 0.1$ | $\lambda^* \gg 1 \implies \delta^* \to 95\%\text{–}100\%$ (strongly protect shared ancestor layers) |
| Long-lived coding sandbox migrating across nodes | $f = 1$, $r_{\text{cold}} = 5\text{–}20$ | $\lambda^* \ll 1 \implies \delta^* \to 10\%\text{–}25\%$ (aggressively merge private tail; amortized over many cold restores) |
| Sticky warm-node scheduling (CHBL cache hits) | $r_{\text{cold}} \approx 0.05$ | Higher $\lambda^*$, higher $\delta^*$ (avoid pause write overhead when local NVMe reads are cheap) |
| Disjoint / cold-warmup + sparse writes ($\delta \approx 0$) | Governed by $R$ | Larger $R \in [4, 8]$ for pause-heavy; smaller $R = 2$ for cold-restore-heavy |

#### Why `mabox` Uses Fixed Minimax-Regret Defaults Without User Knobs

Following [AGENTS.md](../../AGENTS.md) Section 2 (*Minimize Configuration*), `mabox` does **not** expose manual compaction threshold knobs (`dead_ratio_pct`, `Fast/Balanced/Safe` presets). Instead, it chooses a zero-config **minimax-regret** default point on the frontier:

- **Private unpinned layers**: $\lambda_{\text{priv}} = 1 \implies \delta_{\text{priv}}^* = \frac{1}{2} = 50\%$, geometric size ratio $R = 4$ (caps worst-case unpinned read amplification at $1.33\times$ and write amplification at $O(\log_4 N)$).
- **Shared ancestor layers** (`MemoryLayerRef.shared == true`): $\lambda_{\text{shared}} = 3 \implies \delta_{\text{shared}}^* = \frac{3}{4} = 75\%$ (preserves shared parent/sibling/milestone layers across almost all real workloads while capping dead-page waste at $\le 4\times$ if a child completely overwrites an inherited layer).

If future workloads require workload-specific tracking along the frontier, the sanctioned extension path is **online runtime telemetry** estimating $(f, r_{\text{cold}})$ and computing $\lambda^*$ automatically from the closed-form equation above — never hand-tuned static YAML knobs.

## Settled Architecture

Four non-dominated regimes coexist cleanly without overlapping primitives:

| Regime | Trigger | Base `manifest.memory` | `memory_layers` Behavior |
|---|---|---|---|
| **P0: Standalone Flat Base** | Explicit `compact_checkpoint()` or `max_memory_layers = Some(0)` | Rewritten to 0-layer standalone base + new `memory_chunk_index` | Empty (`0` layers); enables local read-only `MAP_PRIVATE` zero-UFFD fast path for Templates |
| **P1: Template-Pinned Hot-Tail Merge** | Auto-compaction (`max >= 1`) on single sandbox with similar-sized / overlapping layers | Permanently pinned to Template base + `memory_chunk_index` | Merges private layers into `1` packed delta (`0` if all empty); `1.0x` dirty read amp |
| **P2: Fork / Snapshot Shared-Prefix Preservation + Deterministic Prefix Compaction** | Automatic on cross-sandbox fork (`sandbox_id != parent_sandbox_id`), or explicit `pin_checkpoint_memory_layers` / `compact_memory_layer_range` | Permanently pinned to Template base | Inherited layers marked `shared = true`; auto-compaction merges only private tail (and any trailing `shared` layer $\ge 75\%$ shadowed). When `shared_prefix >= max` (`max >= 2`), deterministically compacts `[0..shared_prefix)` into one canonical `shared = true` layer whose SHA-256 is identical across all sibling forks (100% CAS deduplication) |
| **P3: Size-Tiered Unpinned Suffix Compaction** | Auto-compaction (`max >= 2`) when an older unpinned layer satisfies $s \ge 4 \cdot |U_{\text{suffix}}|$ and $\delta < 50\%$ | Permanently pinned to Template base | Preserves the cold large layer untouched and compacts only the smaller recent suffix (`RA <= 1.33x`, `WA = O(log_4 N)`) |

### Manifest & API Surface

- `MemoryLayerRef.shared: bool` (`#[serde(default, skip_serializing_if = "is_false")]`): backward-compatible JSON field omitted when `false`; excluded from `mabox-ublk` `memory_graph_digest` so parent and untouched forked children share the exact same `SharedPageCache` lease.
- `LayerStore::pin_checkpoint_memory_layers(sandbox_id, checkpoint_id)`: metadata-only (`0` blob uploads) milestone boundary marker so even the *same* sandbox continuing past a named snapshot preserves pre-milestone layers.
- `LayerStore::compact_memory_layer_range(sandbox_id, checkpoint_id, range, mark_shared)`: in-place delta compaction of any contiguous layer slice `[start..end)` without reading or rewriting `manifest.memory` or layers outside `range`.
