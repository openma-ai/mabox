# Mabox Formal Verification & Empirical Evidence Summary

This directory archives machine-readable verification evidence, pre-merge model-checking catches, real-hardware escapes, and controlled OFF-vs-ON ablations across `mabox` Track A (`track:core`). All metrics below are reproducible directly from `origin/main` (at commit `f83f6b43`).

## 1. Repository-Wide Formal Corpus (`hrhrng/ilvm` Track)

Measured with real `ilvm 1.0.0` (`ilvm check <spec>` and `ilvm check <spec> --mutate`) across all 24 production specs in `formal/ilvm/`:

| Corpus Metric | Measured Value |
| :--- | ---: |
| Total `.ilvm` specs verified | **24 / 24** (100%) |
| Non-comment `.ilvm` LOC | **5,070** |
| Formal properties verified | **144** (105 safety invariants + 39 liveness properties) |
| Reachable state space explored | **24,940 states / 94,126 edges** (0 violations, 0 truncated, 0 `u64_bound_clipped`, 0 unreachable checkpoints) |
| Mutation testing kill rate (`--mutate`) | **411 / 411 (100.0%)** |
| Total wall-clock time (`ilvm check`) | **437.3 ms** (median 6.1 ms/spec) |
| Total wall-clock time (`ilvm check --mutate`) | **476.5 ms** (median 7.9 ms/spec) |
| Accompanying formal & Sans-I/O artifacts | 37 TLA+ files (`formal/tla/`), 9 Lean 4 files (`formal/lean/`), 73 pure Sans-I/O Rust FSM files (`crates/mabox-core/src/fsm/`) |

### Track A 17h-Soak Campaign (`#220`–`#224`, PRs `#225`–`#230` & `#238`)

| Module | Issue / PR | Paper Tracks | LOC | Safety + Liveness | States / Edges | Mutants Killed | Check + Mutate | Pre-Merge ILVM Catches | Live Hardware / KVM Escapes |
| :--- | :---: | :--- | ---: | :---: | ---: | :---: | ---: | :---: | :---: |
| [`node_reattach_lifecycle`](./node_reattach_lifecycle.json) | `#220` / `#225` | `ilvm`, `runtime` | 165 | 6 + 1 | 31 / 68 | **17 / 17** | 2.9 ms | `BUG-220-SPEC-1` (mutant kill 1/16 -> 17/17) | 3 soak bugs closed |
| [`lifecycle_preemption`](./lifecycle_preemption.json) | `#221` / `#226` | `ilvm`, `runtime`, `storage` | 189 | 5 + 1 | 75 / 242 | **19 / 19** | 3.8 ms | — | 3 soak bugs closed |
| [`storage_gc_watermark`](./storage_gc_watermark.json) | `#222` / `#228` | `ilvm`, `storage`, `runtime` | 179 | 3 + 3 | 372 / 1,512 | **16 / 16** | 6.7 ms | — | 3 soak bugs closed |
| [`auth_fail_closed`](./auth_fail_closed.json) | `#223` / `#227` | `ilvm`, `runtime` | 172 | 3 + 0 | 1,415 / 5,662 | **25 / 25** | 19.0 ms | `ILVM-223-1` (4-step `Cancel(applied=true)` replay) | 2 soak bugs closed |
| [`otlp_spool_sealing`](./otlp_spool_sealing.json) | `#224` / `#229`, `#238` | `ilvm`, `runtime`, `storage` | 144 | 3 + 2 | 46 / 134 | **10 / 10** | 3.0 ms | `ILVM-224-CATCH-1` (5-step), `ILVM-224-CATCH-2` (13-step) | 3 soak bugs + `HW-224-KVM-1` (PR `#238`) |
| **5-Module Subtotal** | **5 issues / 7 PRs** | — | **849** | **20 + 7** | **1,939 / 7,618** | **87 / 87 (100%)** | **35.4 ms** | **4 pre-merge catches** | **14 soak + 1 live-KVM escape fixed** |

### Stateful FaaS Across Anywhere & Cross-Plane Migration (`#240`, `#243`)

| Module | Issue / PR | Paper Tracks | LOC | Safety + Liveness | States / Edges | Mutants Killed | Check + Mutate | Pre-Merge ILVM Catches | Live Apple Silicon VZ Escapes |
| :--- | :---: | :--- | ---: | :---: | ---: | :---: | ---: | :---: | :---: |
| [`local_volume_and_container_lifecycle`](./local_volume_and_container_lifecycle.json) | `#240` / `#241` | `ilvm`, `runtime`, `storage` | 285 | 5 + 2 | 114 / 327 | **19 / 19** | 6.5 ms | `ILVM-240-SPEC-1` (13/18 -> 19/19), `ILVM-240-1` (4-step `Cancel(applied=true)`) | `HW-240-VZ-1` (VZ disk-lock / stale-rev stop), `HW-240-VZ-2` (BusyBox `blkid` exit-0 blank disk) |
| [`vsock_mesh_and_compose_stack`](./vsock_mesh_and_compose_stack.json) | `#240` / `#241` | `ilvm`, `runtime`, `storage` | 400 | 5 + 2 | 7,632 / 27,843 | **29 / 29** | 125.2 ms | `ILVM-240-SPEC-2` (9/24 -> 29/29, caught `M_AMB_AS_OK_begin_wake`), `ILVM-240-2` (4-step `Cancel(applied=true)`) | — |
| [`cross_plane_migration`](./cross_plane_migration.json) | `#243` | `ilvm`, `runtime`, `storage` | 319 | 5 + 2 | 316 / 687 | **20 / 20** | 9.7 ms | `ILVM-243-SPEC-1` (19/20 -> 20/20, caught mid-flight capability rebind) | `HW-243-VZ-1` (lock-free runtime kind init), `HW-243-LNS-1` (restore volume rebind), `HW-243-LNS-2` (symlink preservation) |
| **3-Module Subtotal** | **2 issues** | — | **1,004** | **15 + 6** | **8,062 / 28,857** | **68 / 68 (100%)** | **141.4 ms** | **5 pre-merge catches** | **5 live Apple VZ / AWS Graviton3 escapes fixed** |

### Boundary Between Formal Verification and Hardware Verification

A key empirical finding for the `hrhrng/ilvm` paper is the clean separation of defect classes:
- **What ILVM catches pre-merge (0.003–0.019 s/spec)**: Crash-retry idempotency bugs (`Cancel(applied=true)` in `ILVM-223-1` and `ILVM-224-CATCH-1`), multi-cycle state-witness leakage (`ILVM-224-CATCH-2`), and weak admission barriers (`BUG-220-SPEC-1` surfaced by `--mutate`).
- **What escapes protocol specs and requires live KVM/bare-metal verification**: External hypervisor API schema drift (`HW-224-KVM-1`: upstream Firecracker added `virtio-balloon.free_page_reporting` in `v1.14.0` rather than `v1.11.0`, caught on live Firecracker `v1.11.0` and fixed with `>= (1, 14)` + HTTP 400 fallback in PR `#238`) and kernel filesystem semantics (`HW-221-1`: `SEEK_DATA`/`SEEK_HOLE` sparse hole preservation on ext4 without `ublk_drv`).

## 2. Controlled OFF vs ON Ablations (`mabox-runtime` & `mabox-storage` Tracks)

All ablations ran on real bare-metal / KVM hardware (`GCP c4-standard-8-lssd`, Intel Xeon 6985P, 8 vCPU, 29.4 GiB RAM, 375 GiB Local NVMe XFS `reflink=1`, Linux `7.0.0-1021-gcp`, Firecracker `v1.11.0` & `v1.18.0`, real GCS; and `Vultr vbm-6c-32gb` + Cloudflare R2).

### A. Sparse Rootfs Copy (`#221`, `ABL-221-SPARSE-COPY`, 3 runs w/ `fsync`, SHA-256 identical)

| Filesystem & Workload | OFF (`std::fs::copy`) | ON (`SEEK_DATA`/`SEEK_HOLE`) | Latency Speedup | Disk Saved |
| :--- | ---: | ---: | ---: | ---: |
| XFS NVMe (`reflink=1`), 512 MiB rootfs (33.2 MiB data) | 4,745.1 ms / 512.0 MiB | **303.0 ms / 33.2 MiB** | **15.66x** | **93.5%** |
| XFS NVMe (`reflink=1`), 2048 MiB sparse (128 MiB data) | 19,001.6 ms / 2048.0 MiB | **1,183.6 ms / 128.0 MiB** | **16.05x** | **93.8%** |
| ext4 loop (no reflink), 512 MiB rootfs (33.2 MiB data) | 4,879.3 ms / 512.0 MiB | **312.8 ms / 33.2 MiB** | **15.60x** | **93.5%** |
| ext4 loop (no reflink), 2048 MiB sparse (128 MiB data) | 19,508.6 ms / 2048.0 MiB | **1,209.9 ms / 128.0 MiB** | **16.12x** | **93.7%** |

### B. `statvfs` Host Disk Watermark & Local CAS GC (`#222`, `ABL-222-STATVFS-WATERMARK`, 256 MiB ext4, 192 MiB stale blobs)

| Configuration | Free Disk (Before -> After) | Disk Used | Stale CAS Blobs | `mabox_node_host_disk_free_bytes` | Improvement |
| :--- | ---: | ---: | ---: | ---: | ---: |
| OFF (`MABOX_LOCAL_GC_INTERVAL_SECS=0`) | 13.8 -> 13.7 MiB | 94% | 3 -> 3 | 14,413,824 | baseline |
| ON (`MABOX_LOCAL_GC_INTERVAL_SECS=2`) | 13.8 -> **205.7 MiB** | **1%** | **3 -> 0** | **215,699,456** | **15.0x free space** |

### C. Firecracker `virtio-balloon` `free_page_reporting` Host RSS (`#224` + `#238`, `ABL-224-FREE-PAGE-REPORTING`, 512 MiB VM, 256 MiB tmpfs spike)

| Configuration (`Firecracker v1.18.0`, `/proc/<pid>/smaps_rollup`) | Baseline RSS | Peak RSS | Post+3s RSS | Post+6s RSS | Reclaimed | Host RSS vs OFF |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| OFF (`free_page_reporting=false`) | 53.3 MiB | 313.0 MiB | — | 313.1 MiB | 0.0 MiB (0.0%) | baseline |
| ON (`amount_mib=0`, auto-probed) | 54.1 MiB | 312.8 MiB | 63.0 MiB | **59.0 MiB** | **253.8 MiB (99.1%)** | **-81.2% RSS** |

## 3. Live End-to-End Hardware Verification Matrix (Non-Ablation Functional Proofs)

- **`#220` Lossless SIGTERM Reattach & Cgroup v2 Isolation (GCP KVM)**: `mabox-node-agent` in `/system.slice/mabox-verify-node.service`, Firecracker in `/mabox.slice/sb-sb-reattach-01449`; `systemctl restart` rolled agent PID `12245 -> 12312` while Firecracker PID `12298` stayed alive with guest `/tmp/alive=SURVIVED_220` and `sleep 600` (`PID 242`). Killing `sb-orphan-01449` (`PID 12369`) while stopped reclaimed both writable and sandbox `rootfs.ext4` paths (`remaining: []`).
- **`#221` Live Destroy Preemption (GCP KVM)**: 64 MiB guest dirty write (`201 MB/s`) -> `pause` (`rev=4`) -> immediate `destroy` (`rev=5`) -> `observed=Stopped`, `0` leaked Firecracker PIDs.
- **`#222` Ephemeral Pause Checkpoint vs Standalone Snapshot (GCP KVM + GCS)**: Standalone `cp-standalone-1798` (`8.02 MiB`) preserved `active` across control plane, local `LayerStore`, and GCS; ephemeral `cp-pause-1799` (`31.15 MiB`) purged on `destroy`.
- **`#223` Fail-Closed Multi-Profile Auth (Vultr Bare-Metal)**: `mabox-control-server` (`MABOX_PROFILE=local` + token) returned `401 / 401 / 200` (no auth / bad auth / valid Bearer); `mabox-edge-proxy` public `:18081` gated `/metrics` & `/_mabox/metrics` (`401` unauth, `200` Bearer) while internal `:19091` served `/metrics` (`200`).
- **`#224` + `#238` Continuous OTLP Spool Sealing & Firecracker Matrix (Vultr + R2, GCP KVM)**: 23/23 continuous writes every 300 ms for 7 s sealed by `active_opened_at` and shipped 7 `.otlp.jsonl` segments (4 metrics, 3 traces) to R2; all 3 daemons exposed `process_resident_memory_bytes` + `process_open_fds` and node-agent exposed `mabox_node_host_disk_free_bytes` + 6 TAP pool metrics; Firecracker `v1.11.0` (`627 ms` boot, `free_page_reporting` omitted) and `v1.18.0` (`624 ms` boot, `free_page_reporting: true`) both passed with zero HTTP 400 errors.
- **`#240` Stateful FaaS Across Anywhere on Live Apple Silicon `Virtualization.framework` (macOS arm64 + Docker CLI v29.9.3 + Docker Compose v5.7.1)**: `mabox dev --runtime apple-vz --docker-sock` booted a 2-service Linux `6.12.120-0-virt aarch64` microVM stack (`1.7 s` / `1.9 s` cold boot; `0.2 s` / `0.5 s` recreate), auto-formatted a 3.9 GiB persistent `ext4` volume on `/dev/vdb` mounted at `/data`, persisted user data across full `docker compose down` -> `up -d` with zero VZ disk-lock conflicts (`HW-240-VZ-1`) and zero reformat (`HW-240-VZ-2`), and cleaned up all containers, volumes, and networks on `docker compose down -v`.
- **`#243` Live Two-Control-Plane Apple Silicon & AWS Graviton3 Same-Arch Migration**:
  - **Apple Silicon (`plane-a` :18951 ↔ `plane-b` :18952, `apple-vz` `aarch64`)**: `--mode auto` (`memory`) migrated `1.16 GB` logical state (`rootfs.ext4` + 64 MiB persistent `ext4` volume + `vmstate.vz`) in `4.31 s` sending only `117.8 MiB` (`89.3%` sparse savings, SHA-256 verified) with guest RAM `/dev/shm/ram-alive.txt`, rootfs, and volume surviving intact (`source_fenced: true`); `--mode disk` round-trip migrated `1.14 GB` in `2.95 s` (`100.2 MiB`, `90.8%` savings).
  - **AWS EC2 `us-east-1` Graviton3 (`c7g.2xlarge`, 8 vCPU `aarch64`, `linux-ns`)**: two independent AWS control planes (`p1` ↔ `p2`) migrated rootfs + persistent volume in `1,094 ms` (`148.9 MB -> 8.91 MB`, `94.01%` sparse savings, `source_fenced: true`), rejected `--mode memory` fail-closed with source untouched (RPO=0), round-tripped back in `1,088 ms`, and preserved a `17.5 MiB` ELF payload with exact SHA-256 match (`186.6 MB -> 26.6 MB`, `85.74%` savings, `1,457 ms`).
  - **Cross-WAN, Cross-Hypervisor (`Mac apple-vz aarch64` → `AWS Graviton3 us-east-1 linux-ns aarch64`)**: streamed Mac's `1.07 GB` `apple-vz` `rootfs.ext4` across the real WAN (`104.07 MiB` across 35 sparse extents, `90.31%` savings), SHA-256 verified & unpacked via loop-mount on AWS in `4.96 s`, and booted & executed natively on AWS Graviton3 `Linux 7.0.0-1021-aws aarch64` with `/usr/local/bin/mabox-guest-agent` and `/sbin/init -> /bin/busybox` intact.

## 4. Reproducing All Verification Numbers

```bash
# 1. Verify all 24 formal/ilvm specs with mutation testing (~0.48s total with ilvm 1.0.0)
for spec in formal/ilvm/*.ilvm; do
  ilvm check "$spec" --mutate
done

# 2. Run Track A & #240 Rust unit & integration tests
cargo test -p mabox-core -p mabox-storage -p mabox-node -p mabox-control -p mabox-proxy -p mabox-cli --locked
```
