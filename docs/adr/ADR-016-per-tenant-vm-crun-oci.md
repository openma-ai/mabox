# ADR-016: Per-Tenant Dedicated Cloud VM + L1 `crun` Arbitrary OCI & Execution Pareto Frontier

- 状态：Implemented
- 日期：2026-12-05
- 关联文档：[ADR-014](ADR-014-abstract-isolation-tiers-and-serverless-services.md)、[ADR-013](ADR-013-production-fast-path-snapshot-network-and-defaults.md)

## 背景与目标

在 [ADR-014](ADR-014-abstract-isolation-tiers-and-serverless-services.md) 中，`mabox` 定义了 L0–L3 抽象隔离档位，但此前 `CrunRuntime`（L1）仅支持宿主机本地已解包目录、`readonly: true`、固定 `sleep 60` 保活和断网空 `netns`，且 `mabox-autoscaler` 仅按共享 `pool` 扩缩容、无法按租户自动开/毁专属云 VM。

本 ADR 落地**「外层按租户独立普通云 VM（硬件隔离租户）+ 内层无守护进程 `crun` 跑任意 OCI 镜像（CI / Sandbox / HTTP Serverless 全覆盖）」**的端到端生产闭环，消除对 `/dev/kvm` 与嵌套虚拟化的强依赖，并明确其在整个 `mabox` 执行谱系帕累托前沿上的定位。

## 核心决策

### 1. 内层：`CrunRuntime` 升级为生产级任意 OCI 运行时（CI + HTTP Serverless）
- **任意 OCI 拉取与本地缓存**（`crates/mabox-node/src/crun.rs`）：
  - 直接对接 `mabox-oci` 拉取并解包远端 OCI 镜像（`python:3.12-slim`、`ghcr.io/...`）、本地 `oci-layout://` 和 `cas://` tar 模板产物到共享内容寻址缓存目录，保留 `ENTRYPOINT`/`CMD`/`ENV`/`WORKDIR`/`USER`；
  - 实现 `CrunRuntime::build_template` 并接入 `ManagedRuntime::build_template`，同时在 `worker.rs::validate_apply_spec` 中为 `Crun` 节点放行合法 `OciSource::Registry` 引用（拒绝任意宿主路径探测）。
- **Linux `overlayfs` 可写层（带 `CoW` 自动回退）**：
  - 将缓存 OCI 目录作为只读 `lowerdir`，为每个容器挂载独立 `upperdir`/`workdir`，兼顾毫秒级启动与通用镜像/CI 对 `/var`、`/etc`、`$HOME/.cache` 的可写需求；支持 `MABOX_CRUN_ALLOW_TMP_EXEC=true` 兼容 CI 临时编译产物执行。
- **双模式 PID 1 与 `scratch`/`distroless` 兼容**：
  - HTTP Serverless Service（`mabox.service_id` 或 `MABOX_CRUN_RUN_OCI_ENTRYPOINT=true`）真实执行镜像 `ENTRYPOINT`+`CMD` 并自动注入 `PORT`；
  - CI/Sandbox 会话优先只读 bind-mount 静态 pause 助手到 `/.mabox/pause` 作为 PID 1，不再硬依赖镜像内存在 `/bin/sh` 与 `sleep`。
- **零信任网络、IMDS 绝对封禁与 Edge Ingress 打通**：
  - `CrunNetworkMode::VethNftables` 为每容器分配 `10.200.0.0/16` 下的独立 `/30` `veth` + `netns` 与原子 `nftables` 规则，**无论 `allow_private_ips` 取何值均无条件丢弃 `169.254.169.254` / `169.254.0.0/16` 与 `fe80::/10`**，杜绝容器内代码窃取宿主机云 IAM 凭据；
  - 集成内置 `mabox-proxy`（域名白名单 + 占位符密钥注入，真密钥不进容器）；
  - `ManagedRuntime::sandbox_ingress_target` 对 `Crun` 返回 `SandboxIngressTarget::DirectTcp { host_ip: container_ip }`，打通 `mabox-edge-proxy` 入口流量；
  - 将 `policy.mounts`（`Shadow` / `Memory` / `ObjectStore`）映射为 OCI 挂载，配合本地 rootfs + `Checkpoint`/`RestoreMode::Disk` 承载工作区与只读对象存储缓存。

### 2. 外层：Autoscaler 按租户自动开/毁专属云 VM（严禁跨租户复用）
- **`AutoscalerPolicy.per_tenant_dedicated_vms`**（`crates/mabox-control/src/autoscaler.rs`）：
  - 按 `sandbox.tenant` 对 Pending 需求严格分桶；仅归属 `trusted_tenant_scope == Some(T)` 的存活节点或启动中 VM（通过 `CloudWorkerInstance.trusted_tenant_scope` 识别，防止启动期重复扩容）计入租户 `T` 容量；
  - **非复用安全铁律**：租户 `T` 的空闲 VM 到达冷却窗口后必须直接销毁（scale-to-zero），即使其他租户 `T2` 正在排队也绝不转借或改标复用。
- **KVM-free 云驱动与脚本**（`GceWorkerDriver` / `HttpWorkerDriver` / `gce-worker-startup.sh` / `bake-worker-image.sh`）：
  - `MABOX_GCE_ENABLE_NESTED_VIRTUALIZATION=false` 解锁 AMD `c3d`/`t2d`、ARM `t2a`/`c4a`、`e2` 等低价普通云 VM；
  - `ProvisionRequest` 携带 `trusted_tenant_scope`，向新 VM 注入 `mabox-trusted-tenant-scope=<tenant>`、`mabox-runtime=crun`、`mabox-allowed-cloud-isolation-classes=container` 与 `mabox-tenant` 标签；
  - `gce-worker-startup.sh` 在 `crun` 模式下跳过 `/dev/kvm` 校验，改为校验 `crun` + `cgroup v2` + `overlayfs` + 宿主机级 `mbx_crun_imds_guard` 防火墙。

### 3. L2 补齐：`GVisorRuntime` 对齐生产级任意 OCI + HTTP/GPU Serverless + CI
- **统一 OCI 与存储栈**（`crates/mabox-node/src/gvisor.rs`）：
  - 与 `CrunRuntime` 对齐：支持远端 OCI Registry（`python:3.12-slim`、`nvcr.io/nvidia/pytorch:...`）、`oci-layout://`、`cas://` tar 与传统预建 OCI bundle，保留 `ENTRYPOINT`/`CMD`/`ENV`/`WORKDIR`/`USER`；
  - 新增 `GVisorRuntime::build_template` 并接入 `ManagedRuntime::build_template`，在 `worker.rs::validate_apply_spec` 中为 `GVisor` 放行合法 `OciSource::Registry`；
  - 优先挂载 Linux `overlayfs` 可写上层（不可用时自动回退 `CoW` 复制），支持 `policy.mounts`（`Shadow`/`Memory`/`ObjectStore`）与 `scratch`/`distroless` 静态 `/.mabox/pause` PID 1 保活。
- **用户态 `netstack` + 独立网段 IMDS 防护 + Edge Ingress**：
  - `GVisorNetworkMode::Sandbox` 分配独立 `/30` `veth` + Linux `netns`（`10.201.0.0/16`，与 Firecracker `172.16.0.0/16`、crun `10.200.0.0/16` 互斥），由 `runsc --network=sandbox` 接管至 gVisor 用户态协议栈；
  - 宿主机 `nftables`（单实例 `mbx_gv_fw_<slot>` + 宿主机兜底 `mbx_gvisor_imds_guard`）无条件阻断 `169.254.169.254` / `169.254.0.0/16` 与 `fe80::/10`；
  - 内置零信任 `mabox-proxy`（域名白名单 + 占位符密钥注入）并打通 `ManagedRuntime::sandbox_ingress_target`（`DirectTcp`）与 NVIDIA `--nvproxy` GPU 槽位租借。
- **部署与镜像**：`bake-worker-image.sh`（`gvisor-gpu`）与 `gce-worker-startup.sh` 默认开启 `MABOX_GVISOR_NETWORK=sandbox`、`MABOX_GVISOR_OVERLAYFS=true`、`MABOX_GVISOR_PULL_OCI=true`，自动探测 `nvidia-smi` GPU 数量并安装 `mbx_gvisor_imds_guard`；新增 `deploy/serverless/autoscaler-gvisor-gpu.env` 预设。

### 4. 全谱系生产收口（GPU Autoscaler + 跨节点 CAS 快照 + 实时流式 Exec + L0 Isolate 生产化）
- **GPU 感知弹性伸缩**（`crates/mabox-control/src/autoscaler.rs`）：
  - `AutoscalerPolicy` 新增 `node_gpus`（支持从 `g2-standard-*` / `a2-*` / `a3-*` 自动推导或经 `MABOX_AUTOSCALER_NODE_GPUS` 配置）与 `headroom_gpus`；共享池与按租户专属池的装箱模拟、水位扩容、Spot 抢占替换与缩容余量保护均完整纳入 GPU 槽位维度；
  - `GceWorkerDriver`（`gcloud` CLI、REST `insert` 与 `bulkInsert`）全面支持 `--accelerator` / `guestAccelerators`、`--maintenance-policy=TERMINATE` / `onHostMaintenance=TERMINATE` 与自动注入 `mabox-capacity-gpus`、`mabox-gvisor-nvproxy=true`。
- **跨节点异步 CAS 快照 + 静态 `mabox-pause` + 实时流式 Exec**：
  - `engine_kit::async_cas` 为 `CrunRuntime`（便携 `upperdir` 仅磁盘快照）与 `GVisorRuntime`（`runsc checkpoint` 跨节点恢复）提供 `<10ms` 本地先落盘 + WAL 异步远端回写，遵循 PR #72 帕累托存储模型（随机写走本地 rootfs + `Checkpoint`/`RestoreMode::Disk`，TB 级远端数据走 `MountKind::ObjectStore`）；
  - 新增纯安全 Rust 静态 PID 1 助手 `mabox-pause`（`crates/mabox-node/src/bin/mabox-pause.rs`，优雅处理 `SIGTERM`/`SIGINT` 并回收僵尸子进程 `SIGCHLD`），并接入 `bake-worker-image.sh` / `gce-worker-startup.sh`；
  - `CrunExecHandle` 与 `GVisorExecHandle` 均升级为基于并发管道线程的真流式 `exec_streaming`，`CrunExecHandle` 补齐 `list_processes` 实时追踪与按 PID 精确 `signal_exec`。
- **L0 `IsolateRuntime` 云端生产化**（`crates/mabox-node/src/isolate.rs`）：
  - 补齐 `cas://` 与 OCI Wasm/JS 制品拉取、`.wasm -> .cwasm` AOT 预编译缓存、`IsolateRuntime::build_template`、内置零信任 `mabox-proxy`、`workerd` Cap'n Proto 无条件 IMDS 阻断（`169.254.169.254/32` / `169.254.0.0/16` / `fe80::/10`）、有界 TCP readiness 探活及 `bake-worker-image.sh` 的 `wasmtime`/`workerd` 安装与 `deploy/serverless/autoscaler-isolate.env` 预设；
  - 新增真机 Linux 端到端冒烟验证脚本 `deploy/serverless/smoke-linux-oci.sh`（覆盖 `overlayfs`、`veth`+`netns`、`nftables` IMDS 阻断、`DirectTcp` HTTP 入站与 `mabox-pause`）。

## 帕累托前沿与路由定位

| 架构形态 | 硬件要求 | 跨租户隔离级别 | 热/冷启动 | 相对单位算力成本 | 最优适用场景 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **L0 `wasmtime`/`workerd`** | 任意 CPU | 进程/Wasm 软件沙箱 | `<5ms` | 极低（高密度亚核） | 极轻 HTTP/Webhook 函数（无任意 OCI/POSIX） |
| **L1 `crun`（内网共享池）** | 任意 Linux | 同内核（仅限可信内网） | `20–50ms` | 最低（`~0.35×`） | 企业内部私有仓 CI、BYOC 同租户微服务 |
| **L1 `crun` + 按租户专属云 VM（本 ADR）** | 任意廉价云 VM（AMD/ARM Spot，无 KVM） | **硬件级跨租户（外层云 VM）** + 容器级同租户 | 同租户热机 `20–50ms`；首台冷机 `15–25s` | 低（`~0.50×`，活跃租户摊薄后） | 付费/中大型租户 CI、任意 OCI HTTP Serverless、无 KVM 区域 |
| **L2 `gVisor` (`runsc` + `--nvproxy`)** | 无 KVM 云 VM / GPU 节点 | 用户态内核强多租户 | `80–250ms` | 中（`~0.75×`） | 无 KVM 多租户混跑、NVIDIA GPU Serverless 推理 |
| **L3 `Firecracker` MicroVM** | KVM / 嵌套虚拟化 / 裸金属 | 硬件虚拟化每实例独立内核 | Golden Snapshot `15–50ms` | 基准（`1.0×`） | 公网海量长尾免费租户、开源外部 PR CI、DinD / 内存快照 Fork |

---

## 6. 引擎无关优化底座（`engine_kit` / `EnginePlatform`）

为避免 Firecracker（L3）上积累的节点级优化与特定运行时强耦合，以及保证后续新增任何引擎（如 `kata`、`youki`、`libkrun`）**开箱即用**获得同等生产性能与韧性，`mabox-node` 将所有非 KVM 专属优化抽离为可组合底座 `crates/mabox-node/src/engine_kit/`：

| 底座组件 | 迁移自 Firecracker 的优化 | 覆盖运行时 | 核心能力 |
|---|---|---|---|
| `engine_kit::net_pool::VethSlotPool` | ADR-013 PR D（TAP 池 + 单表 `nftables`） | `crun`、`gVisor`、未来 OCI 引擎 | 单表 `table inet mbx_<tag>_fw`、无条件丢弃 `169.254.169.254` IMDS、后台预热 `(netns, veth)` 槽位实现 O(1) 获取与异步回收、`reserve_slot` 支持 Track A 接管防冲突 |
| `engine_kit::reattach::DetachedSandboxLedger` | ADR-012 Track A 热升级 0ms 接管 | `crun`、`gVisor`、未来 detached 引擎 | 原子持久化 `<work_dir>/reattach/<id>.json`，与 `KillMode=process` 配合在 `mabox-node-agent` 热重启期间零中断保留在运容器（自动回填 CPU/内存/GPU/网络槽位，有进程内代理的实例 Fail-Closed） |
| `engine_kit::resources` | `cpu_pinning.rs` + ADR-013 PR B（语义 Preset + Balloon） | `crun`、`gVisor`、`Isolate` | SMT/NUMA 物理核绑核（OCI `cpuset.cpus`/`cpuset.mems` 或进程亲和性）、`cgroup v2` `memory.high` 软超卖与 Linux 6.1+ `memory.reclaim` 主动回收、`HostPreset`（`balanced`/`agent_density`/`ci_dedicated`）零配置解析 |
| `engine_kit::async_cas::AsyncCasWriteback` | ADR-013 PR C（本地先落盘 + WAL 异步远端回写） | `crun`、`gVisor`、未来引擎 | `<10ms` 本地 CAS 提交（`put_file_local_only`）+ GC Pin + `<storage>/pending_engine_uploads/` 崩溃恢复 WAL + 后台指数退避上传（`publish_local_blob_remote`），同时加速 L2 `runsc checkpoint` 跨节点恢复与 L1 `upperdir` Disk-Only Snapshot |
| `engine_kit::oci_rootfs` | 真实 GCP 验证修复 + PR #66 `mabox-vfs` | `crun`、`gVisor`、未来 OCI 引擎 | 统一 `overlayfs` CoW / reflink 回退、ELF `PT_INTERP` 静态 `mabox-pause` 校验、可选 `mabox-vfs` `MountKind::OciImage` 懒加载 `lowerdir`、便携 `upperdir` 仅磁盘快照 |

### 新增一个运行时引擎的最小接入契约

1. 在引擎结构体中嵌入一个 `EnginePlatform`（通过 `EnginePlatformConfig::new(tag, backend_kind, work_dir, storage)` 创建，按需挂载 `VethPoolConfig`）。
2. 在启动路径调用 `platform.acquire_network`、`platform.pin_cpus`、`platform.cgroup_memory_high_bytes`、`platform.record_detached`，在快照/销毁路径调用 `platform.fence_network`、`platform.release_network`、`platform.remove_detached`、`platform.publish_dir_async`。
3. 在 `ManagedRuntime` 中转发 `reattach_sandboxes_matching`、`cleanup_orphans_skipping`、`prepare_for_upgrade`，并在 `mabox-node-agent` 中复用 `resolve_engine_host_settings(backend)`，即可自动接入全套零配置预设、热升级接管、网络池、绑核与异步 CAS 回写。
