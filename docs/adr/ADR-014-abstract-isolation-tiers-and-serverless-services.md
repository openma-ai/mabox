# ADR-014 抽象隔离等级与任意语言 Serverless 服务分层架构

- 状态：Implemented（Phases 1–6 核心全部落地：L0 `Isolate` (`wasmtime`/`workerd`)、L1 `Container` (`crun` + `cgroup v2` + `seccomp-bpf`)、L2 `UserKernel` (`gVisor` + `--nvproxy` GPU)、L3 `MicroVm` (`Firecracker`/`AppleVz`)、Serverless `Service`/`Revision`/`Replica` 与 Edge 路由 + `mabox service` CLI、`Dormant` 整盘零算力引擎）
- 日期：2026-12-04
- 负责人：mabox
- 关联文档：[ADR-001](ADR-001-sandbox-runtime-architecture.md)、[ADR-008](ADR-008-shared-template-lazy-memory-fast-path.md)、[ADR-010](ADR-010-local-dev-parity.md)、[ADR-011](ADR-011-oci-template-builder.md)、[ADR-012](ADR-012-native-release-and-sla-architecture.md)、[ADR-013](ADR-013-production-fast-path-snapshot-network-and-defaults.md)

---

## 背景

`mabox` 当前已经构建了一套生产级单实例强隔离底座：

- 纯 Rust、零 Docker/BuildKit 依赖的 OCI 模板构建与 `StartCmd`/`ReadyCmd` Golden Snapshot 烘焙（[ADR-011](ADR-011-oci-template-builder.md)）；
- 基于 `mabox-uffd` / `mabox-ublk` 懒加载内存、XFS `reflink` CoW、预分配 `netns`+TAP 双层网络槽池与异步远端 S3/GCS 写回的毫秒级启动与暂停恢复路径（[ADR-008](ADR-008-shared-template-lazy-memory-fast-path.md)、[ADR-013](ADR-013-production-fast-path-snapshot-network-and-defaults.md)）；
- CHBL 缓存亲和与热点模板自动多节点预热（`crates/mabox-control/src/prewarm.rs`）；
- 无锁反向多路复用边缘代理 `mabox-edge-proxy`（支持并发合并的透明 Auto-Resume）与 `mabox-proxy` 零信任出站代理/占位符密钥注入；
- 归一化 PostgreSQL 17 控制面、按秒租户计量、`0→N` 节点自动扩缩容与零停机多平面发布（[ADR-012](ADR-012-native-release-and-sla-architecture.md)）。

但要将这套底座扩展为**通用的任意语言 Serverless 平台**（同时覆盖受信任内网容器、无 KVM 云主机与 GPU Serverless、公网强隔离任意语言服务、乃至未来 `<5ms` 极轻 Wasm/Isolate 函数），当前架构暴露出两处结构性耦合：

1. **隔离等级与 Firecracker MicroVM 语义硬绑定**：
   - `RuntimeSelection::resolve_for_node`（`crates/mabox-node/src/runtime.rs`）在 `cloud_only` 模式下硬编码仅允许 `Firecracker`（及可选 `AppleVz`），屏蔽了 `gVisor`（`crates/mabox-node/src/gvisor.rs`）与原生无守护进程 Linux 容器（`crates/mabox-node/src/linux_ns.rs`），导致无法利用无 `/dev/kvm` 的常规廉价云 VM、ARM/Spot 节点与云上 NVIDIA GPU 机器；
   - `SandboxSpec`（`crates/mabox-core/src/lib.rs`）强制 `vcpu_count: u8 >= 1`（整核），缺乏亚核 CPU 配额与 GPU 规格表达；
   - `RuntimeControl`（`crates/mabox-node/src/lib.rs`）默认所有后端均提供完整 POSIX `exec` 与 `virtio-vsock`/`TAP` 通道，限制了更轻隔离引擎（Wasm/Isolate）的接入。
2. **缺少面向流量的 1:N `Service` / `Function` 编排层**：
   - 控制面目前只管理 1:1 的 `Sandbox`，`mabox-autoscaler` 扩缩的是宿主机节点，而不是某个 Serverless 服务的副本数；
   - `mabox-edge-proxy` 仅按 `<port>-<sandbox>.<pool>.<domain>` 或 `/_mabox/proxy/<sandbox>/<port>` 定点路由到单个 Sandbox，且非 WebSocket 请求强制 `Connection: close`，不具备服务级域名路由、版本切流与并发感知负载均衡；
   - `mabox-guest-agent` 仅将 `/etc/mabox/image-config.json` 用作 `exec` 默认 env/cwd，尚未提供业务主进程托管、未命中快照时的自动 OCI `ENTRYPOINT`/`CMD` 拉起，以及多副本从同一 Golden Snapshot 克隆后的 `post-restore` 状态隔离钩子。

---

## 核心原则

1. **隔离等级是一等抽象，且严格 Fail-Closed**：工作负载或租户策略显式声明所需隔离等级（`IsolationClass`）与能力集合（`RuntimeCapabilities`）。调度器只允许将任务分配给满足或高于该安全等级的兼容节点，**严禁任何场景下静默降级隔离等级**。
2. **底座资产 100% 统一复用**：无论底层执行引擎是 `Isolate`、`Container`、`UserKernel (gVisor)` 还是 `MicroVm (Firecracker / AppleVz)`，统一复用同一套控制面状态机、租户/配额/审计体系、`cas://` 制品库与 CHBL 预热、`mabox-edge-proxy` 入口、`mabox-proxy` 零信任出站与占位符密钥注入、以及计费计量管道。
3. **能力正交解耦（Capability-Based Runtime）**：将“HTTP/RPC 请求调用”与“POSIX Shell / 文件系统 / PTY / 内存级 Fork / GPU 透传”拆为独立能力声明，不同隔离等级按自身物理特性实现对应能力集。
4. **以 Sandbox 原语编排 Serverless Service**：延续 [ADR-001](ADR-001-sandbox-runtime-architecture.md) 边界，`Service Controller` 不侵入底层 Runtime，而是将 `Template` + `Sandbox` 组合为 `Service` / `Revision` / `Replica`。
5. **生产零回归**：默认云端配置保持 `MicroVm`（Firecracker）不变，所有新表与字段遵循 [ADR-012](ADR-012-native-release-and-sla-architecture.md) Expand-and-Contract 增量迁移，不回退现有基准性能。

---

## 总体分层架构

```text
                       Public / VPC HTTPS · HTTP/2 · gRPC · WS · SSE
                                            │
                                            ▼
             ┌─────────────────────────────────────────────────────────────┐
             │  mabox-edge-proxy (Stateless Active-Active per Pool)        │
             │  • Custom Domain / Path -> Service -> Revision TrafficSplit │
             │  • Concurrency-Aware LB + Coalesced 0->1 / 1->N Wake/Scale  │
             │  • Tenant-Scoped Upstream Keep-Alive Pool + Existing /agent │
             └───────────────┬─────────────────────────────┬───────────────┘
                             │ Route / Scale Demand        │ MaboxMux Reverse Tunnel
                             ▼                             │
             ┌──────────────────────────────────┐          │
             │  mabox-control-server            │          │
             │  • Service / Revision / Replica  │          │
             │  • Isolation-Aware Scheduler     │          │
             │  • CHBL Prewarm & Node Autoscaler│          │
             │  • Metering (CPU/RAM/GPU/Req)    │          │
             └───────────────┬──────────────────┘          │
                             │ PostgreSQL 17 + CAS (S3/GCS)│
                             ▼                             ▼
        ┌────────────────────┴─────────────────────────────────────────────┐
        │             mabox-node-agent (Unified Capability Host)           │
        │   Shared: LayerStore(CAS) · mabox-proxy(Egress+Secrets) · Mux    │
        ├────────────────┬────────────────┬────────────────┬───────────────┤
        │ L0: Isolate    │ L1: Container  │ L2: UserKernel │ L3: MicroVm   │
        │ wasmtime(WASI) │ crun/linux_ns  │ gVisor (runsc) │ Firecracker / │
        │ tenant workerd │ cgroupv2+sec   │ + --nvproxy GPU│ AppleVz       │
        │ <5ms · SubCore │ 10-30ms · 内网 │ 无KVM多租户/GPU │ 硬件强隔离/Fork│
        └────────────────┴────────────────┴────────────────┴───────────────┘
```

---

## 决策一：抽象隔离等级与运行时能力模型

### 1.1 `IsolationClass` 分级定义

在 `crates/mabox-core` 中引入有序隔离等级枚举 `IsolationClass`：

```rust
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationClass {
    /// L0: 进程内或按租户独立进程的语言/字节码软件沙箱（wasmtime WASI-HTTP / 按租户隔离的 workerd）。
    /// 极低冷启 (<5ms) 与极高密度；不支持原生 Linux 二进制与任意 POSIX syscall。
    Isolate = 10,

    /// L1: 无守护进程 Linux 原生容器（crun / 增强版 LinuxNamespaceRuntime + cgroup v2 + seccomp + overlayfs/reflink）。
    /// 零 KVM 依赖、100% 原生 CPU/IO/GPU 性能、10-30ms 冷启；
    /// 共享宿主机内核，严格限定同租户 / 受信任代码 / BYOC 内网池。
    Container = 20,

    /// L2: 用户态内核沙箱（gVisor `runsc`，可选 `--nvproxy` GPU 透传与 checkpoint/restore）。
    /// 无需 `/dev/kvm` 的公网多租户强隔离与云上 GPU Serverless（对标 Cloud Run / Modal）。
    UserKernel = 30,

    /// L3: 硬件虚拟化微虚机（Firecracker / Apple Virtualization.framework）。
    /// 独立 guest 内核、KVM/HVF 硬件边界、Golden Snapshot + UFFD + 1->N 内存 Fork。
    #[default]
    MicroVm = 40,

    /// L4: 预留——物理核独占/独立宿主机或未来 Cloud Hypervisor + VFIO 硬件直通。
    DedicatedVm = 50,
}
```

### 1.2 正交能力位（`RuntimeCapability`）

隔离等级表达**安全边界强度**，能力位表达**功能与硬件契约**，两者解耦：

```rust
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeCapability {
    /// 支持通过统一 ingress 转发 HTTP/1.1 / HTTP/2 / WebSocket 请求（L0~L4 全支持）。
    InvokeHttp,
    /// 支持完整 Linux POSIX 进程执行（`exec` / shell）。
    PosixExec,
    /// 支持原生二进制文件系统 RPC（ReadFile / WriteFile / Stat / ListDir）。
    FilesystemRpc,
    /// 支持交互式 PTY。
    Pty,
    /// 支持冻结内存态并生成持久 Checkpoint / Golden Snapshot。
    MemoryCheckpoint,
    /// 支持从只读快照零拷贝 1->N 跨实例 Fork。
    CrossSandboxFork,
    /// 支持亚核 CPU（`< 1000 millicores`）调度。
    SubCoreCpu,
    /// 支持 NVIDIA GPU 透传（如 gVisor `--nvproxy`、Container CDI、未来 VFIO）。
    GpuNvidia,
    /// 支持原生 L3 TAP 网卡（而不仅限于 L7 代理出站）。
    TapNetworking,
}
```

各后端的典型声明矩阵：

| 后端 | `IsolationClass` | `InvokeHttp` | `PosixExec` / `Fs` / `Pty` | `MemoryCheckpoint` | `CrossSandboxFork` | `SubCoreCpu` | `GpuNvidia` | 需要 `/dev/kvm` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `WasmIsolateRuntime` (`wasmtime` / `workerd`) | `Isolate` | Yes | No | Pre-init/Wizer | No | Yes | No | No |
| `LinuxContainerRuntime` (`crun` / `linux_ns`) | `Container` | Yes | Yes | Optional (CRIU) | No | Yes | Yes (CDI) | No |
| `GVisorRuntime` (`runsc`) | `UserKernel` | Yes | Yes | Yes (`runsc checkpoint`) | Planned | Yes | Yes (`--nvproxy`) | No |
| `FirecrackerRuntime` | `MicroVm` | Yes | Yes | Yes (UFFD/ublk) | Yes | Limited | No | Yes |
| `AppleVzRuntime` | `MicroVm` | Yes | Yes | Yes (VZ save/restore) | Yes | No | No | macOS HVF |

### 1.3 资源规格与节点心跳向后兼容扩展

1. **资源规格（`crates/mabox-core/src/lib.rs`）**：
   - `SandboxSpec` 保留 `vcpu_count: u8` 与 `memory_mib: u32` 保持线上 JSON 协议 100% 兼容；
   - 新增可选字段：
     - `cpu_millicores: Option<u32>`（缺省值 `u32::from(vcpu_count) * 1000`；当启用 `SubCoreCpu` 时可低至 `50` 毫核，同时允许 `vcpu_count = 0` 仅在 `cpu_millicores > 0` 时合法）；
     - `gpu_count: u8`（默认 `0`）与 `gpu_model: Option<String>`（如 `"nvidia-l4"`, `"nvidia-a10g"`, `"nvidia-h100"`）。
2. **隔离需求（`crates/mabox-control/src/lib.rs` `SandboxPolicy`）**：
   - 新增 `isolation: IsolationRequirement`：
     ```rust
     #[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
     #[serde(rename_all = "snake_case")]
     pub enum IsolationUpgradePolicy {
         /// 默认：允许在 [min_class, max_class] 区间内按能力、风控与池余量无感向上升档。
         #[default]
         AutoUpgrade,
         /// 严格锁定在 min_class（拒绝升档，适合成本/硬件严格锁定的场景）。
         PinExact,
     }

     #[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
     pub struct IsolationRequirement {
         /// 安全底线（默认 MicroVm，保障现有工作负载零行为变化；绝不向下静默降级）。
         #[serde(default)]
         pub min_class: IsolationClass,
         /// 可选成本/形态上限，防止无上限升档造成意外计费放大。
         #[serde(default, skip_serializing_if = "Option::is_none")]
         pub max_class: Option<IsolationClass>,
         #[serde(default)]
         pub upgrade_policy: IsolationUpgradePolicy,
         /// 按操作自动补全或显式声明的能力集（如 `exec` 要求 `PosixExec`，纯 HTTP Service 仅要求 `InvokeHttp`）。
         #[serde(default, skip_serializing_if = "Vec::is_empty")]
         pub required_capabilities: Vec<RuntimeCapability>,
     }
     ```
3. **节点能力上报（`NodeHeartbeatMetrics` / `PersistedNode` / `NodeCapacityView`）**：
   - 新增：`supported_isolation_classes: Vec<IsolationClass>`、`capabilities: Vec<RuntimeCapability>`、`capacity_cpu_millicores: u64`、`capacity_gpus: u32`、`available_gpus: u32`、`gpu_model: Option<String>`、`gpu_vram_mib: u32`、`cuda_driver_version: Option<String>`（纳入 `compat_class_id`）、`trusted_tenant_scope: Option<String>`。
   - **生产节点单隔离池默认原则**：云端默认**一台 Worker 节点归属单一主隔离等级池**（例如 `container-trusted`、`gvisor-cpu`、`gvisor-gpu`、`firecracker-kvm`），避免裸容器与公网多租户共享宿主机内核，同时让超卖策略、KSM/HugePages 与发布波次边界清晰；仅本地 `mabox dev` 或显式配置混部模式允许单节点声明多 `IsolationClass`。
   - **GPU 槽位显式分配**：多卡节点在节点侧以物理设备槽位/UUID（`gpu_slots: Vec<GpuSlotAllocation>`）按 Sandbox 排他绑定，避免仅靠整数扣减导致两实例抢占同一 `CUDA_VISIBLE_DEVICES=0`。
   - **调度器匹配规则**：
     - 校验 `pool`（及 `fallback_pools`）；
     - 校验隔离等级：若 `upgrade_policy == PinExact`，节点必须精确包含 `min_class`；若 `AutoUpgrade`，节点必须存在满足 `min_class <= c <= max_class`（无 `max_class` 时 `c >= min_class`）的隔离等级，优先选择满足能力、安全门禁且已缓存对应模板制品的最低可用等级以优化成本；
     - 校验 `required_capabilities` 全部被节点满足（例如要求 `GpuNvidia` 时不会误升档到不支持 GPU 的 Firecracker 节点）；
     - 校验 `cpu_millicores`、`memory_mib`、`gpu_count` / `gpu_model` / `cuda_driver_version` 余量；
     - 校验 `Container` 硬门禁（见「安全边界」）。

### 1.4 无感自动向上升档边界（两条独立跑道）

为了兼顾“用户只选安全底线即可无感升级”和“不引入语义割裂的伪抽象”，明确区分两条制品跑道的升级规则：

1. **OCI Linux 跑道（`Container → UserKernel(gVisor) → MicroVm(Firecracker)`）— 默认支持无感自动升档**：
   - 三者共享同一份 OCI 镜像、完整 Linux POSIX ABI、`mabox-edge-proxy` 与 `mabox-proxy` 安全模型，向上升档语义 100% 兼容：
     - **创建/调度期**：按能力需求（如请求 `fork` / `MemoryCheckpoint` 自动升 `MicroVm`）、租户风控门禁（无内网授权的 `Container` 请求自动升 `UserKernel`/`MicroVm`）与池容量溢出（`fallback_pools`）自动选档；
     - **Service 运行期**：通过发布更高隔离等级的新副本 + `mabox-edge-proxy` 平滑切流与旧副本排空，实现零停机在线升档；
     - **物理边界**：运行中的活进程不可跨异构引擎热迁内存（仅同引擎之间如 `Firecracker ↔ Firecracker`、`gVisor ↔ gVisor` 可带内存热迁）；需要跨级保留磁盘状态的工作负载可通过 `Checkpoint`（`RestoreMode::Disk`）或外置 `ObjectStore` 实现“保数据、重拉进程”的跨级升级。
2. **Isolate 函数跑道（Wasm / JS）— 仅做同制品嵌套安全加固，不混升为通用 Linux**：
   - `Isolate` 与 Linux OCI 制品契约不同，**不做**“半路把 `Isolate` 变身成完整 Linux”的隐式切换（避免引入 `just-bash` 假 shell 或 FUSE 同步语义割裂）；
   - 当 `Isolate` 工作负载触发高安全/防侧信道策略时，仅支持**同制品嵌套加固升档**：将同一份 `.wasm` / JS bundle 自动调度到运行在 `MicroVm`（或 `UserKernel`）内部的托管 `wasmtime` / `workerd` 运行时，用户代码与 HTTP 契约零改动、跨租户获得硬件级隔离。

---

## 决策二：运行时 Trait 解耦、多后端落地与制品格式分层

### 2.1 `RuntimeControl` 传输层与能力分层

当前 `mabox-node` 的 `RuntimeControl`（`crates/mabox-node/src/lib.rs`）与 `MaboxMux` 反向隧道（`crates/mabox-proxy/src/ingress_tunnel.rs`）假定数据面最终拨号到 Firecracker 的 `virtio-vsock` 端口 `1024`/`1026`。

演进方案（保持渐进重构，不一次性破坏现有调用点）：

1. **统一抽象双数据面传输通道**：
   - **业务端口转发 `open_ingress_stream(&self, id: &SandboxId, target_port: u16) -> Result<BoxedAsyncStream, E>`**：
     - `FirecrackerRuntime` / `AppleVzRuntime`：沿用现有 `virtio-vsock:1026` + 2 字节大端端口握手；
     - `GVisorRuntime` / `LinuxContainerRuntime`：直连对应容器独立 `netns` 的 `127.0.0.1:<target_port>`；
     - `WasmIsolateRuntime`：通过内存 `tokio::io::duplex` 管道直接对接节点内 HTTP/WASI dispatcher，零内核 TCP/IP 协议栈开销。
   - **控制通道 `AgentTransport`（解决 `Container` / `gVisor` 无 `AF_VSOCK` 的问题）**：
     - `MicroVm`：`mabox-guest-agent` 继续监听 `AF_VSOCK` 端口 `1024`（RPC）与 `1025`（PTY）；
     - `UserKernel`（gVisor）与 `Container`（crun）：宿主机在拉起容器前预建一对 `socketpair(AF_UNIX, SOCK_STREAM)`，通过 OCI `--preserve-fds` 将控制通道文件描述符直接继承给容器内 PID 1 `mabox-guest-agent`（**不暴露任何宿主机路径到容器文件系统**，即便业务进程拥有容器内 root 权限也无法劫持或伪造控制通道）；
     - 所有后端复用 100% 相同的 `mabox-protocol` 二进制帧（`exec` / `fs` / `pty` / 进程监督 / `PostRestoreHandshake`）与 `MaboxMux (port 0)`，`mabox-edge-proxy` 完全无感知。
2. **统一 `mabox-proxy` 出站策略与密钥注入**：
   - MicroVM 继续走 `vsock:8118`（及可选 TAP + `nftables`）；
   - `GVisorRuntime` / `LinuxContainerRuntime` 通过只读绑定挂载的 Unix Socket / 本地环回网关接入同一个 `EgressProxyServer`（`linux_ns.rs` 已验证该模式），并向容器注入 `HTTP_PROXY`/`HTTPS_PROXY` 及 `SSL_CERT_FILE`（占位符密钥永不进入容器环境变量或快照）；
   - `WasmIsolateRuntime` 将 `EgressProxyPolicy` 直接绑定到宿主 `wasi:http/outgoing-handler` / `fetch` 实现。
3. **同源多格式模板制品（解决跨级 `AutoUpgrade` 制品不兼容问题）**：
   - `TemplateRecord` 在保留 `rootfs_digest`（兼容旧节点）的同时，新增 **`canonical_rootfs_digest`**（统一不可变构建产物，如内容寻址 OCI layer manifest / EROFS 镜像）与 **`artifacts_by_format: BTreeMap<TemplateArtifactFormat, String>`**（按 `Ext4Rootfs` / `OciBundleTree` / `WasmComponent` / `JsBundle` 索引），并继续复用 `golden_snapshots_by_compat` 区分不同引擎/版本快照（如 `fc-l0-v1.18`、`gvisor-systrap-v2026`）；
   - **一次构建、多格式产出（Build-Once, Materialize-Per-Tier）**：执行完 OCI `steps`（`pip`/`npm`/`apt-get`）后，直接打包出 `canonical` 产物并按目标池/溢出池所需格式同步或惰性物化（如无 root `mke2fs -d` 只需 `~1–2s` 产出 `ext4`，无需重跑构建步骤）；当 `AutoUpgrade` 溢出到尚无预建格式的节点池时，节点可从 `canonical` 产物本地惰性物化，杜绝跨级溢出报格式不兼容；
   - 所有制品统一以 `cas://<sha256>` 存储于 `LayerStore` 与 S3/GCS，自动继承 `prewarm.rs` 的 CHBL 缓存亲和与多副本预热。

### 2.2 各新后端的生产化设计要点

#### A. `GVisorRuntime`（`UserKernel`，L2 — 优先落地）
将现有测试版 `crates/mabox-node/src/gvisor.rs` 升级并接入 `RuntimeBackendKind::GVisor`：
- **无 Docker 依赖**：直接基于 `mabox-oci` 解压产物生成标准 OCI `config.json` bundle，调用 `runsc --platform=systrap`（无 KVM 宿主机默认使用高性能 `systrap` 平台，有 KVM 时可选 `--platform=kvm`）；
- **网络与出站**：每个容器运行在独立 `netns`（复用预分配 `netns` 槽位思想）+ `mabox-proxy` 代理注入；
- **GPU 透传与快照物理边界**：当 `spec.gpu_count > 0` 时，绑定排他物理 GPU 槽位并向 `runsc` 启用 `--nvproxy`；
- **快照恢复**：纯 CPU 容器直接对接 `runsc checkpoint --image-path=...` 与 `runsc restore --image-path=...` 并纳入 `LayerStore` 异步远端写回流水线（ADR-013）；**明确约束**：标准 `runsc checkpoint` 不支持直接保存已初始化 CUDA 上下文的 GPU 显存页，GPU 副本默认采用 `scale_to_zero_mode = Destroy`（或先在 CPU 内存加载模型快照、恢复后再迁入显存的 CPU-staged 预热模式），不承诺开箱即用 CUDA 显存直拍快照。

#### B. `LinuxContainerRuntime`（`Container`，L1 — 优先落地）
**生产云端严禁使用依赖 `docker`/`podman` 守护进程的 `crates/mabox-node/src/container.rs`。**
基于 `crun`（或增强现有无守护进程 `crates/mabox-node/src/linux_ns.rs`）提供生产级受信任轻量容器后端：
- **强制内核加固底线**：独立 `user`/`mount`/`pid`/`ipc`/`uts`/`net` namespaces、强制 `cgroup v2`（`cpu.max`、`memory.max`、`pids.max`）、默认拒绝高危 syscall 的 `seccomp-bpf` 白名单、`CAP_ALL` 剥离 + `PR_SET_NO_NEW_PRIVS`、只读根文件系统 + `overlayfs`/`reflink` 可写层；
- **定位明确**：面向同租户微服务、内部平台 Serverless 与 BYOC 受信任集群，提供 100% 原生 I/O 与 GPU 吞吐及 `10–30ms` 容器冷启。

#### C. `WasmIsolateRuntime`（`Isolate`，L0 — 后续阶段）
- **主路线（纯 Rust）**：在独立 crate `crates/mabox-wasm` 中嵌入 `wasmtime`（启用 WASI Preview 2 + `wasi:http` + `PoolingAllocationConfig` 内存池复用 + 预编译 `.cwasm` 缓存 + `fuel`/`epoch` 抢占式 CPU 时间片限制），天然支持 Rust / Go (TinyGo) / JS (`componentize-js`) / Python (`componentize-py`)，内存安全且攻击面远小于 V8；
- **JS/TS Workers 兼容路线（可选）**：以子进程形式托管开源 `workerd`（类似托管 `firecracker`），强制**按租户隔离进程池**（单租户内一个 `workerd` 进程承载数千并发 Isolate，跨租户通过 `cgroup v2` + `namespace` 隔离进程，避免公网多租户共享 V8 进程风险）。

---

## 决策三：任意语言 Serverless Service 编排与流量路由层

在现有 `Sandbox` 原语之上，落地 [ADR-001](ADR-001-sandbox-runtime-architecture.md) 预留的 **Service Controller**，把 1:1 Sandbox 升级为 1:N 弹性 Serverless 服务。

### 3.1 控制面数据模型（`crates/mabox-control/src/services.rs`）

1. **`ServiceRecord`（稳定逻辑服务）**：
   - `tenant`, `service_id`, `pool`, `domains: Vec<String>`（自动分配 `<service>.<tenant>.<app_domain>` + 支持自定义域名）；
   - `traffic: Vec<TrafficTarget>`（`revision_id`, `weight: u8`，总和 100，支持无损蓝绿/金丝雀灰度切流）；
   - `auth_mode`（`Public` / `BearerToken` / `HmacPreview`）；
   - `default_isolation: IsolationRequirement`。
2. **`ServiceRevision`（不可变部署版本）**：
   - `revision_id`, `template_id`（绑定已就绪的任意语言 OCI/Wasm 模板）, `port: u16`（默认 `8080`）；
   - `spec: SandboxSpec`（CPU 毫核/内存/GPU）, `policy: SandboxPolicy`（出站策略/密钥引用/持久卷声明）；
   - `scaling: ServiceScalingPolicy`：
     - `min_replicas: u32`（支持 `0`，实现 Scale-to-Zero）；
     - `max_replicas: u32`；
     - `target_concurrency: u32`（如 HTTP Web 服务 `50~100`，FaaS 函数模式 `1`）；
     - `hard_concurrency: u32`（单副本硬并发上限，超出则排队或触发扩容）；
     - `scale_down_idle_ms: u64`（无请求后缩容冷却时间）；
     - `scale_to_zero_mode`: `Pause`（保留最后一个副本的内存快照实现极速唤醒）或 `Destroy`（彻底销毁，冷启直接从 Revision 的 Golden Snapshot 克隆）；
     - `cold_start_timeout_ms: u64`（请求在 Edge 等待冷启/扩容的最大时长）；
     - `request_timeout_ms: u64`。
   - `health_check`: `Tcp { port }` 或 `Http { port, path, expected_status }`。
3. **`ServiceReplica`（受管副本）**：
   - 底层对应一个真实 `SandboxKey`，通过控制面标签（`mabox.service_id`, `mabox.revision_id`）及外键关联，完整复用现有节点调度、CHBL 亲和、健康检查与 ADR-012 优雅排空。

### 3.2 控制面 HTTP API 扩展

- `POST /v1/services` — 创建或更新 Service（同时发布新 `Revision` 并配置流量权重）
- `GET /v1/services` / `GET /v1/services/{service_id}` / `DELETE /v1/services/{service_id}`
- `POST /v1/services/{service_id}/revisions` — 发布新不可变版本
- `POST /v1/services/{service_id}/traffic` — 原子调整 Revision 流量切分权重
- `GET /v1/services/{service_id}/replicas` — 查看实时副本列表、隔离级别、健康状态与负载
- `GET /v1/ingress/service-route?host=<host>` — 供 `mabox-edge-proxy` 查询（带版本号与短 TTL 缓存）域名对应的 `Service`、流量权重与可用副本端点列表
- `POST /v1/services/{service_id}/scale-demand` — 供 `mabox-edge-proxy` 在 `0→1` 或并发打满时触发合并的按需唤醒/扩容（幂等且受 `max_replicas` 与防抖保护）

### 3.3 Edge Proxy 服务级路由与并发调度（`crates/mabox-proxy/src/service_router.rs`）

在保留 `mabox-edge-proxy` 现有 Sandbox 预览路由（`<port>-<sandbox>.<domain>`）与零 DB Agent 数据面（`/_mabox/agent/*`）完全兼容的前提下，新增 Service 转发流水线：

1. **域名/路径匹配与版本抽样**：按 `Host` 查 `ShardedAdmissionCache`（未命中时查控制面 `GET /v1/ingress/service-route`），按 `TrafficTarget` 权重选定目标 `Revision`。
2. **多 Edge 并发感知负载均衡、硬上限权威裁决与抗震荡扩容**：
   - **局部软均衡 + 节点侧硬权威（零 Redis 严格守住 `hard_concurrency = 1`）**：
     - 每个 `mabox-edge-proxy` 维护本地 `AtomicU32` `inflight` 计数，按 `local_soft_cap = ceil(target_concurrency / active_edge_count)` 做 Least-Inflight / P2C 分发；
     - 由于多 Edge 之间无状态共享，当 `hard_concurrency` 很小时（尤其是 FaaS `= 1`），以**副本唯一宿主 `mabox-node-agent` 为全局并发权威**：`MaboxMux` `FRAME_OPEN` 携带并发限额，若节点发现真实并发已满，毫秒级返回 `FRAME_OPEN_ERR(BUSY)`；Edge 收到后在不写入任何请求字节前瞬间改派其他副本或入队等待，彻底杜绝多 Edge 击穿单并发隔离契约；
   - **目标态聚合扩容（防多 Edge 扩容过冲与缩容震荡）**：
     - Edge 向 `POST /v1/services/{id}/scale-demand` 申报本节点当前 `{ edge_id, revision_id, inflight, queued, ts }`（而非盲目发“+1”命令）；
     - 控制面（复用 PostgreSQL CAS 租约）汇总所有活跃 Edge 的总需求 `total_demand = sum(inflight + queued)`，按 `desired = clamp(ceil(total_demand / target_concurrency), min_replicas, max_replicas)` 计算目标副本数，缩容强制受 **`scale_down_stabilization_window`（默认 60s 滑动窗口最大值）** 保护，消除过冲与抖动。
3. **协议复用与零 502 三阶段优雅摘流（Drain-Before-Stop）**：
   - **同租户上游连接池**：现有单 Sandbox 预览路径为了防浏览器凭据串租强制 `Connection: close`（`crates/mabox-proxy/src/edge_proxy.rs`）。对于 Service 流量，建立严格按 `(tenant, revision_id, sandbox_id)` 隔离的上游 HTTP/1.1 Keep-Alive 与 HTTP/2（`h2c` / gRPC）连接池，消除高 QPS Serverless 短请求的重复建连开销，同时杜绝跨租户复用；
   - **三阶段摘流防 502**：副本缩容、版本切流或在线隔离升档前，先置为 `Draining` 并由 `mabox-node-agent` 通过 `MaboxMux` 主动推送轻量控制帧 **`FRAME_REPLICA_DRAINING(sandbox_id)`**，毫秒级失效各 Edge 路由缓存并关闭空闲池连接（不等 2s TTL）；待 `inflight` 归零（受 `drain_timeout_ms` 上限约束）后再发 `SIGTERM` 优雅退出。仅对在写入首个请求字节前收到 `BUSY | DRAINING` 的请求自动重选副本，绝不对已发送非幂等请求体的连接盲目重试；
   - **流式零缓冲**：完整支持 SSE（AI 流式输出）、Chunked Transfer 与 WebSocket，活跃流自动计入 `active_ingress_sandboxes` 防止误缩容。

### 3.4 Guest 进程托管与快照恢复安全（`crates/mabox-guest-agent`）

为解决当前 `mabox-guest-agent` 只提供按需 `exec`、无法自动守护 Serverless 业务进程的问题，新增三项能力：

1. **PID 1 主进程监督器（Process Supervisor）**：
   - 模板构建时记录业务启动命令（显式 `StartCmd` 或 OCI `Entrypoint + Cmd` 至 `/etc/mabox/image-config.json`）；
   - 当副本未命中 Golden Snapshot 走冷启路径时，PID 1 自动拉起该业务进程并持续监控退出状态；
   - 将主进程的 `stdout`/`stderr` 写入有界环形日志缓冲区，供节点采集/推送至日志后端；
   - 一旦业务主进程崩溃或 OOM 退出，`mabox-guest-agent` 立即上报 `ServiceProcessExited { exit_code, oom_killed }`，节点将其标记为 `Unhealthy` 并通知 Edge 秒级摘流、由 Service Controller 补齐健康副本，彻底避免“VM 存活但端口返回 502”。
2. **`post-restore` 钩子协议（解决同一 Golden Snapshot 1→N 克隆状态冲突）**：
   - 从同一个 `StartCmd` 烘焙出的快照克隆出多个副本时，在恢复后、对外放行流量前，节点通过 `AgentTransport`（Firecracker 走 `vsock:1024`，Container/gVisor 走预建 `socketpair` fd）下发 `PostRestoreHandshake`：
     - 注入实例级动态环境变量（`MABOX_REPLICA_ID`、`MABOX_REVISION_ID`、`MABOX_INSTANCE_EPOCH` 及运行时下发的非快照密钥引用）；
     - 校验 guest 墙钟同步并向内核混入宿主机新鲜熵（避免多副本产生重复 UUID/TLS nonce）；
     - 可选执行 `post_restore_cmd`（如向业务进程发 `SIGHUP` 重新加载配置或初始化连接池）。
   - **模板构建约定**：`StartCmd` 应仅完成框架初始化、依赖加载、JIT 预热与本地端口监听；数据库连接池等外部有状态长连接应在首次请求或 `post_restore_cmd` 阶段建立。

---

## 决策四：无 VM 底层存储直操与整盘 `rootfs` 惰性计算（`Dormant ↔ Running`）

针对 AI Coding Agent **80–90% 时间为“LLM 思考 + 纯文件读写”、仅 10–20% 时间为真实 POSIX `exec`（编译/测试/工具链）** 的典型负载特征，在不引入伪 shell（`just-bash`）、不引入用户态 FUSE、不自研隔离器的前提下，通过引入 **`Dormant` 态**直接操作各引擎已有的底层存储，实现“纯读写零算力，遇 POSIX 无感拉起真实沙箱，用完自动回落”。

### 4.1 生命周期状态与数据面透明路由

1. **新增状态 `SandboxState::Dormant` 与严格状态转移图**（0 vCPU、0 RAM、仅存储就绪）：
   - 合法转移：`Creating -> Dormant | Running | Failed`、`Dormant -> Waking(节点内过渡态) -> Running | Stopping | Failed`、`Running -> Dormant | Paused | Stopping | Failed`、`Paused -> Running | Stopping | Failed`；
   - **禁止 `Paused -> Dormant` 直接丢弃内存快照**：因为 `Paused` 实例是在运行中冻结的，脏文件系统 page cache 与未落盘 ext4 journal 仍在 RAM 快照里，直接丢弃内存会造成静默数据丢失！从 `Paused` 转 `Dormant` 必须先短暂恢复至 `Running` → 检查无后台进程 → 执行 `sync` 干净停机，再落入 `Dormant`；
   - `create(..., lazy_compute: true)` 仅物化工作区/rootfs 底层存储即返回（`<10ms`），不扣减节点算力配额，计量中 `active_vcpu_seconds = 0`、`active_memory_gib_seconds = 0`；
   - **`Dormant` 期间的纯文件 RPC（零算力）**：复用现有 `mabox-edge-proxy` `/_mabox/agent/{sandbox}/fs/{read,write,stat,list}` 与 `archive`（`crates/mabox-proxy/src/edge_agent.rs`）及 `MaboxMux (port 0)` 线协议。`mabox-node-agent` 检测到实例为 `Dormant` 时，不拨号控制通道，直接由本地 **`DormantFsHandler`** 用相同 `mabox-protocol` `Frame` 格式响应（延迟 `~1–2ms`）；
   - **`Dormant → Running` 并发排他唤醒（防 `fs/write` 与 `exec` 竞态及多 Edge 脑裂）**：
     - 节点内对每个 Sandbox 维护严格互斥状态机：收到 `exec` / `pty` / 业务端口访问（或内核伪路径访问）时，立刻将本地态切为 **`Waking`**，阻塞一切并发 `fs/*` 写入直到 VM/容器启动并刷完 `dormant_upper/` 后统一改走 `AgentTransport`，杜绝边刷盘边写入导致丢写；
     - `Dormant` 写入受 `fence_token` 与 `owner_node_id` 保护：`DormantFsHandler` 校验 `frame.fence_token == local_fence_token && local_state == Dormant`，若失配（如另一台 Edge 已将其在别的节点唤醒为 `Running`）立即返回 `E_STALE_FENCE`，触发 Edge 清路由缓存重试，杜绝双写脑裂；
   - **`dormant_upper/` 持久性与 Spot 抢占保护**：
     - `dormant_upper/` 变更通过与 ADR-013 同源的异步写回队列打包极小增量 tarball 上传至 `LayerStore` CAS（S3/GCS）；在节点优雅排空或收到 Spot 60s 抢占通知时强制 `flush_dormant_upper()` 后再释放所有权，保证节点丢失不丢 `Dormant` 写入；
   - **`Running → Dormant` 自动回落与二级休眠**：
     - 短空闲窗口可先进入现有 `Paused`（带内存快照，本地恢复 `~30–100ms`）；
     - 达到 `dormant_idle_ms`（或配置为直接回落）时，节点通过 `AgentTransport` 询问 `mabox-guest-agent`：若扫描 `/proc` 确认**无后台常驻用户进程**（且无活跃 ingress/PTY），则执行 `sync` 并优雅停机释放 100% 宿主机 RAM，状态转入 `Dormant`（无需上传大体积内存快照，仅异步同步极小的块级 delta 到 CAS）；若存在常驻后台进程（如 dev server / DB），则保留为 `Paused`（内存快照）。

### 4.2 各引擎整盘 `rootfs`（`/`）底层存储直操机制

`Dormant` 不执行任何用户代码，只是对底层存储做受控静态文件 CRUD：

| 引擎 | 底层存储形态 | `Dormant` 时如何读写 `/`（0 VM/容器） | 唤醒至 `Running` 的行为与耗时 |
| :--- | :--- | :--- | :--- |
| **`Container` (`crun`) / `gVisor` (`runsc`)** | 宿主机 CoW 目录树（`overlayfs` 或 XFS `reflink`） | `DormantFsHandler` 通过 `cap-std`（底层 `openat2(RESOLVE_IN_ROOT \| RESOLVE_NO_SYMLINKS)`）直接读写 `/` 目录树（`~1ms`） | `10–30ms` 拉起容器直接挂载该目录，**零同步、第 1 次与第 N 次一致** |
| **`Firecracker` (`MicroVm`)** | 宿主机 `sandbox_rootfs.ext4` + 轻薄覆盖目录 `dormant_upper/` | **读**：先查 `dormant_upper/`（支持 `.wh` 删除标记），未命中则用纯 Rust 只读 ext4 解析库（如 `ext4-view`）直接读 `rootfs.ext4`（无需 `mount`、无需 root、零损坏风险）；<br>**写/删**：仅写入 `dormant_upper/`，**绝不在宿主机改写 `.ext4` 二进制块** | • **第 1 次唤醒**（底层 `.ext4` 与模板 Golden Snapshot 完全一致）：**`~30ms` 恢复 Golden Snapshot** + `1–3ms` 由 `mabox-guest-agent` 通过 `vsock:1024` 将 `dormant_upper/` 刷入 `/`（由 guest 内核自己写盘，保证 ext4 superblock/journal/page cache 100% 一致）；<br>• **第 2+ 次唤醒**（若上一轮 `exec` 修改过 `/` 且已释放内存进入 `Dormant`）：为严格遵守 Linux ext4 内存一致性铁律，对修改后的 `sandbox_rootfs.ext4` 执行干净冷启动（`~150–200ms`，复用预分配网络槽）+ `1–3ms` 刷入 `dormant_upper/` |

### 4.3 `Dormant` 一致性与安全硬约束

1. **活内核互斥铁律**：严禁在 `Running` 或带内存快照的 `Paused` 状态下绕开 guest 内核直操底层存储；仅当实例未启动或已干净 `sync` 停机并处于 `Dormant` 态时，`DormantFsHandler` 才被放行。
2. **目录禁闭与配额**：`DormantFsHandler` 强制使用 `cap-std` / `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS)` 防止路径穿越，限制 `dormant_upper/` 总容量（默认 64 MiB，超限自动触发唤醒刷盘）。
3. **Fail-Safe 回退**：遇到 `/proc`、`/sys`、`/dev`、`/run` 或无法静态安全判定的符号链接/设备节点，直接触发升级至 `Running` 交由真实 guest 内核处理。

---

## 决策五：Schema 演进、多存储后端一致与多维计量（ADR-010 / ADR-012）

新增 Schema Migration `v3`（兼容当前 `CURRENT_SCHEMA_VERSION = 2`，仅做增量 DDL），且**严格遵守 [ADR-010](ADR-010-local-dev-parity.md) 在全部 `ControlRepository` 后端（`NormalizedPostgresStore`、`SqliteStore`、`LsmStore`、`FileStore`/`MemoryStore`）保持语义一致**，确保开发者可在本地 `mabox dev` 完整调试 `IsolationClass`、`Service` 与 `Dormant`：

1. **扩展 `mabox_nodes`**：
   - `isolation_classes JSONB NOT NULL DEFAULT '["micro_vm"]'`
   - `capabilities JSONB NOT NULL DEFAULT '["invoke_http","posix_exec","filesystem_rpc","pty","memory_checkpoint","cross_sandbox_fork"]'`
   - `capacity_cpu_millicores BIGINT NOT NULL DEFAULT 0`
   - `capacity_gpus INT NOT NULL DEFAULT 0`
   - `gpu_model TEXT`
   - `gpu_vram_mib INT NOT NULL DEFAULT 0`
   - `cuda_driver_version TEXT`
   - `trusted_tenant_scope TEXT`
2. **扩展 `mabox_templates`**：
   - `canonical_rootfs_digest TEXT`
   - `artifacts_by_format_json JSONB NOT NULL DEFAULT '{}'`
3. **新增 Serverless Service 表**：
   - `mabox_services`（`tenant`, `service_id`, `pool`, `auth_mode`, `traffic_json`, `isolation_json`, `created_at_ms`, `updated_at_ms`）
   - `mabox_service_revisions`（`tenant`, `service_id`, `revision_id`, `template_id`, `port`, `spec_json`, `policy_json`, `scaling_json`, `status`, `created_at_ms`）
   - `mabox_service_domains`（`domain` UNIQUE, `tenant`, `service_id`, `tls_mode`）
   - `mabox_service_replicas`（`tenant`, `service_id`, `revision_id`, `sandbox_id` UNIQUE, `health_state`, `created_at_ms`, `last_active_ms`）
4. **扩展计量模型（`SandboxUsage` / `TenantUsage` / `MeteringReport`）**：
   - 保留现有 `active_vcpu_seconds`、`active_memory_gib_seconds`、`paused_storage_bytes`、`proxy_egress_bytes`；
   - 新增 `request_count: u64`、`active_cpu_ms: u64`（用于 `Isolate` / 亚核按活跃 CPU 时间计费）与 `active_gpu_seconds: f64`（用于 `UserKernel` / `Container` GPU 计费）。

---

## 安全边界与不可妥协的不变量

| 风险场景 | 强制不变量 |
| :--- | :--- |
| **静默隔离降级** | 调度器强制 `node.isolation >= workload.min_class`；无满足条件节点时排队或返回 `503`，**永不降级**。 |
| **裸容器多租户逃逸** | `IsolationClass::Container` 节点在云模式下必须绑定 `trusted_tenant_scope`（单租户专属）或显式声明 `MABOX_TRUSTED_INTERNAL_CLUSTER=true`；未授权租户请求 `Container` 一律返回 `403`。 |
| **公网多租户 V8 逃逸** | `Isolate` 后端优先使用内存安全的 `wasmtime`；若启用 `workerd`，必须按租户隔离独立进程 + `cgroup v2` + `namespace`，严禁不可信公网不同租户共享同一 V8 进程。 |
| **快照泄露密钥与状态复用** | 真实密钥继续由 `mabox-proxy` 占位符注入，绝不落入 Golden Snapshot 或 OCI 镜像层；`post-restore` 负责混入新鲜熵与实例级标识。 |
| **跨租户连接串扰** | `mabox-edge-proxy` 上游连接池按 `(tenant, revision_id, sandbox_id)` 强隔离；`MaboxMux` 保留端口 `0`（guest-agent RPC）严禁被任何 Service 路由访问。 |
| **生产节点无 Docker 守护进程** | 任何云端隔离后端均不得依赖 `dockerd` / `podman` 守护进程，避免单点与提权攻击面。 |
| **`Dormant` 存储直操互斥与防逃逸** | 仅允许在无活内核的 `Dormant` 态操作底层存储，**严禁 `Paused` 直接丢内存转 `Dormant`**；`DormantFsHandler` 强制 `fence_token` 校验、`Waking` 排他锁与 `cap-std` / `openat2(RESOLVE_IN_ROOT)` 根目录禁闭，严禁宿主机直接改写 `.ext4` 二进制块。 |
| **容器/gVisor 控制通道防劫持** | `Container`/`gVisor` 下 `mabox-guest-agent` 通过宿主机预建 `socketpair` fd 继承通信，不暴露宿主机 socket 路径到容器文件系统，防止容器内 root 业务进程伪造或劫持控制面 RPC。 |

---

## 分阶段实施路线（可独立合入的 PR 切片）

每阶段均要求通过 `cargo fmt`、`cargo clippy --workspace --all-targets -- -D warnings` 及对应单元测试与集成验证：

1. **Phase 1 — 隔离等级抽象、自动升档与能力调度骨架（零行为回归）**
   - 涉及：`crates/mabox-core`、`crates/mabox-control`、`crates/mabox-node`、`crates/mabox-protocol`。
   - 交付：`IsolationClass`、`IsolationRequirement`（`min_class` / `max_class` / `AutoUpgrade` / `PinExact`）、`RuntimeCapability`、`cpu_millicores`/`gpu_count` 字段、`NodeHeartbeatMetrics` 能力上报、Schema v3 节点列增量、Fail-Closed 调度匹配与 `MABOX_ALLOWED_CLOUD_ISOLATION_CLASSES`（默认 `micro_vm`）。
2. **Phase 2 — 任意语言 Serverless Service 闭环（先跑在现有 Firecracker Golden Snapshot 上）**
   - 涉及：`crates/mabox-control/src/services.rs`、`crates/mabox-proxy/src/service_router.rs`、`crates/mabox-guest-agent`、`crates/mabox-cli`、`sdk/ts`、`sdk/python`。
   - 交付：`Service`/`Revision`/`Replica` 控制面 API 与副本扩缩控制器（含隔离级别在线升档切流）、`mabox-edge-proxy` 域名路由 + 并发感知负载均衡 + `0→1`/`1→N` 队列扩容 + 同租户连接池与 HTTP/2/SSE 支持、`mabox-guest-agent` 进程托管与 `post-restore` 钩子。
   - 里程碑：此时已可在现有 Firecracker 底座上以几十毫秒冷启运行任意语言的弹性 Serverless 服务（对标 Cloud Run / Fly.io Machines）。
3. **Phase 3 — `GVisorRuntime` 生产化（解锁无 KVM 多租户与 GPU Serverless）**
   - 涉及：`crates/mabox-node/src/gvisor.rs`、`crates/mabox-node/src/runtime.rs`、`crates/mabox-oci`。
   - 交付：OCI bundle 免 `ext4` 直出、`runsc` (`systrap`) 生产封装、`mabox-proxy` + `MaboxMux` 接入、`--nvproxy` GPU 透传、`runsc checkpoint/restore` 对接 `LayerStore` CAS。
   - 里程碑：可在任意普通云 VM 与 NVIDIA GPU 主机上提供多租户任意语言 Serverless（对标 Cloud Run / Modal）。
4. **Phase 4 — `LinuxContainerRuntime` 生产化（受信任内网与极速低底噪容器）**
   - 涉及：`crates/mabox-node/src/linux_ns.rs`（或新建 `crates/mabox-node/src/crun.rs`）、`crates/mabox-control`。
   - 交付：无守护进程容器执行器、`cgroup v2` 硬限额、`seccomp-bpf` 默认加固策略、`trusted_tenant_scope` 调度硬门禁与 `MaboxMux` ingress 接入。
5. **Phase 5 — `Dormant` 整盘 `rootfs` 惰性计算（正交可选模块，不阻塞 Phase 1–4）**
   - 涉及：`crates/mabox-core`、`crates/mabox-control`、`crates/mabox-node`（`DormantFsHandler`：`cap-std` + `ext4-view` + `dormant_upper/`）、`crates/mabox-guest-agent`（进程扫描与唤醒刷盘）。
   - 交付：`Dormant` 状态机、`lazy_compute` 创建、零算力 `fs/*` 直操、按需升起真实沙箱与空闲自动回落（及二级休眠）。
6. **Phase 6 — `WasmIsolateRuntime`（L0 `<5ms` 极轻函数层，按需启用）**
   - 涉及：新 crate `crates/mabox-wasm`、`crates/mabox-node`、`crates/mabox-control`（请求与 `active_cpu_ms` 计费）。
   - 交付：`wasmtime` WASI Preview 2 (`wasi:http`) 池化执行器 + `mabox-proxy` 宿主 `fetch` hook + 可选按租户进程隔离（及 `MicroVm` 嵌套加固）的 `workerd` 适配器。

---

## 后果与非目标

### 正面后果

- **硬件解锁与成本弹性**：突破 Firecracker 强依赖 `/dev/kvm` 与高价裸金属机型的限制，普通廉价 Spot VM 与 GPU 主机可直接并入同一集群；
- **全语言 + 全隔离谱系覆盖**：一套控制面、一套网关、一套密钥与计费体系，向上同时承接 `<5ms` 轻函数（L0）、极速受信任容器（L1）、无 KVM 多租户与 GPU Serverless（L2）以及强隔离任意语言/AI Agent/Fork（L3），并支持在 OCI 跑道内无感自动向上升档；
- **Agent 纯读写零算力成本**：通过 `Dormant` 直接操作底层存储，消除 Agent 思考与文件编辑期间的空闲 VM 成本，同时保持 100% 原生 Linux 编译与执行语义；
- **差异化竞争力**：完整保留云无关、BYOC、VPC 内网低延迟与私有化部署能力，避开与公有云边缘 CDN 暗光纤正面打带宽价格战。

### 非目标

- 不自建全球数百 PoP 的 Anycast CDN 网络；
- 不自研内核、Hypervisor 或容器隔离器（全部复用 `firecracker`、`runsc`、`crun`、`wasmtime`/`workerd` 等成熟组件）；
- 不引入 `just-bash` 伪 shell 或基于用户态 FUSE 的跨层同步“Computer”抽象；
- 不支持在公网不可信多租户之间共享裸容器内核或共享单一 V8 进程；
- 不在生产工作节点引入 `dockerd`、`containerd` 或 `BuildKit` 守护进程；
- 不在本 ADR 阶段内自研分布式边缘数据库（类似 D1/KV），业务状态通过标准外置数据库、对象存储或沙箱本地 rootfs `Checkpoint` 承载。
