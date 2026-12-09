# RFC-0003: `mabox git` — 基于 `mabox` 的 AI-First 代码托管、执行与后训练平台

- **状态**：Draft
- **定位**：构建在 `mabox` 公开 API 之上的独立上层平台（`mabox-git-server` + `mabox git` CLI + Web UI），对 `mabox` 内核控制面**零侵入**
- **日期**：2026-12-07
- **关联文档**：
  - [AGENTS.md](../../AGENTS.md)（Pareto Frontier、极简配置与零隐式猜测原则）
  - [RFC-0001](0001-strong-isolated-resumable-sandbox.md)（强隔离可恢复沙箱）
  - [RFC-0002](0002-isolated-agent-workspace.md)（`mabox-workspace` / `mabox wt` 隔离工作区）
  - [RFC-0004](0004-agentic-work-kernel.md)（Agentic Work Kernel：面向全白领领域的上层 6 原语总纲，`mabox git` 为其首个旗舰投影）
  - [ADR-010](../adr/ADR-010-local-dev-parity.md)（端云同构）
  - [ADR-011](../adr/ADR-011-oci-template-builder.md)（纯 Rust OCI 模板构建与构建/运行策略隔离）
  - [ADR-014](../adr/ADR-014-abstract-isolation-tiers-and-serverless-services.md)（`L0/L1/L2/L3` 抽象隔离谱系、Serverless `Service` 与 `Dormant` 零算力引擎）
  - [ADR-015](../adr/ADR-015-host-managed-vfs.md)（宿主机托管 `mabox-vfs`：`ObjectStore` 与 `OciImage`）
  - [ADR-018](../adr/ADR-018-fvdd-sans-io-core-and-verification-matrix.md)（FVDD 纯 Sans-I/O 状态机与 6-Slot 验证矩阵）
  - [ADR-019](../adr/ADR-019-memory-layer-compaction-pareto-frontier.md)（Pareto 内存层压缩与共享祖先层保护）
  - [ADR-020](../adr/ADR-020-pluggable-harness-and-serverless-scaling.md)（可插拔 `HarnessCatalog` 与纯净 3-pipe `mabox acp`）

---

## 1. 摘要与核心范式转换

传统 GitHub 为“人类写文本 Diff + 离线慢速 CI”而设计，把现代软件工程人为割裂成了五个孤立系统：**代码托管（Repo）、CI（Actions）、云开发环境（Codespaces）、在线预览（Vercel/Netlify）和大文件资产（LFS）**——每一层都在反复冷启动、重装依赖、倒腾 Docker 镜像和同步明文密钥。

在 **AI-First** 时代，生成代码的边际成本趋近于零，核心瓶颈转移到了四个新维度：
1. **毫秒级热环境供给与并行探索**（单个 Issue 同时驱动 5–50 路 Agent 做 Best-of-N / 树搜索）；
2. **代码评审从 $O(\text{代码行数})$ 降维到 $O(\text{可验证行为证据})$**；
3. **零信任 Agent 安全边界**（从结构上阻断提示词注入导致的密钥外带、`.git/hooks` 投毒与越权访问）；
4. **“代码托管 + 活体预览 + 一键生产部署 + 轨迹反哺后训练”的端到端闭环**。

`mabox` 已经构建了 Agent 时代的基础设施内核（计算隔离谱系、CAS 分层与 CoW 快照、零信任出站与占位符密钥代理、Host-Managed VFS、可插拔 Harness 与 ACP 总线、Serverless 边缘路由）。本 RFC 在其上设计 **`mabox git`**（Executable Forge）：**仓库的一等公民不再只是静态 `.git` 文件树，而是“100% 标准 Git/JJ 代码真相 + 持续烘焙的 Golden Snapshot + 可分叉执行/预览/轨迹图谱”。**

### 核心对象重塑对照

| 传统 GitHub 概念 | `mabox git` 对应抽象 | 底层复用的 `mabox` 原语 |
| :--- | :--- | :--- |
| **Repository**（静态 `.git`） | **Living Repo**：云原生 Git 对象库 + 随 `main` 持续增量烘焙的 **热 Golden Snapshot** | [ADR-011](../adr/ADR-011-oci-template-builder.md) Template Builder、`mabox-storage` CAS、`mabox-ublk`/`mabox-uffd` 共享页、CHBL 预热 |
| **Branch**（commit 指针） | **Executable Branch**：代码 `Step`（ms 级）+ 可选 VM `Checkpoint` DAG + 空闲零算力 `Dormant` | [RFC-0002](0002-isolated-agent-workspace.md) `mabox-workspace`、`op: "fork"` + [ADR-019](../adr/ADR-019-memory-layer-compaction-pareto-frontier.md) 祖先内存保护、[ADR-014](../adr/ADR-014-abstract-isolation-tiers-and-serverless-services.md) `Dormant` |
| **Issue**（文字 + 截图） | **Executable Issue**：可附带崩溃现场 `Checkpoint` 或最小失败测试，Agent `<50ms` Fork 复现 | `CheckpointRef` + `RestoreMode::Memory / Disk` + 引用计数 GC |
| **Pull / Merge Request**（静态 Diff + 延迟日志） | **Verifiable Proposal**：洁净源码 Patch + 签名验证证明 + **同档 Scale-to-Zero 活体预览** + **可执行轨迹** | `mabox-workspace` Fail-Closed Patch 校验、[ADR-014](../adr/ADR-014-abstract-isolation-tiers-and-serverless-services.md) `Service`/`Revision` + `mabox-edge-proxy` |
| **GitHub Actions**（冷容器 + 明文 Secret） | **按隔离等级正交调度的增量 CoW 验证 DAG**（无臃肿 YAML、零明文密钥） | `IsolationClass`（`L0`/`L1`/`L2` GPU/`L3`）+ `mabox-proxy` 占位符密钥与出站白名单 |
| **Codespaces / Copilot**（重、绑定单一厂商） | **BYOH（自带任意 Agent）通用 ACP 会话**：任何 IDE / Agent 零镜像重构无缝接管 | [ADR-020](../adr/ADR-020-pluggable-harness-and-serverless-scaling.md) `HarnessCatalog` + `mabox acp` 纯净 3-pipe WSS + `AcpSessionFsm` |
| **预览 → 部署**（再跑一遍 5 分钟 CI/Docker） | **L3 热预览 → 1 秒原地蒸馏部署到 L0（或同档 L2/L3）** | [isolate.rs](../../crates/mabox-node/src/isolate.rs)（`workerd`/`wasmtime`）+ [services.rs](../../crates/mabox-control/src/services.rs) 原子切流 |
| **Git LFS / Artifacts** | **宿主机托管零拷贝数据面**（TB 级数据集、模型权重、轨迹与构建输出） | [ADR-015](../adr/ADR-015-host-managed-vfs.md) `MountKind::ObjectStore`（`WriteThrough`/`BarrierSync`）+ `MountKind::OciImage` 懒加载 |
| **GitHub Apps / Webhooks** | **内置 L0 Serverless 自动化**：`<5ms` 策略门禁、自动路由与事件钩子 | [ADR-014](../adr/ADR-014-abstract-isolation-tiers-and-serverless-services.md) `L0 Isolate` (`wasmtime`/`workerd`) |

---

## 2. 行业前沿对照与架构定位

2025–2026 年，面对 AI Agent 导致的百倍并发推送、海量临时分支与评审拥堵，一线团队分化出了四条代表路线：

| 维度 | **Cursor** (`Origin` + `Continuity` + `Builds`) | **Anthropic** (`Scion` + `Antique` + Managed Agents) | **OpenAI** (`Pando`) | **GitHub** (`Spokes` → `Project Rubicon`) | **`mabox git`（本 RFC）** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Git 协议兼容** | **100% 兼容**（对外产品，支持 GitHub 双向镜像） | **放弃 Git**（封闭内部单一大库，日合并 >30,000 次） | **100% 兼容**（Rust 重写 Git 后端） | **100% 兼容** | **100% 兼容**（对外零门槛，支持 GitHub 双向镜像） |
| **服务端 Git 存储** | `Continuity`：S3 WAL + 原子 CAS，本地 NVMe 作热缓存，放弃 3PC 副本共识 | Spanner 存 Changeset + GCS 存 Blob + Derived Data + 三级缓存 | 写入不解包直存不可变 Pack + 单分支因果一致 + 预存 Pack 区域缓存 | Rubicon 将不可变 Pack 迁向 Azure Blob + Ref-CAS | **融合 Continuity + Pando**：PG Per-Ref CAS + 共享 S3/GCS 不可变 Pack/WAL + CHBL NVMe 热缓存 |
| **Agent 读取与热环境** | `Builds` 定期预烤热 VM（提速 3×） | API-First 零 clone + 稀疏/虚拟文件系统检出（镜像算力降 200×） | 预存 Packfile 榨干读带宽（~1 PB/天） | Actions Cache + 独立 Codespaces 卷 | **纯读走 `Dormant`（0 算力/1–2ms），计算走 Golden Snapshot + 块级 CoW（`<50ms`）** |
| **Agent 生态与执行** | 绑定自家 Cursor Agent；部署仍需外挂 Vercel/Buildkite | 绑定 Claude；提出 Brain/Session/Sandbox 解耦 | 面向内部 Codex | Copilot + 独立 Actions/Codespaces | **中立开放 BYOH（`HarnessCatalog` + ACP）+ L3 预览 1 秒蒸馏部署 L0/L2/L3 五位一体** |
| **轨迹与后训练** | Code Tours / BugBot 偏代码审稿 | 内部多 Agent 交叉审稿 | 内部研发流 | 依赖第三方社区 CLI（`Entire` / `git-ai` / `Agent Trace`） | **MR 原生附带可执行轨迹（环境快照 + 失败树负样本 + 人类纠偏 DPO），直接反哺 `mabox` RL Rollout** |

### 核心取舍结论
1. **必须走 Cursor + OpenAI 的标准 Git 兼容路线，而非 Anthropic `Scion` 的私有 VCS 路线**：`Scion` 适用于封闭的单一企业内部超级 Monorepo；只要目标是面向多租户、多仓库、外部开发者与本地 IDE 的开放平台，就必须 100% 兼容 Git 协议与对象语义，同时在服务端彻底抛弃传统本地裸盘 `.git` 存储。
2. **吸收 Anthropic 的三大精华**：API-First 零克隆读取（落到 `Dormant`）、Brain/Session/Sandbox 彻底解耦（已落到 [ADR-020](../adr/ADR-020-pluggable-harness-and-serverless-scaling.md)）、以及服务端 Derived Data（索引、快照、验证证明全挂服务端）。
3. **三条差异化护城河**：中立开放的多 Harness 同台协作（BYOH）、代码托管/验证/预览/L0 部署合一、以及“研发 MR → 可执行轨迹 → `mabox` 在线 RL 后训练”的原生闭环。

---

## 3. 总体架构与严格非侵入边界

```mermaid
flowchart TB
    subgraph CLIENTS["客户端 (零强制迁移)"]
        STD["原生 git CLI / IDE<br/>git clone · fetch · push · worktree"]
        ACP["任意 IDE / Agent 客户端<br/>Zed · T3 Code · Antigravity<br/>(mabox acp 3-pipe WSS)"]
        WEB["mabox git Web UI<br/>Evidence-First MR · 活体预览<br/>轨迹回放 · 一键 Deploy"]
    end

    subgraph MBGIT["mabox-git-server (独立上层, 纯 Rust, FVDD Sans-I/O FSM)"]
        GW["Git Wire Gateway (gix)<br/>Smart HTTP/SSH · refs/live/* 虚拟合成<br/>refs/notes/mabox 指针 · GitHub 双向镜像"]
        FSM["Forge Core FSM (PostgreSQL)<br/>Change-ID (JJ风格) · Stacked MR<br/>Speculative Merge Queue · Attestation"]
        BAKER["Snapshot Baker & Promoter<br/>main 增量烘焙 Golden Snapshot<br/>L3 预览 -> L0/L2/L3 一键蒸馏发布"]
        TRACE["Trajectory Collector & Exporter<br/>旁路录制 ACP/exec/Review 纠偏<br/>兼容 Agent Trace / Entire · 导出 SFT/DPO/RLVR"]
    end

    subgraph STORAGE["统一云原生存储 (零传统本地 bare repo)"]
        PG["PostgreSQL (独立 Schema/DB)<br/>Per-Ref CAS · Change-ID · MR · 绑定映射"]
        CAS["共享 S3/GCS 对象存储 (前缀隔离)<br/>• git/packs + WAL (Continuity/Pando)<br/>• traces/ (Parquet/zstd 完整轨迹)<br/>• mabox/ (templates + checkpoints)"]
    end

    subgraph ENGINE["mabox 核心底座 (100% git-agnostic, 仅走公开 API)"]
        CTRL["mabox-control + CHBL 预热"]
        EDGE["mabox-edge-proxy<br/>PR/生产域名路由 · Scale-to-Zero · /stdio"]
        PROXY["mabox-proxy<br/>零明文密钥占位符注入 · 默认拒绝出站"]
        VFS["mabox-vfs<br/>ObjectStore (数据集/轨迹) · OciImage"]
        RUN["Dormant(0算力) · L0(workerd/wasmtime)<br/>L1(crun) · L2(gVisor+GPU) · L3(Firecracker/VZ)"]
    end

    STD --> GW
    WEB --> FSM & EDGE
    ACP --> EDGE
    GW & FSM & BAKER & TRACE --> PG & CAS
    GW & FSM & BAKER & TRACE --> CTRL & VFS
    CTRL & EDGE & PROXY & VFS --> RUN
    CAS --- ENGINE
```

### 对 `mabox` 内核控制面的五条非侵入红线
延续 [RFC-0002](0002-isolated-agent-workspace.md) 为 `mabox-workspace` 设立的上层边界，并将隔离贯彻到进程与仓库级：

1. **数据库与控制面零侵入**：`mabox-control` 现有表（`mabox_sandboxes`、`mabox_templates`、`mabox_services`、`mabox_checkpoints`）**零字段改动**。`mabox-git-server` 维护独立 Schema（或独立数据库），通过单向逻辑 ID（及底层资源 `labels`）关联 `mabox` 对象；`mabox-control` 反向完全不可见。
2. **Cargo 依赖与仓库边界**：`mabox-core` / `mabox-protocol` / `mabox-control` / `mabox-node` / `mabox-storage` / `mabox-proxy` / `mabox-vfs` **严禁反向依赖**任何 Git/Forge crate。`mabox-git-server` 作为上层服务，运行时通过公开 HTTP/Edge API 对接控制面，同时单向复用无控制面耦合的底座纯库（`mabox-core` 的 Promote 契约与 W-TinyLFU/HRW 缓存、`mabox-protocol` 的 Ed25519 签名证明与 ACP 协议、`mabox-storage` 的 CAS/Pack/BDP/GC 引擎，均 100% git-agnostic），既消灭 schema 漂移、又不增加 [ADR-018](../adr/ADR-018-fvdd-sans-io-core-and-verification-matrix.md) 核心门禁负担。
3. **数据面与存储隔离**：Git Smart HTTP/SSH 与 Forge UI/API 走 `mabox-git-server`；沙箱预览、L0/L2/L3 生产服务与 `/_mabox/agent/*/stdio` 仍全部走原生 `mabox-edge-proxy`。对象存储通过前缀（`git/`、`traces/` 与 `mabox/`）逻辑隔离，也可配置物理独立存储桶。
4. **内核增强反证法检验**：任何进入 `mabox` 内核的原语必须满足——**假设世界上没有 `mabox git`，它对 `mabox` 自身的 Agent 云 / Serverless / RL Rollout 依然通用且严格处于 Pareto 前沿**。任何仅服务于 Git/MR 业务的逻辑一律挡在内核之外。
5. **与 `mabox wt` 正交且本地同构**：`mabox wt`（[crates/mabox-workspace](../../crates/mabox-workspace/src/lib.rs)）继续专注单机/单仓库隔离工作区；`mabox git` 专注多租户托管、协作、轨迹与部署，本地模式作为独立进程连接 `mabox dev` 的 `http://127.0.0.1:8080`（遵循 [ADR-010](../adr/ADR-010-local-dev-parity.md)）。

---

## 4. 云原生 Git 存储与本地原生 `git` 无缝联动

### 4.1 拆解 Git 的三个层面（绝不混揉格式）

| 层面 | 格式决策 | 设计细节 |
| :--- | :--- | :--- |
| **1. 逻辑对象模型与传输协议** | **100% 标准 Git** | SHA-1/SHA-256 Commit/Tree/Blob + Smart HTTP/SSH；上层 PG 元数据叠加 Jujutsu（JJ）风格的**不可变 `Change-ID`**（rebase/amend 不丢评论、证据与快照绑定）和**一等冲突状态**（合入主干时 Fail-Closed 要求无冲突） |
| **2. 服务端物理存储** | **云原生重写（Continuity + Pando）** | **PG 存 Per-Ref CAS 与 Change 元数据**（消灭 `.git/packed-refs` 文件锁，支撑百路 Agent 并发 push）；**S3/GCS 存不可变 Packfile + WAL**；无状态纯 Rust `gitoxide` (`gix`) 网关 + 本地 NVMe 仅作 CHBL 热缓存，冷库/临时分支随时淘汰按需重建 |
| **3. 运行时物理状态** | **保持 `mabox` 原生格式** | `mabox-storage` 4 KiB 块级 `ext4` 增量 + 2 MiB 内存 chunk + `dormant_upper/`，与 Git 对象物理分离 |

### 4.2 Git DAG 与 `mabox` Checkpoint DAG 正交绑定

```text
  [永久语义真相层：标准 Git / JJ（KB 级、跨 OS、永久保留、100% 可 git clone）]
    commit C0 (main) ──────▶ commit C1 (agent step 1) ──────▶ commit C2 (MR head)
          │                           │                               │
          ▼ Pin（主干热快照）          × 无需 VM 快照（ms 级 Step）     ▼ Pin（MR 活跃期）
  [可重建执行缓存层：mabox CAS（GB 级、绑定 OS/架构、可按策略 GC）]
    Template Golden Snapshot                                   Verified Checkpoint
    (warm target/ + deps + DB)                                 + Scale-to-Zero Preview
```

- **万级空闲分支近零存储成本，`<50ms` 可唤醒**：空闲分支底层仅存几 KB Git Commit，不预先物化 `ext4`；纯读/搜/Review 在 `Dormant` 态直接把 Git Tree 叠在只读 `Template` 上（`~1–2ms`，0 vCPU/0 RAM）；首次 `exec` 才从最近 `main` Golden Snapshot `<30ms` Fork 并在 `1–3ms` 内打上相对 `main` 的微小 Git Diff。
- **确定性 GC 永不丢代码**：MR 合并过期后，`mabox` 引用计数 GC 自动回收大体积内存/盘快照；Git Commit、验证报告和签名证明永久保留，任何时候都能按 `(commit_sha, template_spec)` 确定性重建。

### 4.3 Executable Branch 如何无缝通过 `git` link 到本地

#### Level 1：纯原生 `git`（零插件、100% 兼容）
- **标准 Ref 投影**：
  - `refs/heads/<branch>`：干净可合入分支；
  - `refs/changes/<id>/head`：MR 头提交；
  - `refs/mabox/steps/<branch>/*`：Agent 轻量 `Step` 历史（可 `git log`/`cherry-pick`）；
  - `refs/live/<branch>`（虚拟按需合成）：`Dormant` 态直接读取 `dormant_upper/` 经 Fail-Closed Patch 校验器实时合成只读 Commit（**0 VM 启动**），本地直接 `git fetch` 即可拉取 Agent 正在编写的最新未提交代码；
  - `refs/notes/mabox`：存储指向 `CheckpointRef` / `TemplateRef` / 签名证明 / 轨迹指针的轻量 JSON，普通 `git` 完全透明忽略。
- **反向 Push 热同步**：本地正常 `git push` 到对应分支 → `mabox-git-server` 收到后将增量 diff 热同步进云端对应沙箱（保留热 `target/`/`node_modules/`），秒级触发增量验证与预览刷新。

#### Level 2：`git` + 本地 `mabox` 联动（同步活体执行态）
- **本地热跑**：通过 `mabox wt fork --base origin/<branch>`（或标准 `git-remote-mabox` helper），在本地叠加 `MountKind::Shadow` 零拷贝继承宿主机依赖并隐藏 `.env`/`.git/hooks`，或拉取同架构 `Template` 磁盘层（`RestoreMode::Disk`）。
- **本地编辑 + 云端热执行（推荐混合流）**：本地保留原生 IDE 流畅度与硬件私钥，通过 `mabox wt sync` 或 [ADR-020](../adr/ADR-020-pluggable-harness-and-serverless-scaling.md) 的 `mabox acp`（3-pipe WSS）把几 KB diff 实时挂到云端活体沙箱跑重编译、GPU Eval 与全栈预览。

> **明确拒绝“远端 FUSE 挂载云端 VM 磁盘到本地作为 git link”**：跨公网随机元数据访问受 RTT 制约、macOS/Linux 编译产物 ABI 不兼容、且会击穿宿主机安全边界（不可信 Agent 反向篡改 `.git/hooks`）。所有跨信任边界导出必须复用 [git.rs](../../crates/mabox-workspace/src/git.rs) 的 Fail-Closed 校验与 `-c core.hooksPath=/dev/null -c protocol.file.allow=never`。

---

## 5. 存储成本与效率量化模型（对比 GitHub 生态）

按真实研发平台中的四类存储分别核算（明确假设，不做笼统夸大）：

| 存储类别 | 传统 GitHub 生态 | `mabox git` 架构 | 物理容量降幅 | 存储单价/综合成本降幅 |
| :--- | :--- | :--- | :--- | :--- |
| **1. 纯 Git 仓库本体** | 旧 Spokes：本地高配 **NVMe 3–5 副本**（冷热不分离）；2026 Project Rubicon 已开始把 Pack 迁向 Azure Blob | S3/GCS **1× 不可变 Pack/WAL**（底层纠删码），本地 NVMe 按 CHBL 仅缓存 Top 5%–10% 热库，90% 冷库占本地 **0 B** | 比旧 Spokes 少 **~65%–80%**（对比 Rubicon 持平） | **省 ~85%–92%**（约 10×，NVMe×3 → 对象存储 1×） |
| **2. 并行 Agent 工作区 / Codespaces**（核心增量） | 每个 Agent / PR / Codespace 挂载独立持久化网络块盘（典型 5–20 GB/个），50 路并发 ≈ **500 GB** | 1 份全局共享 `Template`（10 GB）+ 每路活跃 Fork 仅占 **4 KiB 块 CoW 增量**（~50–200 MB）+ [ADR-019](../adr/ADR-019-memory-layer-compaction-pareto-frontier.md) 共享祖先内存层保护；空闲分支走 `Dormant`（仅几 KB Git Commit） | 50 路并行：`500 GB → ~15 GB`，**少 90%–98%（10×–50×）**；千级空闲分支 **少 >99%** | **省 95%+** |
| **3. CI 缓存与预览产物** | Actions Cache（整包 `.tar.zst` 重复上传下载）+ Codespaces 镜像 + 外部预览构建产物，**3 份孤立拷贝** | 同一份 `mabox-storage` CAS 模板与块增量同时服务开发、CI 与预览，增量块写回不重打整包 | **少 60%–85%** | **省 70%–90%** |
| **4. 数据集 / 模型权重 / 大资产** | Git LFS 拷贝到每个 Runner/Codespace 本地盘（N 节点 = N 份本地占用） | [ADR-015](../adr/ADR-015-host-managed-vfs.md) `ObjectStore` 宿主机共享 256 KiB chunk 读缓存 + `OciImage` eStargz 懒加载 TOC | 节点盘占用 **少 90%+** | **省 80%+** |

**总账结论**：纯静态 Git 托管场景主要赚取约 **10× 的存储介质成本优势**；进入 **AI-First 高并发场景**（并行 Agent + 活体预览 + CI + 数据集），全生命周期总存储容量相比“GitHub + Actions Cache + Codespaces + 外部预览”减少 **80%–95%（5×–20×）**，美元存储成本下降 **10×–30×**。

---

## 6. 六大 AI-First 核心工作流

### 6.1 Living Repo：主干即热快照
- 每次 `main` 合并，后台 `Snapshot Baker` 基于上一版 `main` Golden Snapshot 做增量烘焙（复用 [ADR-011](../adr/ADR-011-oci-template-builder.md) 与 CHBL 预热），装好依赖、预热编译缓存，必要时连带 `start_cmd`/`ready_cmd` 拉起种子 DB 与服务。
- **构建/运行策略物理隔离**：构建期允许访问包源/私有 OCI 仓库；产出的运行期快照零构建凭证、零构建网络权限。

### 6.2 Executable Issue & 多 Harness 并行树搜索
- Issue 可直接附带崩溃现场 `Checkpoint` 或最小复现脚本；
- 通过 [ADR-020](../adr/ADR-020-pluggable-harness-and-serverless-scaling.md) `HarnessCatalog`，同一份仓库热快照无需重打镜像即可正交挂载 `codex`、`claude-code`、`openma`、`pi`、`gemini` 等只读 `virtio-blk` 包并行解题；
- 思考/文件读写期间自动落 `Dormant`（0 vCPU/0 RAM）或 `AcpSessionFsm` 回合边界 Pause；多路子分支由 [ADR-019](../adr/ADR-019-memory-layer-compaction-pareto-frontier.md) 共享祖先内存层保护（$\delta^*=75\%$）避免存储放大。

### 6.3 Evidence-First MR、活体预览与投机式 CoW Merge Queue
- **MR 首页先审证据，再看 Diff**：机器验证门禁结果（单测/Fuzz/Mutation/形式化，参考 [ADR-018](../adr/ADR-018-fvdd-sans-io-core-and-verification-matrix.md)）、Scale-to-Zero 全栈活体预览 URL、行为 Diff、可一键 Fork 的验证通过 `Checkpoint`，以及 `mabox-proxy` 出站域名审计与签名执行证明。
- **投机式 CoW Merge Queue**：多条 AI MR 并发排队合入时，从 `main` 热快照 `<50ms` 树状 Fork 出 `main+MR1`、`main+MR1+MR2`…，直接在保留热编译缓存的 VM 里跑 `wt merge --verify`，消灭串行排队拥堵。

### 6.4 正交隔离执行网格（Fail-Closed，绝不静默降级）
遵循 [ADR-014](../adr/ADR-014-abstract-isolation-tiers-and-serverless-services.md) 的隔离红线——不同性质的工作负载各落各的档，**严禁向下静默降级**，且 `L0 Isolate` 与 `OCI Linux` 为两条独立制品跑道：
- **`L0 Isolate`（`<5ms`）**：PR Webhook、自动打标、合入策略检查、以及通过第 7 节显式蒸馏发布的纯 Web/Edge/WASI 生产服务；
- **`L1 crun` + `cgroup v2 freezer`**：受信任企业内网池的极速编译与共享 Harness Brain；
- **`L2 gVisor` + `--nvproxy`**：外部不可信 Fork PR 与需要真实 GPU 的 AI/ML Eval 及视觉回归；
- **`L3 Firecracker` / `Apple VZ`**：高隔离 Agent 写代码、`1->N` 内存 Fork 并行测试、`GuestFuse`、以及同档 Scale-to-Zero 重后端活体预览。

> **关键澄清**：所谓 **Scale-to-Zero** 是指将**同一隔离档**（如 L3 或 L2）的 `ServiceRevision` 活跃副本数缩至 **`0`**（`min_replicas = 0`、`scale_to_zero_mode = Pause | Destroy`，空闲 0 vCPU / 0 RAM，访问时原档位 `<50ms` 唤醒），**绝不是把 L3 静默降级成 L0**。

### 6.5 零信任 Agent 安全模型
- **零明文密钥入沙箱**：Git Token、LLM API Key、云/DB 凭证仅驻留宿主机 `mabox-proxy`，通过域名白名单与 TLS 占位符实时注入，阻断跨域名外带，永不进入快照或轨迹；
- **Fail-Closed 源码出口**：Agent 改动必须经宿主机 Patch 校验器（拦截 `.git/**`、`.git/hooks`、`.env*`、`..`、逃逸 symlink 与超限包）+ 临时 Index 原子写入；
- **大资产托管隔离**：数据集与模型权重走 [ADR-015](../adr/ADR-015-host-managed-vfs.md) `ObjectStore`（默认只读、按需开启写权限、`BarrierSync` + `CommitGuard` 防误删、SSRF 防护）。

### 6.6 人机无缝接管 & 端云同构
- 云端 Agent 在任意 MR 卡住时，开发者执行 `mabox git attach mr/42`（底层复用 `mabox acp` 纯净 3-pipe WSS `/_mabox/agent/{sandbox}/stdio`），即可用 Zed / T3 Code / Antigravity 直接接管同一活体沙箱（双向路径映射、默认禁用宿主机 FS 越权、零 SSH、回合自动休眠）；
- 本地继续用 `mabox wt` 跑 `MountKind::Shadow`，云端跑重算力，语义 100% 一致。

---

## 7. L3 热预览 → 1 秒蒸馏部署到 L0 生产（Distill & Promote）

### 7.1 核心洞察：为什么不是“内存 Fork”，而是“原地蒸馏（Distill）”
物理上 L3（完整 Linux 内核 + glibc + `ext4`）无法直接内存 Fork 给 L0（`workerd` / `wasmtime`）。而真正符合安全与成本 Pareto 前沿的路径是 **开发期在 L3、生产期显式蒸馏到 L0（剥离整个操作系统、开发工具、Harness 与 `.git`）**：

```mermaid
flowchart LR
    subgraph L3["① L3 开发与预览沙箱 (本地 Apple VZ / 云端 Firecracker)"]
        AGENT["Agent 全能力开发<br/>bash · git · npm/cargo · Playwright 自测"]
        PREV["沙箱内用同引擎 workerd / wasmtime 跑本地预览<br/>(100% Dev/Prod 同语义，非法 syscall 当场暴露)"]
        DISTILL["原地热构建 (~1-2s，复用热缓存)<br/>+ 100ms 原地 L0 引擎冒烟校验"]
        AGENT --> PREV --> DISTILL
    end

    subgraph CAS["② mabox-storage 统一 CAS (零 Docker / 零 Registry)"]
        BUNDLE["cas://sha256 (典型 200KB–2MB)<br/>JsBundle / WasmComponent"]
        ASSETS["ObjectStore CAS<br/>静态资源 (HTML/CSS/JS/图片)"]
    end

    subgraph L0["③ 云端 L0 生产池 (isolate.rs)"]
        REV["ServiceRevision (IsolationClass::Isolate)<br/>workerd (按租户隔离进程) / wasmtime (.cwasm)"]
        EDGE["mabox-edge-proxy<br/>原子切流 (零 502) · <5ms 冷启 · 按 ms 计费"]
        REV --- EDGE
    end

    DISTILL -- "二进制直传几百 KB" --> BUNDLE & ASSETS
    BUNDLE --> REV
    ASSETS --> EDGE
```

- **Dev/Prod 100% 一致**：在 L3 完整 Linux 内直接运行与生产完全一致的 `workerd` 或 `wasmtime serve` 作为预览进程；Agent 依然享有完整 Linux 工具链做开发与测试，而业务代码从第一秒起就受 L0 运行时契约约束。
- **零 CI 税、本地到云端同样 1 秒上线**：无论预览跑在云端 Firecracker 还是开发者本地 macOS Apple VZ，点击 Deploy 只上传蒸馏出的几百 KB–几 MB 纯净制品到 CAS，注册 L0 `ServiceRevision` 并由 `mabox-edge-proxy` 原子切流，原 L3 开发沙箱随即落回 `Dormant` 释放 100% VM 算力。
- **合规安全边界**：这是用户显式触发的两个独立生命周期（开发 L3 沙箱 → 生产 L0 Service），非静默降级；对高敏感租户，同一 `.wasm`/`worker.js` 制品仍可按 [ADR-014 §1.4](../adr/ADR-014-abstract-isolation-tiers-and-serverless-services.md) 自动嵌套运行在 L3 MicroVM 内的托管 `wasmtime`/`workerd` 中实现硬件加固。

### 7.2 产物精准定位：三层确定性规约（零隐式猜测）

严格遵守 [AGENTS.md](../../AGENTS.md)“No silent heuristics”，绝不靠模糊匹配 `**/*.js` 盲猜入口，按以下三层确定性优先级解析：

#### Tier 1（最高优先级）：统一输出契约 `.mabox/output/manifest.json`
`mabox` 内核（`POST /v1/sandboxes/{id}/promote`）**只认这一份极简契约**，不内置任何前端框架逻辑：

```json
{
  "version": 1,
  "runtime": "workerd",
  "bundle_root": "dist/server",
  "entry": "index.js",
  "assets": "dist/client",
  "routes": [
    { "prefix": "/assets/", "target": "assets", "cache_control": "public, max-age=31536000, immutable" },
    { "prefix": "/", "target": "entry" }
  ],
  "compat_date": "2026-01-01"
}
```
注：支持打包整个 `bundle_root` 目录（兼容多 ESM chunk splitting 与 `.wasm` 子模块），同时彻底剔除 `node_modules/`、源码、`.git` 与 OS 文件。

#### Tier 2（95% 项目零配置）：上层读取框架权威构建清单
上层 `mabox git` 解析各主流工具链构建时生成的**机器可读权威清单**，确定性翻译为上述契约：

| 生态 / 框架 | 权威清单来源 | 确定性提取规则 |
| :--- | :--- | :--- |
| **Vite / Hono / Astro / SvelteKit / React Router**（`@cloudflare/vite-plugin`） | `.wrangler/deploy/config.json` → `dist/server/wrangler.json` | 直接读取 `main` 与 `assets.directory`（Cloudflare 官方 Redirected Config 规约） |
| **Next.js**（`@opennextjs/cloudflare`） | `.open-next/worker.js` + `.open-next/assets/` | 规范结构 + `wrangler.jsonc` 校验 |
| **Nitro / Nuxt / TanStack Start / SolidStart** | `.output/nitro.json` | 读取 `.output/server/index.mjs` + `.output/public/` |
| **Rust / Go (WASI Preview 2 `wasi:http`)** | `cargo build --target wasm32-wasip2 --message-format=json` | 解析编译器 `compiler-artifact` JSON 产出的精确 `.wasm` 路径 |
| **纯静态站点** | `dist/index.html`（无 server entry） | 整目录写入 `ObjectStore` CAS，Edge 直接托管，无需启动 Worker |

#### Tier 3（兜底）：Fail-Closed + 100ms 原地冒烟校验
- 未检测到 Tier 1 显式声明且未匹配 Tier 2 权威清单时，**Fail-Closed 拒绝走 L0**，返回明确诊断引导切换 `--mode service`（L2/L3 晋升）或显式声明 `[deploy]`；
- 识别到 L0 产物后，在切流前强制于当前 L3 沙箱内用同款 `workerd`/`wasmtime` 执行 **100ms 冒烟校验**（验证 0 缺失模块、0 非法 syscall、探活 2xx），通过方允许写入 CAS 与切流。

### 7.3 全形态应用的自动分轨部署矩阵

| 应用形态 | 预览期运行在 | 一键 Deploy 路径 | 生产运行档位 | 特性 |
| :--- | :--- | :--- | :--- | :--- |
| **Case A：纯 Web / Edge API / WASI** | L3 内嵌 `workerd`/`wasmtime` | 1–2s 原地蒸馏 → CAS | **L0 `Isolate`**（可选嵌套 L3 加固） | `<5ms` 冷启、亚核按 ms 计费 |
| **Case B：完整 Linux / Python ML / FFmpeg / GPU** | L3（或 L2 GPU）沙箱 | 剥离 dev harness + 切生产 `SandboxPolicy` → 封存生产 `Checkpoint` O(1) 晋升 | **L2/L3 `ServiceRevision`**（`min_replicas = 0`） | `~30–100ms` 恢复、空闲 0 算力 |
| **Case C：前后端混合全栈** | L3 单沙箱联调 | 同一 `Service` 下按路径拆轨：页面/轻量 API → **L0**，重计算路由 → **L2/L3**；持久化状态显式绑定外置 DB / `ObjectStore` | **L0 + L2/L3 统一 Edge 路由** | 兼得 `<5ms` 入口成本与完整 Linux 能力 |

---

## 8. MR 可执行轨迹与 Agent 后训练飞轮

### 8.1 兼容社区生态，同时补齐后训练的三大硬缺口
2025–2026 年社区已涌现 **`Entire` (`entire.io`)**、**`Agent Trace` (`agent-trace.dev`)**、**`git-ai`**、**`SpecStory`**、**`opentraces`** 等代码溯源与会话绑定工具。`mabox git` 原生兼容它们的导入导出（写兼容 Commit Trailer / `refs/notes/mabox` 指针，支持 `git ai blame` 与 `entire` 互通），同时补齐它们做 **真正 Agent 后训练（SFT / DPO / RLVR / GRPO）** 时的三个结构性缺口：

1. **从“静态文本日志”升级为“可执行环境 + 客观 Verifier”**：每条轨迹强绑定当时的 `base_template_cas`（Golden Snapshot）与签名验证脚本，任何历史 MR 在半年后仍可 `<50ms` 还原完全一致的沙箱环境跑在线 RL Rollout（防 reward hacking）。
2. **绝不把 MB 级轨迹塞进 Git 分支撑爆仓库**：Git 内只放几百字节内容寻址指针；完整轨迹（5–50 MB/MR）通过 [ADR-015](../adr/ADR-015-host-managed-vfs.md) 流式存入 **`ObjectStore` CAS（Parquet / zstd-NDJSON）**，零污染 `git fetch` 且训练集群可直接并行读取。
3. **采集全链路高信噪比偏好信号（四元组黄金数据）**：
   - **Exploration Tree（正负样本树）**：Best-of-N 中被淘汰的失败兄弟分支（含真实编译/测试报错观测）vs 胜出分支 → 天然 **GRPO / Rejection Sampling / PRM** 数据；
   - **Objective Verifier Reward**：`mabox` 沙箱实测的签名门禁与测试结果 → 天然 **RLVR** 奖励；
   - **Human Review & Takeover 纠偏对**：Agent 提 MR（版本 $A$）→ 人类 Reviewer 留评或 `mabox acp` 接管修改合并（版本 $H$）→ 天然高纯度 **$(A \text{ rejected}, H \text{ chosen}, \text{critique})$ DPO 偏好对**；
   - **结构性零密钥污染**：因 `mabox-proxy` 仅向沙箱注入占位符，录制轨迹天然不含真实 Token / API Key / 密码。

### 8.2 零侵入旁路录制与标准 Schema
- **绝不修改模型工具 Schema**（遵守 [ADR-020](../adr/ADR-020-pluggable-harness-and-serverless-scaling.md) 铁律）：云端在 `mabox-git-server` 的上层 ACP 3-pipe 转发代理与标准 `exec`/`fs`/`mabox-proxy` 审计事件上做旁路录制；本地兼容导入 `Entire` / `Agent Trace`。
- **`ExecutableTrajectory` 核心字段**（存于 `ObjectStore` CAS）：
  - `env`: `{ repo_commit, base_template_cas, harness_id_version, isolation_class }`
  - `tree`: `[{ attempt_id, parent_step_sha, turns[], tool_io[], step_commits[], verifier_result, selected }]`
  - `human_feedback`: `{ review_comments[], takeover_acp_diff, final_merged_commit }`
  - `attestation`: 节点签名证明
- **Fail-Closed 隐私与后训练闭环**：默认 `export_for_training = false`（严禁跨租户训练）；团队显式授权后，一键导出 **SFT / DPO / RLVR（Harbor / SWE-bench 兼容格式）**，直接投递回 `mabox` 自己的高并发 Rollout 集群训练专属代码模型，形成 **“日常 MR → 可执行轨迹 → `mabox` RL 后训练 → 更强专属 Agent → 下一轮 MR”** 的完整飞轮。

---

## 9. 核心 Schema、零配置 `.mabox/git.toml` 与 CLI 表面

### 9.1 PostgreSQL 四张核心表（独立于 `mabox-control`）

```text
1. git_refs & git_wal
   • git_refs(repo_id, ref_name, oid, version)       -- Per-Ref CAS，无文件锁
   • git_wal(repo_id, seq, pack_cas_ref, ref_ops)    -- 不可变 Pack 直落 S3/GCS

2. changes
   • change_id (不可变 UUID), repo_id, parent_change_id (Stacked MR)
   • head_commit_sha, base_commit_sha, conflict_state
   • status: Draft | Verifying | Ready | Queued | Merged | Abandoned

3. change_bindings
   • (change_id, commit_sha) ->
       base_template_id, sandbox_id, verified_checkpoint_id,
       preview_revision_id, attestation_sig

4. trajectories
   • trace_id, change_id, base_template_cas, harness_ref
   • blob_cas_ref (Parquet/zstd), attempts_summary_json,
     human_diff_cas_ref, training_opt_in (DEFAULT false)
```

### 9.2 可选零配置仓库文件（`.mabox/git.toml`）

95% 的仓库完全无需创建；需要覆写部署边界时遵循最小化原则：

```toml
version = 1

[env]
# 省略则按 Cargo.toml / package.json / pyproject.toml / Dockerfile 自动推断
# image = "node:22-bookworm"
# setup = "pnpm install --frozen-lockfile"
# verify = "pnpm test && pnpm typecheck"
# build_allow_hosts = ["registry.npmjs.org"]  # 仅构建期生效，绝不泄露给运行期

[deploy]
mode = "auto"                # "auto" | "isolate" | "service"
# preview_cmd = "pnpm dev"
# build_cmd = "pnpm build"
# domain = "app.example.com"

[security]
min_isolation = "micro_vm"   # Fail-Closed 底线，永不静默降级
allow_hosts = []             # 默认断网
hide = [".env", ".env.*", "*.pem", "*.key", ".git/hooks"]

[secrets]
# 占位符注入，真实密钥永不进入沙箱或轨迹
# DATABASE_URL = { ref = "vault://prod/db", hosts = ["db.internal"] }

[trajectory]
capture = true
compat = ["agent-trace", "entire"]
export_for_training = false  # Fail-Closed
```

### 9.3 端到端 `mabox git` CLI 体验

```bash
# 1. 原生克隆或与现有 GitHub 双向镜像（零风险切入）
git clone https://git.mabox.dev/acme/shop.git
mabox git mirror add github.com/acme/shop --sync bidirectional

# 2. 多 Harness 在同一热快照上并行解 Issue（Best-of-N 不膨胀）
mabox git run issue/108 --harnesses codex,claude-code,openma --verify

# 3. 本地纯标准 git 拉取 MR 或零 VM 实时活代码 + 一键 ACP 接管
git fetch origin refs/changes/42/head
git fetch origin refs/live/issue-108-codex
mabox git attach mr/42
git push origin HEAD:refs/changes/42/head

# 4. 预览满意 -> 1 秒蒸馏上线 L0（或自动分轨 L2/L3 Scale-to-Zero）
mabox git deploy mr/42 --prod              # 支持 --canary 10% 灰度切流

# 5. CoW 投机合并队列 + 导出后训练数据集反哺 mabox Rollout 集群
mabox git merge mr/42
mabox git dataset export --format rlvr,dpo --since 7d --out s3://acme-train/week-49/
```

---

## 10. 反模式清单（Pareto Frontier 禁区）

1. **绝不自研版本化 FUSE/NFS 替代 `ext4` + Git**：随机写编译留原生 `ext4` CoW，TB 级只读/流式资产走 `mabox-vfs` `ObjectStore`/`OciImage`，跨端同步走标准 Git。
2. **绝不把 Agent 工具打进业务镜像**：`Template`（仓库环境）与 `HarnessCatalog`（Agent 工具）严格正交，杜绝 `N × M` 镜像爆炸。
3. **绝不按每次文件编辑拍全量 VM 内存快照**：高频编辑回退走 Git `Step`（ms 级），状态/进程/服务分叉才走 `Checkpoint`/`Fork`。
4. **绝不把云端 VM 磁盘远端 FUSE 挂载成本地 `git` 工作目录**：防 RTT 墙、跨 OS ABI 冲突与宿主机 `.git/hooks` 逃逸。
5. **绝不做静默降级或隐式文件名瞎猜**：不把 L3 静默降为 L0，不盲猜入口文件；不暴露 `Fast/Balanced/Safe` 营销预设。
6. **绝不把 Git/MR 业务逻辑渗入 `mabox-control`**：保持内核 100% git-agnostic 与 FVDD 纯净度。

---

## 11. `mabox` 内核仅需的 4 个通用前置原语与分阶段路线

### 11.1 `mabox` 核心通用前置增强（全部 Forge-agnostic）
1. **父快照增量烘焙模板**：`POST /v1/templates` 支持 `base_template_id`，从上一版 `Ready` 模板 CoW Fork 后增量执行 `steps`（主干烘焙从分钟级降至秒级）。
2. **`POST /v1/sandboxes/{id}/promote`**：支持按 `.mabox/output/manifest.json` 契约将沙箱内的纯净 `.wasm`/`worker.js`（+ 静态资源）直写 CAS 注册为 L0 `Template`/`ServiceRevision`，或将封存的 L2/L3 `Checkpoint` O(1) 元数据晋升为同档 `ServiceRevision`。
3. **节点签名执行证明（Execution Attestation）**：节点/控制面对 `(template_digest, harness_digest, input_checkpoint, output_checkpoint, egress_hosts, exit_code)` 产出不可伪造签名回执。
4. **完成 [ADR-020](../adr/ADR-020-pluggable-harness-and-serverless-scaling.md) Stage C**：`Dormant` 下的范围 `ReadFile`、`Walk/Glob`、有界 `Grep` 与 `Dormant` O(1) Fork。

### 11.2 分阶段落地路线
- **Phase 0（垂直引爆点 — `mabox promote`）**：在 `mabox` 落地 `POST /v1/sandboxes/{id}/promote` 与 `.mabox/output/manifest.json` 契约，打通“本地/云端 L3 预览（内嵌 `workerd`/`wasmtime`）→ 1 秒蒸馏上线 L0 `ServiceRevision`”。
- **Phase 1（GitHub Shadow Companion）**：构建独立的 `mabox-git-server` 伴生模式，双向镜像现有 GitHub 仓库——自动烘焙 `main` Golden Snapshot、提供 PR Scale-to-Zero 活体预览、多 Harness 并行解 Issue、一键 `mabox acp` 接管与轨迹旁路录制，并将签名证据回写 GitHub PR。
- **Phase 2（云原生独立托管核心）**：落地基于 `gitoxide` 的无状态 Git Gateway + PG Per-Ref CAS + S3/GCS 不可变 Pack/WAL 存储、`refs/live/*` 虚拟合成，以及纯 Sans-I/O FVDD 验证的 `Change-ID` / Stacked MR / Speculative Merge Queue 状态机。
- **Phase 3（后训练闭环与私有化 BYOC）**：完善多路探索树与人类 Review/Takeover DPO 轨迹管道、一键导出 RLVR/DPO 数据集对接 `mabox` Rollout 集群，并支持与 `mabox dev` 同构的企业私有 VPC / BYOC 全栈部署。
