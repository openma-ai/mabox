# RFC-0005: `mabox duck` — 基于 `mabox` 的 MotherDuck 范式 Serverless DuckDB + DuckLake 湖仓引擎

- **状态**：Draft（Phase 1 MVP 同步落地）
- **定位**：构建在 `mabox` 公开 API 之上的独立上层数据引擎服务（`mabox-duck-server` + `mabox duck` CLI），对 `mabox` 内核控制面**零侵入**
- **日期**：2026-12-09
- **关联文档**：
  - [AGENTS.md](../../AGENTS.md)（Pareto Frontier、零配置默认、Kubernetes 级克制 API 与安全默认拒绝）
  - [RFC-0001](0001-strong-isolated-resumable-sandbox.md)（强隔离可恢复沙箱）
  - [RFC-0003](0003-mabox-git-ai-first-forge.md)（独立上层平台的五条非侵入红线范式）
  - [ADR-010](../adr/ADR-010-local-dev-parity.md)（端云同构）
  - [ADR-011](../adr/ADR-011-oci-template-builder.md)（OCI 模板烘焙与构建/运行策略隔离）
  - [ADR-014](../adr/ADR-014-abstract-isolation-tiers-and-serverless-services.md)（`L0/L1/L2/L3` 隔离谱系与 Serverless Scale-to-Zero）
  - [ADR-015](../adr/ADR-015-host-managed-vfs.md)（宿主机托管 `mabox-vfs`：`MountKind::ObjectStore`、`WriteThrough`、`FUSE_PASSTHROUGH` 与零凭据沙箱）
  - [ADR-018](../adr/ADR-018-fvdd-sans-io-core-and-verification-matrix.md)（FVDD 纯 Sans-I/O 状态机与 6-Slot 验证矩阵）
  - [ADR-019](../adr/ADR-019-memory-layer-compaction-pareto-frontier.md)（Pareto 前沿形式化推导范式）
  - [ADR-021](../adr/ADR-021-oss-bdp-adaptive-pack-and-generational-gc.md)（OSS BDP 自适应读取与跨节点宽限期安全 GC）
  - [formal/invariants.md](../../formal/invariants.md)（形式化不变量总账）
  - 关联 Roadmap Issues：`#85`（AZ Peer CAS）、`#87`（East-West 私有内网）、`#89`（`mabox-dcs`）、`#90`（HA PostgreSQL & CoW Fork）、`#92`（工作集预热）、`#94`（per-cgroup `zram`）、`#95`（协议感知连接驻留）、`#101`（Linux 6.9+ `FUSE_PASSTHROUGH`）、`#116`（Serverless LanceDB 孪生引擎）

---

## 1. 摘要与核心范式转换

传统云数仓（Snowflake、ClickHouse Cloud、Trino + Iceberg、Databricks SQL）为了支持多租户并发分析与对象存储查询，被迫维护一套沉重的常驻分布式计算集群 + 独立元数据服务（Hive Metastore / Nessie / JVM Catalog）+ 复杂的资源队列隔离层。对于绝大多数中小规模到数十 TB 的分析查询、BI 报表、数据科学 Notebook 和 AI Agent 数据探索而言，这套架构存在三处结构性浪费：

1. **90%–98% 的闲置算力空转**：分析负载高度突发（白天偶尔跑几秒查询，夜间与间隙完全空闲），常驻集群被迫按峰值买单；
2. **不敢开放任意自定义代码（UDF / Python / Polars）**：多租户共享进程或弱隔离容器内无法安全执行用户提供的 Python/C++ 扩展，一旦 OOM 或越权便击穿同机邻居；
3. **跨机重复拉取对象存储 + 元数据小文件爆炸**：无状态容器每次冷启动反复从 S3/OSS/R2 拉取同一批热点 Parquet 列块，而 Iceberg/Delta 的海量 JSON/Avro 清单文件拖慢元数据规划。

**MotherDuck（"鸭妈妈"）** 证明了单进程嵌入式向量化引擎 **DuckDB** 结合对象存储与轻量化元数据目录（**DuckLake**）即可在绝大多数分析负载上击穿重型分布式数仓的性价比天花板。而 **`mabox` 已经原生造齐了把 DuckDB 原地升级为生产级多租户 Serverless 云数仓的全部硬核底座原语**：

| 「鸭妈妈」核心能力 | 底层直接复用的 `mabox` 原语 | 消除的传统复杂度 |
| :--- | :--- | :--- |
| **一租户一沙箱强隔离 + 安全开放 Python/Polars UDF** | `L1 crun` / `L2 gVisor` / `L3 Firecracker\|VZ` + 硬内存/vCPU 限额 + `#94` per-cgroup `zram`（严禁跨租户 KSM） | 零共享进程 OOM 爆炸半径、零 JVM/Spark 调度器 |
| **零凭据直挂 TB 级 Parquet 湖 + 同 AZ 零重复出站费** | `mabox-vfs`（`MountKind::ObjectStore` + `#101` Linux 6.9+ `FUSE_PASSTHROUGH`）+ `#85` AZ Peer CAS 与统一宿主机 NVMe 缓存池 | 沙箱内 0 条 S3/OSS 明文密钥；热点 Parquet 列块按 `(etag, chunk)` 全 AZ 共享 |
| **ACID 湖仓目录 + 小写入内联 + O(1) 秒级数据分支** | **DuckLake** 元数据托管在 `#90` HA PostgreSQL（Patroni + `#89` `mabox-dcs`）+ `#87` 加密私有内网 `*.internal` | 零 Hive Metastore、零 `etcd`、零 ZooKeeper、零 Iceberg 清单小文件风暴 |
| **几十毫秒满血唤醒 + 空闲 `$0` RAM 归零** | 预烘焙 DuckDB Golden Snapshot + `#92` 工作集预热 + `#95` PG v3 协议感知连接驻留（`ConnectionParkingMode::Postgres`） | 消灭传统数仓 90%+ 闲置空转；BI / `psql` 长连接不断线自动休眠 |
| **WORM 写屏障（Parquet 先落盘、PG 目录后提交）** | `mabox-vfs` `VfsSyncMode::WriteThrough` + `ObjectStorePermissions { allow_create: true, allow_overwrite: false, allow_delete: false }` | 杜绝悬空 Parquet 路径与受损 UDF `rm -rf` 删库风险 |
| **Out-of-core 溢出盘与对象存储物理正交** | DuckDB `temp_directory` 严格落到沙箱本地 `mabox-ublk` / NVMe `ext4` 根盘，绝不写进 `ObjectStore` 挂载 | 严守 [AGENTS.md](../../AGENTS.md) §1，零对象存储随机写模拟 |

---

## 2. Pareto 前沿推导与非重叠边界

遵循 [AGENTS.md](../../AGENTS.md) §1 与 [ADR-019](../adr/ADR-019-memory-layer-compaction-pareto-frontier.md) 的形式化推导纪律，先确立 `mabox duck` 占据的严格非支配前沿点，再界定明确的非目标区。

### 2.1 闭式延迟摊薄与成本支配条件

设单租户分析查询平均执行时间为 $T_q$，沙箱从 Golden Snapshot / Paused 态唤醒耗时为 $T_w$（实测 `mabox` 热唤醒 $T_w \approx 30\text{–}80\text{ ms}$），租户日均活跃占比为 $u \in (0, 1]$（典型 BI / 研发 / Agent OLAP 负载 $u \in [0.005, 0.10]$），闲置自动休眠宽限窗口为 $\tau_{\text{idle}}$（默认 $60\text{ s}$），查询平均间隔为 $\bar{\Delta}$：

- **唤醒延迟摊薄比**：
  $$\eta_{\text{wake}} = \frac{T_w}{T_q + T_w}$$
  对于 OLAP 查询（$T_q \in [300\text{ ms}, 30\text{ s}]$），即使首条冷查询命中唤醒，$\eta_{\text{wake}} \le 0.15$，且同一会话窗口内后续查询 $T_w = 0$。反之，对高频 $1\text{–}5\text{ ms}$ OLTP 点查，一旦触发唤醒 $\eta_{\text{wake}} > 0.90$——这从第一性原理证明了 **Scale-to-Zero 嵌入式沙箱在 OLAP（DuckDB）与多模态检索（`#116` LanceDB）上形成结构性降维，但不应用于高频低延迟 OLTP 点查**。
- **相对常驻数仓的算力成本比**：
  $$R_{\text{cost}} = \min\!\left(1,\; u + \frac{\tau_{\text{idle}}}{\bar{\Delta}}\right)$$
  当 $\bar{\Delta} \gg \tau_{\text{idle}}$（如研发/Agent/定时报表每 30 分钟跑 15 秒查询）时，$R_{\text{cost}} \approx 0.04$（节省 **20×–25×** 算力成本），且多租户复用同 AZ 的 `#85` Peer CAS NVMe 缓存池，进一步消除了重复的对象存储 `GET` 费用与公网出口流量费。

### 2.2 行业前沿对照

| 维度 | ClickHouse Cloud / Snowflake | 自建 Trino + Iceberg + HMS | MotherDuck (商业 SaaS) | **`mabox duck`（本 RFC）** |
| :--- | :--- | :--- | :--- | :--- |
| **开源与云中立** | 专有控制面 / 云绑定 | Apache 2.0，但需 JVM + HMS + K8s 重运维 | 闭源 SaaS，强绑定其托管云 | **100% Apache 2.0 / MIT，BYOC 任意 S3/OSS/R2/GCS** |
| **元数据目录** | 专有元数据层 | Iceberg JSON/Avro 清单 + Hive/Nessie | 专有云端 DuckDB/DuckLake 目录 | **开放 DuckLake on `#90` HA PG（零 `etcd`/零 HMS）** |
| **多租户强隔离与自定义 UDF** | 受限 SQL / 独立 UDF 沙箱 | 受限，JVM 共享内存易互爆 | 单租户 Duckling 实例 | **`mabox` L1/L2/L3 强隔离 + 进程内 Python/Polars/Arrow 零拷贝** |
| **数据分支（Branching）** | Zero-Copy Clone（仅表级） | Nessie/LakeFS（额外集群） | 商业特性 | **O(1) `#90` PG CoW Fork + 共享不可变 Parquet（全栈可随代码同分支）** |
| **多模态 AI 融合** | 弱向量生态或独立插件 | 割裂 | 仅聚焦 SQL OLAP | **与 `#116` LanceDB 共享同一 OSS 桶、NVMe Peer CAS 池与进程内 Arrow 零拷贝** |

### 2.3 严格非重叠路由边界（什么时候**不用** `mabox duck`）

- **高并发 `< 5 ms` 事务型 OLTP**：路由至 `#90` HA PostgreSQL。
- **亚毫秒 KV / 计数器 / 轻量队列**：路由至 `#111`（PG / Kvrocks / Valkey 8）。
- **持续毫秒级增量流计算与物化视图**：路由至 `#112` RisingWave / AutoMQ。
- **PB 级单查询需百机跨节点 Shuffle**：超出单机大核沙箱物理上限（如 `64 vCPU / 256 GiB`）的超大规模分布式 Shuffle，不属于单沙箱嵌入式引擎的甜区，不试图在 `mabox-duck` 里手搓分布式执行引擎。
- **多模态向量 + BM25 混合检索**：由 `#116` Serverless LanceDB 承接，与 `mabox duck` 在同一沙箱内通过 Arrow 零拷贝互补协作。

---

## 3. 总体架构与严格非侵入边界

```mermaid
flowchart TB
    subgraph CLIENTS["客户端（零厂商锁定）"]
        CLI["mabox duck CLI<br/>init · query · branch · pause · status"]
        HTTP["HTTP / JSON SQL API<br/>(Phase 1 MVP)"]
        PGW["PG Wire v3 & Arrow Flight SQL<br/>psql · BI · Python/Polars (Phase 2)"]
    end

    subgraph MBDUCK["mabox-duck-server（独立上层 crate, 纯 Rust, FVDD/ILVM 验证）"]
        AUTH["Tenant Auth & Scope Guard<br/>TenantScoped 强隔离 · 拒绝跨租户"]
        FSM["DuckSessionFsm & DuckLakeCommitBarrierFsm<br/>单飞唤醒 · 空闲休眠 · WORM 写屏障"]
        CAT["DuckLake Catalog Coordinator<br/>PG Schema/Branch 映射 · O(1) CoW 分支"]
        ADAPT["MaboxPublicApiClient<br/>仅调用公开 HTTP API（零内核侵入）"]
    end

    subgraph STORAGE["统一湖仓存储与元数据（与 #116 LanceDB 共享 OSS 湖）"]
        PG["#90 HA PostgreSQL (DuckLake Catalog)<br/>表/快照/文件统计/小写入内联<br/>仅经 #87 *.internal 私网访问"]
        OSS["BYOC 对象存储 (S3 / OSS / R2 / GCS)<br/>lake/&lt;tenant&gt;/ducklake/ (不可变 Parquet)<br/>lake/&lt;tenant&gt;/lance/ (#116 共享前缀隔离)"]
    end

    subgraph ENGINE["mabox 核心底座（100% DuckDB-agnostic）"]
        CTRL["mabox-control + #92 工作集预热"]
        EDGE["mabox-edge-proxy<br/>#95 PG v3 连接驻留 · Scale-to-Zero"]
        VFS["mabox-vfs (ObjectStore + FUSE_PASSTHROUGH)<br/>WORM 写屏障 · #85 AZ Peer CAS NVMe 缓存"]
        SBX["租户隔离沙箱 (L1 crun / L2 gVisor / L3 Firecracker)<br/>DuckDB + DuckLake + Python/Polars/Arrow<br/>/mnt/lake (VFS 零凭据) · /tmp/duckdb (本地 ublk 溢出盘)"]
    end

    CLI & HTTP --> AUTH
    PGW --> EDGE
    AUTH --> FSM
    FSM --> CAT & ADAPT
    CAT --> PG
    ADAPT --> CTRL
    EDGE --> SBX
    CTRL --> SBX
    SBX --> VFS
    SBX -. "#87 私网" .-> PG
    VFS --> OSS
```

### 对 `mabox` 内核的五条非侵入红线（对齐 [RFC-0003](0003-mabox-git-ai-first-forge.md) §3）

1. **控制面与核心表零改动**：`mabox-control` 现有表与协议字段零 DuckDB 专用扩展；`mabox-duck-server` 独立维护湖仓/分支/会话元数据，通过标准 `labels` 与 `sandbox_id` 单向绑定底层沙箱。
2. **核心 crate 零反向依赖**：`mabox-core`、`mabox-control`、`mabox-node`、`mabox-storage`、`mabox-proxy`、`mabox-vfs` 严禁引入 DuckDB 或 `mabox-duck` 依赖。`mabox-duck` 保持零臃肿外部依赖，严格遵守 [deny.toml](../../deny.toml) 与全工作区 `unsafe_code = "forbid"`。
3. **仅通过公开 HTTP / Edge API 通信**：创建/唤醒/休眠/分叉沙箱与执行查询全部经 `POST /v1/command`、`POST /v1/exec`、`POST /v1/templates`、`POST /v1/services`、`GET /v1/sandboxes/{id}` 与 `GET /v1/operation/{id}` 完成。
4. **反证法检验**：任何底层存储/VFS 增强（如 `#101` `FUSE_PASSTHROUGH`、`#143` inode 回收）必须对所有对象存储负载通用；纯 DuckDB/DuckLake 逻辑一律留在 `mabox-duck`。
5. **端云同构（[ADR-010](../adr/ADR-010-local-dev-parity.md)）**：本地 `mabox-duck-server` 可直接衔接本地 `mabox dev`（`http://127.0.0.1:8080`）或启用本地可执行 DuckDB 后端进行零云依赖验证；云端无缝切换为多租户控制面 + `#90` HA PG + OSS/R2。

---

## 4. 核心数据流、写屏障耐久契约与安全边界

### 4.1 读路径（零凭据 + 全 AZ 去重缓存）

1. 客户端向 `mabox-duck-server` 提交 SQL（携带租户鉴权凭证与 `lake_id`，可选 `branch` / `snapshot_version`）。
2. `DuckSessionFsm` 验证租户所有权（`INV-SEC8`）；若对应租户沙箱处于 `Paused` / `Stopped`，触发**单飞合并唤醒（Single-Flight Coalesced Wake）**，并发到达的同租户查询复用同一次唤醒，拒绝重复拉起多实例。
3. 沙箱内 DuckDB 首先向 `#90` HA PG 的 DuckLake Catalog 拉取目标快照的文件清单与列级 Min/Max 统计完成分区与文件裁剪（Metadata Pruning），同时直接读取 PG 中内联的最近小批量行。
4. 对需要扫描的 Parquet 文件，DuckDB 直接以标准 POSIX `open`/`pread` 访问宿主机挂载的 `/mnt/lake/...`（`mabox-vfs` `MountKind::ObjectStore`）：
   - 命中宿主机 NVMe 块缓存 → Linux 6.9+ 经 `FUSE_PASSTHROUGH`（`#101`）零拷贝直读本地缓存 fd；
   - 宿主机未命中 → 经 `#85` AZ Peer CAS 拉取同 AZ 兄弟节点缓存；
   - 全 AZ 未命中 → 宿主机 `mabox-vfs` 使用宿主机侧 `credential_ref` 向 OSS/S3/R2 发起对齐 Range GET（受 [ADR-021](../adr/ADR-021-oss-bdp-adaptive-pack-and-generational-gc.md) BDP 顺序预读加速），并写入共享 NVMe 缓存池。
5. 沙箱内大表 Join/Sort 的临时溢出写入 `/tmp/duckdb`（本地 `mabox-ublk` / NVMe `ext4`），与 `/mnt/lake` 彻底解耦。

### 4.2 写路径与 Parquet-Before-Catalog-Commit 耐久不变量（`INV-S19`）

DuckLake 将数据文件与事务目录解耦，最致命的分布式一致性事故是 **“Catalog 已提交指向某 Parquet 路径，但该 Parquet 尚未持久化到远程对象存储”**（导致其他节点或故障恢复后读取报 `ENOENT`）。`mabox duck` 通过宿主机硬件级强约束在结构上彻底消灭这一隐患：

1. **小写入内联（零碎片）**：默认启用 DuckLake Data Inlining（例如 `DATA_INLINING_ROW_LIMIT = 1000`），高频小 `INSERT`/`UPDATE`/`DELETE` 直接在 `#90` HA PG 单事务内完成，不向 OSS 产生碎文件。
2. **大写入 WORM 写屏障（`VfsSyncMode::WriteThrough`）**：
   - 可写计算沙箱的 `/mnt/lake` 挂载点强制生成如下安全配置：
     ```json
     {
       "kind": "object_store",
       "mount_path": "/mnt/lake",
       "object_store": {
         "endpoint": "<tenant_oss_endpoint>",
         "bucket": "<tenant_bucket>",
         "prefix": "lake/<tenant>/<lake_id>/",
         "credential_ref": "<vault_ref>",
         "sync_mode": "write_through",
         "permissions": {
           "allow_create": true,
           "allow_overwrite": false,
           "allow_delete": false,
           "max_append_bytes": 0
         }
       }
     }
     ```
   - DuckLake 写入器总是生成全局唯一 UUID 文件名的新 Parquet 文件（纯顺序流式写）。
   - `mabox-vfs` 在 `WriteThrough` 模式下流式分片上传至 OSS/R2，并在 `close()` / `fsync()` 返回前**同步等待远程 OSS 耐久 ACK**（失败即返回 `-EIO`）。
   - 仅当所有新 Parquet 文件均已获得远程耐久 ACK（`ParquetDurable`）且当前会话租约/屏障代际（`fence_epoch`）未过期时，才允许向 DuckLake PostgreSQL Catalog 提交事务（`CatalogCommitted`）。
   - 若写入期间会话失联、超时、或 OSS 写失败，PG 事务不提交；残留的未引用孤儿 Parquet 文件由受信任的后台 Compactor/GC 角色在超过宽限期（`gc_grace`，对齐 [ADR-021](../adr/ADR-021-oss-bdp-adaptive-pack-and-generational-gc.md) `INV-S18`）后安全清理。
3. **只读分析沙箱默认零写权限**：只读会话或共享只读分析池将 `allow_create = false`，宿主机 VFS 层直接对任何写系统调用返回 `-EROFS`。

### 4.3 零信任沙箱加固与安全 Python/Polars UDF

- **沙箱内零云凭据**：S3/OSS AK/SK 永远留在宿主机 `mabox-vfs`；DuckDB 沙箱无需 `httpfs` 凭据。
- **最小权限 Catalog 凭据**：每个租户分配独立 PostgreSQL database/schema 与最小权限角色，通过 `#87` 私有内网访问；跨租户表与前缀在控制面、VFS 前缀、PG Role 三层同时阻断。
- **默认拒绝公网出站**：计算沙箱默认 `allow_hosts = []`（Fail-Closed），杜绝恶意 SQL 或 Python UDF 通过 `curl` / `httpfs` 外带分析数据。
- **DuckDB 引擎自锁初始化**：沙箱启动模板在附加 DuckLake 并设置 `memory_limit`、`threads`、`temp_directory = '/tmp/duckdb'`、`allowed_directories = ['/mnt/lake', '/tmp/duckdb']` 后，执行 `SET lock_configuration = true`，禁止用户查询在运行期篡改目录白名单、内存上限或开启未授权外部访问。
- **OOM 隔离与 `#94` `zram`**：每个租户沙箱受硬 `cgroup v2` 内存上限约束，配 per-cgroup `zram` 压缩缓冲且严禁跨租户 KSM（`INV-SEC1`）；单个查询或 Python UDF 内存爆仓仅终止该租户当前查询并触发受控恢复，零邻居波及。

### 4.4 O(1) 秒级分析数据分支（`mabox duck branch`）

将 `#90` HA PostgreSQL CoW Fork 与 DuckLake 不可变 Parquet 文件结合，天然获得比传统数仓和 LakeFS 更轻量的零拷贝数据分支：

- **Fork 动作**：对主湖的 DuckLake PostgreSQL Catalog 执行一次 `#90` CoW Fork（秒级克隆元数据快照），新分支沙箱以只读权限共享主湖已有全部 Parquet 文件，新写入落在分支隔离前缀（`lake/<tenant>/<lake_id>/branches/<branch_id>/`）。
- **零数据拷贝**：10 TB 主湖创建测试/Agent 探索分支仅消耗数 MB 元数据增量；实验结束直接销毁分支 Catalog 与分支前缀，主湖零污染。
- **与 `mabox git` 联动**：AI Agent 在 `mabox git` 开代码分支验证 ETL / dbt / SQL 变更时，可同步开一个同名 `mabox duck branch`，跑完端到端回归测试后原子销毁或合并。

---

## 5. 与 `#116` Serverless LanceDB 的共享湖边界

`#116`（Serverless LanceDB）是本引擎在 AI 多模态检索侧的孪生项目。两者遵循**“共享存储底座与进程内 Arrow 零拷贝，严格解耦元数据格式”**的清晰边界：

- **同一对象存储桶前缀隔离**：
  - `lake/<tenant>/<lake_id>/ducklake/...`：DuckLake 不可变 Parquet / Delete 文件；
  - `lake/<tenant>/<lake_id>/lance/...`：Lance 不可变列存 Fragment、IVF-PQ/HNSW 向量索引与清单。
- **同一宿主机 NVMe 缓存池与 `#85` AZ Peer CAS**：两端均经 `mabox-vfs` 访问，统一受 `SharedNvmeCacheBudget`（`INV-S3`）管控，零重复缓存与零独立向量集群运维。
- **进程内 Apache Arrow 零拷贝协作**：当需要“向量召回 + SQL 结构化聚合 + Python 重排”时，同一隔离沙箱内的 DuckDB 与 LanceDB 直接通过 Arrow C Data Interface 零拷贝交换 `RecordBatch`，零网络序列化开销。

---

## 6. 极简零配置 API、`.mabox/duck.toml` 与 CLI 表面

严格遵守 [AGENTS.md](../../AGENTS.md) §2（零配置默认、拒绝冗余营销档位如 `Fast/Balanced/Safe`、只暴露不可约前沿参数）：

### 6.1 零配置声明文件（`.mabox/duck.toml`，全项可选覆盖）

```toml
# 最小有效配置仅需 lake 名称 + 对象存储 bucket/endpoint（本地开发甚至可省略 endpoint 自动走本地目录）
[lake]
name = "analytics"
endpoint = "https://oss-cn-hangzhou.aliyuncs.com"
bucket = "my-data-lake"
# prefix = "lake/analytics/"      # 可选，默认自动按 tenant + lake 隔离
# credential_ref = "vault://oss"  # 可选，空则按公开只读桶处理

[catalog]
# 留空默认自动对接本地 SQLite/DuckLake（开发）或集群 #90 HA PG（生产）
# mode = "postgres"               # "embedded" | "postgres"
# postgres_mesh_host = "ducklake-pg.internal"
data_inlining_row_limit = 1000

[compute]
# 直接暴露正交前沿物理参数，不提供不透明的营销档位
isolation_class = "container"     # container (L1) | gvisor (L2) | micro_vm (L3)
vcpu = 4
memory_mib = 4096
idle_pause_ms = 60000
allow_udf_python = false          # Fail-Closed：需显式开启 Python/Polars UDF
```

### 6.2 HTTP API（`mabox-duck-server`，默认监听 `127.0.0.1:8092`）

| 方法与路径 | 用途 |
| :--- | :--- |
| `GET /healthz` | 健康检查、执行后端模式与统计摘要 |
| `GET /v1/lakes` | 列出当前租户的全部 Lake（严格按调用方租户过滤，`INV-SEC8`） |
| `POST /v1/lakes` | 注册/初始化 Lake（自动生成 WORM `MountSpec` 与 DuckLake Catalog 绑定） |
| `GET /v1/lakes/{lake_id}` | 查看 Lake 规格、分支列表、当前计算沙箱会话状态与指标 |
| `POST /v1/lakes/{lake_id}/query` | 执行 SQL 查询（自动单飞唤醒 → 执行 → 返回列式 JSON 结果 + 写屏障提交回执） |
| `POST /v1/lakes/{lake_id}/branches` | 创建 O(1) 逻辑数据分支（支持指定父快照版本号 `from_snapshot`） |
| `GET /v1/lakes/{lake_id}/branches` | 列出该 Lake 的全部分支与当前快照号 |
| `POST /v1/lakes/{lake_id}/sessions/pause` | 显式将空闲会话休眠至 `Paused`（释放 100% 算力与内存；活跃写事务拒绝休眠） |
| `GET /v1/lakes/{lake_id}/mount-spec` | 导出可直接下发给 `mabox-control` 的标准零凭据 WORM `MountSpec` 与 DuckDB 初始化 SQL |

### 6.3 CLI（`mabox duck`）

遵循 `mabox git`（[git_cli.rs](../../crates/mabox-cli/src/git_cli.rs)）的薄代理模式，通过 `MABOX_DUCK_ENDPOINT`（默认 `http://127.0.0.1:8092`）与 `mabox-duck-server` 通信：

```bash
mabox duck status
mabox duck lake create analytics --bucket my-lake --endpoint https://s3.us-east-1.amazonaws.com
mabox duck lake ls
mabox duck query analytics "SELECT region, sum(amount) FROM sales GROUP BY 1"
mabox duck branch create analytics exp-pricing
mabox duck branch ls analytics
mabox duck pause analytics
```

---

## 7. 形式化验证与 FVDD 不变量契约（ILVM 100% 变异击杀）

核心有状态协议（租户会话单飞唤醒、空闲休眠/连接驻留、WORM Parquet 写屏障先于 Catalog 提交、租约过期防脑裂与跨租户隔离）先在 **ILVM** 中建模并达到 **100% 变异击杀率（零 `u64_bound_clipped` 空真）**，再落地纯 Sans-I/O Rust 状态机（`crates/mabox-duck/src/fsm.rs`），并登记至 [formal/invariants.md](../../formal/invariants.md)：

- **`INV-S19`（DuckDB 会话单飞唤醒、WORM 写屏障先于 Catalog 提交与租约围栏安全性）**：
  1. **Parquet 先于目录提交（零悬空引用）**：任何非内联写事务的 DuckLake Catalog 快照版本号绝不能在对应新 Parquet 文件通过 `mabox-vfs` `WriteThrough` 获得远程耐久 ACK 之前推进；
  2. **活跃写事务防休眠（零半途截断）**：只要存在进行中的写事务或未完成查询（`active_queries > 0` 或 `tx_phase != Idle`），会话绝不能进入 `Paused`；
  3. **单飞唤醒与代际围栏（零重复拉起与陈旧提交）**：处于 `Paused` 态收到并发查询时至多发起 1 次唤醒；每次唤醒严格单调递增 `session_epoch`，任何携带过期 `epoch` 的写提交或休眠指令必须被 Fail-Closed 拒绝；
  4. **写屏障只增不覆不删**：计算沙箱挂载配置严格满足 `allow_overwrite == false && allow_delete == false`。
- **`INV-L6`（公平调度下的唤醒与休眠收敛活性）**：在公平唤醒回调下，任何 `Waking` 会话必收敛到 `Running`（或失败回落 `Paused` 且零泄漏等待者）；任何空闲会话在超时后必可收敛至 `Paused`（释放全部计算槽位）。
- **`INV-SEC8`（多租户湖仓非干扰与零凭据边界）**：非管理员租户 `t1` 绝不能查询、写入、分叉或休眠 `t2 != t1` 的 Lake 或会话；生成的沙箱挂载与初始化 SQL 绝不包含明文 OSS/S3 密钥，且默认启用 `allow_hosts = []` 与 `lock_configuration = true`。

---

## 8. 反模式清单（Pareto Frontier 禁区）

1. **严禁在 `MountKind::ObjectStore` 上模拟随机写或存放 DuckDB `.duckdb` 单文件数据库**：DuckDB 局部溢出与本地临时库必须走本地 `mabox-ublk` 根盘；对象存储挂载仅承载不可变 Parquet/Delete 文件流式写入。
2. **严禁在沙箱内注入 S3/OSS 明文密钥走 `httpfs` 绕开宿主机缓存**：绕开 `mabox-vfs` 会同时丧失零凭据边界、`#101` `FUSE_PASSTHROUGH` 与 `#85` 全 AZ Peer CAS 去重缓存。
3. **严禁把物理删文件权限（`allow_delete = true`）下放给用户查询/UDF 沙箱**：即使开启 Python/Polars UDF，也绝不能让用户沙箱具备删除湖仓底层 Parquet 的能力。
4. **严禁为 DuckDB 在 `mabox-core` / `mabox-control` 新增专用数据库表或核心逻辑**：一切湖仓状态留在独立上层 `mabox-duck`。
5. **严禁在 Phase 1 过早引入 C++ FFI 静态链接破坏跨平台 `--locked` 构建**：Rust 控制/网关层通过标准子进程协议或 `mabox` 公开 `POST /v1/exec` 驱动沙箱/本地 DuckDB（零 C++ 编译负担、100% 保持 Linux/macOS/Windows 极速交叉编译与 `unsafe_code = "forbid"`）。

---

## 9. 分阶段实施路线（Milestone & Issues）

| 阶段 | 目标与核心交付物 | 验证标准 |
| :--- | :--- | :--- |
| **Phase 1 — Core MVP & Formal Verification**（本 PR 交付） | 1. [RFC-0005](0005-mabox-duck-serverless-olap.md) 定型；<br/>2. `formal/ilvm/duck_session_and_commit_barrier.ilvm`（ILVM 100% 变异击杀）+ `crates/mabox-duck/src/fsm.rs` 纯 Sans-I/O 状态机（BFS 穷举 + 轨迹校验）；<br/>3. `crates/mabox-duck`（`mabox-duck-server` HTTP SQL/Lake/Branch/Session API、零凭据 WORM `MountSpec` 与 DuckLake init SQL 生成器、对齐真实 `mabox-control` 的 `HttpMaboxControlClient`、SQLite 状态存储、可插拔 DuckDB 执行适配器）；<br/>4. `crates/mabox-cli` 新增 `mabox duck` 薄代理子命令；<br/>5. `deploy/mabox-duck/` Golden Template 烘焙清单与部署说明。 | `ilvm check` + `ilvm check --mutate` 100% kill score；`cargo fmt` / `check_fvdd.py` / `fvdd_pr_radar.py` / `check_docs.py` / `clippy --all-targets --all-features --locked -D warnings` / `mabox-duck` 单元+集成+多租户对抗测试全绿。 |
| **Phase 2 — DuckLake `#90` HA PG Catalog、PG Wire / Flight SQL 与 `#95` 连接驻留** | 1. 对接真实 `#90` HA PostgreSQL 作为生产 DuckLake Catalog（含 `#87` 私网直连与 `#90` CoW Fork 驱动 `mabox duck branch`）；<br/>2. 暴露 PG v3 Wire 协议与 Arrow Flight SQL 入口，接入 `#95` `mabox-edge-proxy` `ConnectionParkingMode::Postgres` 实现 BI/`psql` 不断线 Scale-to-Zero；<br/>3. 预烘焙 DuckDB + DuckLake + Python/Polars Golden Snapshot（含 `#92` 工作集预热）与后台宽限期 Orphan Parquet Compactor/GC；<br/>4. 真机 Linux Xeon + 同区 R2/GCS OFF vs ON 消融基准（对比冷直连 S3 vs `mabox-vfs` + `#101` `FUSE_PASSTHROUGH` + `#85` AZ Peer CAS）。 | 真机 Linux + PG + 同区 R2/GCS 端到端测试与 OFF vs ON 消融报告（零伪验证）。 |
| **Phase 3 — 生产加固、可选混合执行与 `#116` LanceDB 共享湖仓** | 1. 生产级多副本无状态 `mabox-duck-server`（PG 状态存储）+ RBAC/Token 鉴权与查询配额审计；<br/>2. 可选 MotherDuck 风格混合执行（Local DuckDB CLI 挂载远端 `mabox` Lake，重扫描下推云端沙箱 + 本地小表 Arrow IPC 联查，按真实负载触发）；<br/>3. 与 `#116` Serverless LanceDB 打通统一 Lake 前缀与进程内 Arrow 零拷贝混合查询模板。 | 多租户安全红队测试、跨故障恢复演练及真实混合分析/向量检索端到端基准。 |
