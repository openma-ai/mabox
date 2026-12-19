# RFC-0006: `mabox-oss` — 逻辑解耦、物理可合可分的云-裸金属弹性对象存储引擎

- **状态**：Draft（架构沉淀与开源路线设计）
- **定位**：基于 `mabox` 既有存储与共识原语演进的统一冷热一体对象存储内核（`Apache-2.0`，纯 Rust `#![forbid(unsafe_code)]`）——对内通过原生零拷贝接口 / Rust `ObjectStore` trait 服务 `mabox` 全栈，对外通过薄多租户 S3 网关服务 AI 沙箱、数据工程与私有化集群
- **日期**：2026-12-09
- **关联文档**：
  - [AGENTS.md](../../AGENTS.md)（Pareto Frontier、零配置默认、Kubernetes 级克制 API 与安全默认拒绝）
  - [ADR-018](../adr/ADR-018-fvdd-sans-io-core-and-verification-matrix.md)（FVDD 纯 Sans-I/O 状态机与 6-Slot 验证矩阵）
  - [ADR-019](../adr/ADR-019-memory-layer-compaction-pareto-frontier.md)（Pareto 前沿形式化推导范式）
  - [ADR-021](../adr/ADR-021-oss-bdp-adaptive-pack-and-generational-gc.md)（BDP 自适应合并读、零拷贝分代 Pack、跨包去重与 Range-Only 活数据压缩）
  - [ADR-022](../adr/ADR-022-fixed-shard-nvme-quorum-wal.md)（Fixed-Shard `openraft` 2-of-3 NVMe Quorum WAL 与线性一致 `ReadIndex`）
  - [ADR-023](../adr/ADR-023-tier2-immutable-striped-writeback.md)（Tier-2 不可变条带 Write-Back 环、`R=2` 链式快写与归档后副本裁剪）
  - [RFC-0005](0005-mabox-duck-serverless-olap.md)（Serverless DuckDB + DuckLake 湖仓引擎）
  - [formal/invariants.md](../../formal/invariants.md)（形式化不变量总账）

---

## 1. 核心命题：不是“又一个 MinIO 克隆”，也不是“S3 套 S3”

通用对象存储面临一个长期未解的二元撕裂：

- **公有云 OSS（AWS S3 / GCS / Cloudflare R2）**：拥有极强的 11 个 9 持久性与零硬件运维，但在 AI 沙箱、高频小文件、高并发读扇出、数据集多版本场景下存在四重硬伤——高 TTFB（`30–200 ms`）、昂贵的 Class A/B 请求费、无跨对象去重与零拷贝克隆、以及难以摆脱的云账单锁定；
- **自建开源 OSS（Ceph RGW / MinIO / RustFS）**：虽然掌控物理盘，但要么架构极重（Ceph）、要么写入同步直做纠删码导致尾延迟与小文件列举受限且受 AGPL-3.0 商业许可困扰（MinIO），并且**全部是静态重资产集群**——存不满时空置率血亏、业务萎缩时无法弹性缩回云端归零。

`mabox-oss` 的核心架构命题可以用十个字概括：**“存算一体，但是架构解耦”——即逻辑彻底解耦，物理可合可分**：

1. **小规模 / 早期阶段（物理超融合 + Cloud-Backed）**：复用现有 `mabox` 算力/热节点的闲置本地 NVMe（或只需冷数据 `1%–5%` 容量的小热盘），以云 S3/R2/GCS 作为 11 个 9 兜底的哑巴冷盘（`ColdSink`），通过**格式重写（小文件 Pack 合并 + 租户内 CAS 去重压缩 + 分代下沉超低价冷层）+ 权威元数据 + 极致 NVMe 热缓存**，在不扛物理坏盘风险的前提下实现 **10×–50× 延迟降低、50%–85% 净账单压缩、1 ms Zero-Copy Bucket Fork**；
2. **放量阶段（物理机冷池基荷 + 云端调峰）**：当冷数据跨过盈亏线（如 `> 40 TB`），上层业务、元数据与热写路径**一行逻辑不改**，只把底层 `ColdSink` 平滑接入自有大容量存储物理机跑**后台不可变 `RS(k+m)` 冷归档 EC 池**，吃满 `$2–$4 / TB / 月` 硬件地板价，同时继续用 R2/S3 扛突发波峰；
3. **低谷阶段（宏观 Scale-to-Zero 回灌云端）**：当活数据跌破阈值（如 `< 15 TB`），自动将物理机池中残留的不可变 Pack 免费上传（云 OSS `$0` Ingress）回 R2/S3 并退租全部冷盘物理机，消除空置税。

---

## 2. 总体架构：内核与协议壳严格分层

为避免对内调用产生无意义的 S3 HTTP/XML/SigV4 序列化内耗，系统将**统一存储内核**与**对外 S3 兼容网关**彻底解耦：

```text
mabox 内部组件 (沙箱 / Checkpoint / WAL / SlateDB) ──► [原生二进制接口 / Rust ObjectStore trait] ──┐
                                                                                                      ├──► mabox-oss 内核
外部客户 / 沙箱内 boto3 / DuckDB / PyTorch / CLI   ──► [薄 Multi-Tenant S3 HTTP 网关 (SigV4)]      ──┘
                                                                                                            │
        ┌───────────────────────────────────────────────────────────────────────────────────────────────────┘
        ▼
  ┌─────────────────────────────────────────────────────────────────────────────────────────┐
  │ 1. 权威元数据面 (ObjectCatalog)：Fixed-Shard openraft + 本地 fjall 有序 LSM              │
  │    • bucket/key -> ObjectMeta(etag, size, chunk/pack pointers, version, ttl_cohort)      │
  │    • 线性一致 If-None-Match / If-Match CAS · 零拷贝 CompleteMultipart / CopyObject / Fork │
  │    • 高速字典序 ListObjectsV2 (0 次云端 LIST 费) · 活跃集 + Grace Window 安全 GC           │
  ├─────────────────────────────────────────────────────────────────────────────────────────┤
  │ 2. 热数据面与格式重写引擎 (Hot Ring + Pack Rewriter)：                                    │
  │    • 小对象 (< 4 MiB) ──► CoalescedPackSink (分代 TTL + 租户内 SHA-256 去重 + Zstd)      │
  │    • 大对象 (>= 4 MiB) ──► Tier2WriteBackStore (R=2 链式快写 + 1->50 热点扇出缓存)        │
  │    • 不可压缩大冷流 ──► 首块熵检测自动 Passthrough 旁路透传 (读支持 307 Presigned 直连)    │
  ├─────────────────────────────────────────────────────────────────────────────────────────┤
  │ 3. 极简三原语冷底座 (Pluggable ColdSink — 严格只存不可变大 Pack/Chunk)：                  │
  │    put_immutable_pack(digest, cohort, stream) | get_pack_range(digest, range) | delete() │
  └───────────────────────────────────────────┬─────────────────────────────────────────────┘
                                              ▼
               ┌──────────────────────────────┼──────────────────────────────┐
               ▼                              ▼                              ▼
      CloudOssColdSink               NativeReplicaColdSink            NativeEcColdSink
    (R2 / S3 / GCS / IA)             (私有化中小集群 3 副本)       (大盘物理机后台 RS(k+m) EC 池)
   起步兜底 · 调峰 · 低谷缩回          零外部依赖单集群自举            >40TB 基荷地板价 ($2-$4/TB)
```

### 2.1 现有 `mabox` 底座复用矩阵（已完成 ~70%）

| `mabox-oss` 模块 | 复用的现有仓库组件 | 增量工作 |
| :--- | :--- | :--- |
| **无环强一致共识** | [crates/mabox-wal/src/lib.rs](../../crates/mabox-wal/src/lib.rs)（`openraft` 0.10.2 Fixed-Shard + `SegmentWalLogStore` + `ReadIndex`） | 用本地 `fjall` 快照截断 Raft 日志（移除对外部 OSS 归档的启动依赖） |
| **有序元数据引擎** | [crates/mabox-control/src/lsm_store.rs](../../crates/mabox-control/src/lsm_store.rs)（`fjall` v3 + `papaya` 无锁索引） | 封装 `ObjectCatalog` 键空间（Bucket/Key/Version/Multipart/Refcount） |
| **热写与高并发读环** | [crates/mabox-storage/src/writeback.rs](../../crates/mabox-storage/src/writeback.rs)、[crates/mabox-node/src/peer_server.rs](../../crates/mabox-node/src/peer_server.rs)（`R=2/3` 链式快写 + HRW + `206 Range`） | 接入自动熵检测分流与统一 `ColdSink` trait |
| **小文件打包与压缩 GC** | [crates/mabox-storage/src/pack.rs](../../crates/mabox-storage/src/pack.rs)（零拷贝分代 Pack + 租户内去重 + Range-Only Compaction `ρ* = 0.35`） | 绑定 `ObjectCatalog` 权威活跃集与 S3 对象生命周期 |
| **无数据库集群发现** | [crates/mabox-storage/src/discovery.rs](../../crates/mabox-storage/src/discovery.rs)（`Static` / `DNS` / `Poll`） | 结合 `openraft` 元数据升级为带版本号的 `PlacementEpoch` |
| **对外 S3 兼容协议** | 仅客户端存在（[crates/mabox-vfs/src/s3_backend.rs](../../crates/mabox-vfs/src/s3_backend.rs)） | **新增**薄 S3 HTTP 服务端网关（SigV4、Presigned URL、标准 XML/ETag） |

### 2.2 三种物理部署形态（同一二进制，按规模自由拼合）

受益于“逻辑解耦、物理可合可分”的设计，同一个 `mabox-oss` 引擎可以零修改跑在三种形态下：

1. **Pod Sidecar / Node DaemonSet（最低门槛、开源最强推广切口）**：
   - 直接贴在业务 Pod 或 K8s/GPU 算力节点旁（`http://127.0.0.1:9000` 或 Unix Socket），业务代码只需改一行 `AWS_ENDPOINT_URL` 即可零改造接入；
   - 直接复用算力/GPU 节点闲置本地 NVMe（边际硬件成本 $\approx \$0$），节点间通过既有 `DnsClusterDiscovery`（K8s Headless Service）自动组成同 AZ 热缓存与 Peer 拉取环，消除中心网关单点瓶颈；
   - **零凭据隔离**：只有 Sidecar/DaemonSet 持有上游 S3/R2 凭据，应用容器与沙箱零 AK/SK 暴露（延续 [ADR-015](../adr/ADR-015-host-managed-vfs.md) 安全边界）。
2. **超融合集群（Hyperconverged，3 节点起步）**：
   - 与 `mabox-node` / `mabox-wal` 共驻同一组 3 台物理机或云主机，同时承接沙箱计算、本地 WAL、热缓存与对象目录，实现零外部中间件的单集群自举。
3. **独立分层集群（Dedicated Tier-2 + Cold EC Pool）**：
   - 大规模对外商用或 PB 级私有化时，将 S3 网关、Tier-2 `CacheOnly` NVMe 热池与大盘物理机 `RS(k+m)` 冷池独立拆分，各层按 QPS / 热点容量 / 冷容量独立扩缩。

---

## 3. 五条不可妥协的架构红线

### 红线 1：严格无环自举（Bootstrap Acyclicity）
- **绝对禁止**使用依赖外部 OSS 的 [crates/mabox-dcs/src/lib.rs](../../crates/mabox-dcs/src/lib.rs)（`SlateDB on OSS`）或开启了 `ShardOssArchiver` 的 `mabox-wal` 作为 `mabox-oss` 元数据后端，否则形成 `OSS -> DCS -> OSS` 启动死锁。
- `mabox-oss` 的元数据 Raft 组只依赖本地 NVMe 持久化 `fjall` 快照与节点间网络；上层 `mabox-dcs`、`mabox-wal` 归档、`mabox-control`、`mabox-duck` 全部作为消费方运行在 `mabox-oss` 之上。

### 红线 2：`ColdSink` 极简三原语（零云锁定、零返工演进）
`ColdSink` 永远只暴露针对**不可变大块（4–64 MiB）**的 3 个哑巴原语：
1. `put_immutable_pack(pack_digest, cohort, stream)`（一次性写满，永不原地修改）；
2. `get_pack_range(pack_digest, range)`（按范围读回并经 `SHA-256` 校验）；
3. `delete_packs(digests)`（批量整包删除）。

严禁上层耦合云厂商专有语义（如 S3 Object Versioning 语义、S3 Event Notification、云端 `ListObjects` 当目录），确保底层从云 OSS 切换为自有物理机 EC 池时上层零改动。

### 红线 3：数据不可变 + 指针可变（完美覆盖 S3 可变原语）
S3 协议本身不支持原地字节修改，所有可变操作（覆盖写、删除、改元数据、追加写）均通过 **Copy-on-Write 不可变落块 + `openraft/fjall` 原子切指针**实现：
- **覆盖写 & 并发 CAS**：新版本写入新不可变块，元数据原子切换指针（原生满足 `If-None-Match` / `If-Match` 强一致、零并发写撕裂、且增量覆盖自动复用未改动块的 `SHA-256`）；
- **零拷贝原语**：`CompleteMultipartUpload`（仅记录 Part Chunk 指针列表，不重拼字节）、`CopyObject` / `Bucket Fork`（增加引用计数指针，1 ms 完成）、`Versioning`（保留历史版本指针）、`AppendObject`（校验 `position` 后尾部挂新 Chunk）；
- **死字节回收**：热缓冲内高频覆盖直接就地合并（不落冷盘）；已封包死字节由 [ADR-021](../adr/ADR-021-oss-bdp-adaptive-pack-and-generational-gc.md) 的分代过期与 Range-Only Compaction（重写放大 $\le 0.54\times$）回收；
- **客户端 ETag 兼容**：内部校验与去重使用 `SHA-256`，流式吸入时顺手并行计算 MD5（Multipart 计算 `md5(part_md5s)-N`）以 100% 兼容 `aws-cli`、`boto3`、`rclone`、`DuckDB`。

### 红线 4：多租户安全隔离（严禁跨租户去重）
- 对外多租户服务时，**绝对禁止跨租户全局去重**（防范 Deduplication Side-Channel 探测攻击）。
- 强制沿用 [crates/mabox-storage/src/pack.rs](../../crates/mabox-storage/src/pack.rs) 的租户隔离键 `(tenant_id, ttl_cohort, item_sha256)`，不同租户不混装同一 Pack（并支持每租户独立 DEK 加密）；同一租户内的沙箱 Fork、数据集多版本依然享受 100% 去重红利。

### 红线 5：大小对象与不可压缩流自动分流（消除最坏情况负优化）
- **小对象（`< 4 MiB`）**：进 `CoalescedPackSink`（合并打包 + 租户内去重 + Zstd 压缩）；
- **大对象（`>= 4 MiB` / Multipart）**：按 4–16 MiB 分块流式写入；首块熵采样检测为已压缩/加密数据时自动 **bypass 压缩**；冷大对象直接旁路透传 `ColdSink` 不冲刷热 NVMe 环（读路径支持 `307 Presigned Redirect` 零网关流量转发），使最坏负载的额外开销趋近 `0%`。

---

## 4. 鉴权与权限模型（两段式解耦 + 默认拒绝）

无论以 Sidecar、DaemonSet 还是独立网关运行，均严格执行**两段式凭据隔离**：上游云桶真实凭据（IAM Role / IRSA / R2 AK+SK）或物理机池内部 mTLS 证书**只留在 `mabox-oss` 进程内**，业务容器与沙箱永远 `0` 暴露上游云密钥。

```text
[业务应用 / 沙箱] ──(Hop 1: 虚拟短命 STS / 租户 SigV4)──► [mabox-oss Sidecar / 网关] ──(Hop 2: 上游云 IAM / 集群 mTLS)──► [ColdSink]
```

### 4.1 三种部署形态的 Hop 1 身份认证（严格 Fail-Closed）

1. **单 Pod Sidecar / 单沙箱专属通道（1 对 1）**：
   - 控制面在启动 Pod/沙箱时自动注入**仅对本机 Sidecar 有效的虚拟短命 STS 凭据**（`AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` + `AWS_SESSION_TOKEN`，15 分钟自动轮换；或暴露标准 `AWS_WEB_IDENTITY_TOKEN_FILE` / 本机 IMDS 供 SDK 自动续期）；
   - 即使容器被攻破并泄露环境变量，凭据离开本机、越出授权 Prefix 或超过 TTL 立即作废，无法触达真实云桶。
2. **多租户共享宿主机 DaemonSet（1 对 N — 禁止裸共享 `127.0.0.1`）**：
   - **内核级通道绑定**：为每个 Pod/沙箱挂载专属 Unix Socket（`SO_PEERCRED`）或专属 `vsock` CID / 独立虚拟网卡 IP，DaemonSet 在内核层直接确定调用方 `(tenant_id, sandbox_id)`，杜绝跨租户冒充；
   - **协议层双校验**：校验 `内核通道归属租户 == SigV4 凭据归属租户`；标准 K8s 接入支持用 **ServiceAccount JWT 走原生 `AssumeRoleWithWebIdentity` 换取短命 S3 STS 凭据**，业务 SDK 零代码改动。
3. **对外公网 / 跨集群多租户服务**：
   - 支持租户级长期 AK/SK（Secret 加密存 `openraft/fjall`，constant-time 验签）、标准 STS（`AssumeRole` / `AssumeRoleWithWebIdentity` 对接 OIDC / Control Plane JWT）与带过期时间的 **Presigned URL**；
   - 对外强制 TLS 1.3，节点间热环与 Raft RPC 复用 [crates/mabox-node/src/peer_server.rs](../../crates/mabox-node/src/peer_server.rs) 的 mTLS / 集群 Bearer Token。

### 4.2 极简正交权限模型（Authorization）与零额外哈希开销

- **内核级硬租户边界**：每条凭据死绑唯一 `tenant_id`，Bucket 命名空间、Pack 文件、去重索引 `(tenant_id, ttl_cohort, item_sha256)` 强制隔离，策略误配也不可能跨租户越权；
- **克制规则集合**：不复刻庞大 AWS IAM 条件语言，收口为 `(bucket, prefix, actions[], allow_overwrite)`，动作限定为 6 个原语（`Read`、`List`、`Write`、`Delete`、`Fork`、`Admin`），原生支持 `WORM` 只追加不覆盖（`allow_overwrite = false`，直接满足 [RFC-0005](0005-mabox-duck-serverless-olap.md) DuckLake 写屏障）；
- **默认拒绝与租户治理**：未显式授权一律 `403 AccessDenied`，按 `tenant_id` 强制容量配额、并发/带宽限流（`429 SlowDown`）与审计日志；
- **SigV4 零额外 CPU 损耗**：SigV4 的请求体 `x-amz-content-sha256` 校验与数据面 CAS `SHA-256` 合并为同一遍流式哈希计算；TLS/本机回环下的 `UNSIGNED-PAYLOAD` 仅需微秒级 Header HMAC 验签。

---

## 5. 三阶段演进与双向弹性（Cloud ↔ Bare-Metal）

### Phase 1（v1.0 开源主推）：Cloud-Backed 模式（0 ~ 40 TB）
- **架构**：复用现有 3 节点超融合（或独立 3 台仅配 `1%–5%` 容量热 NVMe 的轻量节点）+ `ColdSink = CloudS3 / R2 / GCS`（`Ephemeral/Session` 走标准层免费 Lifecycle 过期，`LongLived` 大 Pack 解锁 `$4–$12.5/TB` 低频/即时冷层）。
- **核心优势**：底层 11 个 9 持久性、坏盘修复与跨 AZ 容灾全由云 OSS 兜底，**零早期丢数口碑风险**，用户敢直接上生产白嫖低延迟、降本与 Zero-Copy Fork。

### Phase 2：热算力下云 + 云冷层调峰
- 将高频计算、Tier-2 NVMe 热环与 `mabox-wal` 迁至高性价比裸金属服务器（吃免费本地 NVMe IOPS 与内网带宽），冷归档继续借同区 R2（`$0` Egress）或云冷层。

### Phase 3：自有大盘物理机后台 `RS(k+m)` 冷归档 EC 池（> 40 TB）+ 低谷缩回云端
- **热写不变、冷归档转 RS**：热路径保持现有 `ADR-023` `R=2` NVMe 链式快写（零 EC 编码延迟），后台 Archiver 将已封包的 32–64 MiB 不可变 Pack 异步编码为 `RS(8+3)` / `RS(12+4)`（空间放大 `1.33×–1.375×`）分散写入大容量存储物理机（如 20TB+ 大盘存储机）跨机架落盘，Seal 确认后照旧裁剪多余热副本回 `1.0×` 热缓存；
- **必须补齐的物理层容错闭环**：版本化 `PlacementEpoch`（存于 `openraft` 元数据）、降级读（Degraded Read）、坏盘自动限速重建（Rebuild）、定期 `SHA-256` 静默坏块巡检（Bitrot Scrub）；
- **滞回双向弹性（Hysteresis Macro Scale-to-Zero）**：
  - 稳态冷数据超过高水位（如 `> 40 TB`）→ 自动扩入大盘存储物理机吃 `$2–$4/TB` 地板价，突发波峰溢出到 R2；
  - 业务萎缩、活数据跌破低水位（如 `< 15 TB`）→ `Cordon` 停写物理机池 → 将剩余 Pack 免费上传回 R2/S3（`$0` Ingress）并原子切元数据指针 → 元数据快照落桶后**退租全部冷盘物理机归零**。

---

## 6. 诚实经济账与 Non-Goals

### 6.1 净成本公式与盈亏平衡线

扣除自身热层/网关节点的固定机器与磁盘底薪 $C_{\text{nodes}}$ 后，月净成本为：

$$\text{月净成本} = \frac{V}{D \cdot C} \cdot p_{\text{cold}} + \frac{Q}{M} \cdot p_{\text{api}} + C_{\text{nodes}}$$

- $D \cdot C$：租户内去重 × 压缩倍率（AI 沙箱/代码/多版本数据集典型 `3×–10×`）；
- $M$：Pack 合并倍率（海量小文件典型 `100×–1000×`）；
- $p_{\text{cold}}$：大 Pack + 分代 TTL 解锁的低频/即时冷层单价（云上 `$4–$12.5/TB`，Phase 3 自有大盘物理机 EC 池 `$2–$4/TB`）；
- $C_{\text{nodes}}$：超融合复用现有算力节点闲置本地 NVMe 时 $\approx \$0$；独立 3 节点轻量热层部署约 `$250–$600/月`（热盘仅需冷数据容量的 `1%–5%`）。

**诚实盈亏声明（必须写入开源 README 首页）**：
- ✅ **黄金甜点区（净省 50%–90%）**：超融合复用已有集群节点；或独立部署承接 **AI 沙箱 / 海量小文件 / 多版本分支 / 高并发扇出热读**（月原云账单 `> $500` 或需要 S3 Express 级低延迟 + Zero-Copy Fork）；
- ❌ **明确不适用区**：月 S3 账单 `< $300` 且没有闲置本地盘时，不要独立租 3 台节点；纯“写一次、永不读、不可压缩、零重复”的大冷归档（如加密冷视频）会自动透传，不会比裸云冷存更便宜。

### 6.2 显式 Non-Goals
1. **不竞争通用企业冷备份市场**：不试图靠便宜冷盘去和 AWS Glacier / Backblaze B2 (`$6/TB`) 拼通用企业 10 年合规归档，前台定位始终聚焦 **AI 算力同机房热 S3、小文件、Zero-Copy Fork 与存算一体**；
2. **不复刻云厂商长尾非存储生态**：不实现完整 AWS IAM Policy 全量语法引擎（提供实用的 `Tenant / Bucket / Prefix` RBAC 与常用 Policy 子集）、不实现已弃用的 S3 Select（由 [RFC-0005](0005-mabox-duck-serverless-olap.md) `mabox-duck` 承接）、不实现图片/视频在线转码插件；
3. **v1.0 绝不提前宣称裸盘 EC 生产就绪**：v1.0 开源默认且主推 Cloud-Backed（S3/R2 兜底持久性），自有物理机 EC 池必须经过长周期真实机房断电/坏盘/Bitrot 混沌验证后方可摘掉实验标签。

---

## 7. 形式化验证门禁（ILVM / FVDD）与兼容性矩阵

延续 [ADR-018](../adr/ADR-018-fvdd-sans-io-core-and-verification-matrix.md) 与 [ADR-022](../adr/ADR-022-fixed-shard-nvme-quorum-wal.md) 的工程纪律，核心协议在写 I/O 壳之前必须先通过 `ILVM` 形式化验证（`100%` 变异杀死率、零 `u64_bound_clipped` 真空性、`--concurrency 2` 并发交错、Z3 SMT BMC、运行时 `ilvm trace check`）：

1. **`object_catalog.ilvm`（对象目录与条件写）**：
   - `If-None-Match: *` / `If-Match: <etag>` 在并发覆盖与重试（`Ambiguous` / `Cancel`）下严格线性一致；
   - `CompleteMultipartUpload` / `CopyObject` / `BucketFork` 的引用计数单调安全，绝不出现悬空 Chunk 指针或泄漏不可回收对象。
2. **`coldsink_evacuation.ilvm`（云 ↔ 物理机双向迁移与安全 GC）**：
   - `Cordon -> Evacuate -> PointerSwap -> DeleteOld` 任意时刻 `kill -9` 或并发读不丢数据、不返回 404；
   - Mark-Sweep GC 与并发上传/Fork/迁移在宽限期（Grace Window）与 Epoch Fence 下绝不误删活块。
3. **`ec_placement_heal.ilvm`（Phase 3 物理机 EC 池）**：
   - `PlacementEpoch` 演进、降级读与后台坏盘重构期间满足 `live_shards >= k` 持久性不变量。

### S3 兼容性与开源质量门禁
- CI 自动运行 **Ceph `s3-tests`**、`aws-cli`、`boto3`、`rclone`、`DuckDB`、`object_store`（`SlateDB`）兼容性测试矩阵并在 README 实时公示通过率；
- 所有性能与成本声明均附带可复现的真机 **OFF（直连云 S3/R2）vs ON（`mabox-oss`）** 消融脚本与数据报告。
