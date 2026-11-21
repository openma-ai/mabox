# ADR-001 云优先、可分支状态的强隔离 Sandbox 架构

- 状态：Accepted
- 日期：2026-11-21
- 负责人：mabox

## 背景

mabox 需要承载两类工作负载。

- 大规模短生命周期 agent rollout，需要低成本 checkpoint、批量 fork 和快速回收
- 长时间运行的 durable agent service，需要持久卷、稳定 endpoint、迁移、恢复和审计

系统需要部署在 Kubernetes 集群上，同时保持 Kubernetes 资源体系可替换。单机部署需要复用相同的 API、状态模型和强隔离边界。

已有方案分别在不同方向上成熟。BoxLite 和 Microsandbox 强调可嵌入的本地 microVM。E2B 强调 control plane 与 node data plane 分离。CubeSandbox 强调 XFS reflink、增量内存、eBPF 网络和 L7 egress。AgentENV 强调 OverlayBD、ublk、远程分层存储和 Firecracker snapshot。

## 决策

mabox 采用云优先的 control plane、节点级 data plane、强隔离 microVM 和可分支状态模型。

核心原则如下。

1. 每个真实 sandbox 都运行在 microVM 或等价的硬件隔离 runtime 中。
2. sandbox runtime 只提供通用原语，不理解 rollout 或 agent service 的业务语义。
3. rollout 和 agent service controller 通过原语组装更高层的工作流。
4. filesystem、memory、volume、network、vault 和 audit 都以 manifest 引用或独立 durable object 表达。
5. Kubernetes 只负责部署、节点发现和容量接入，不作为 sandbox 生命周期的事实来源。
6. 单机模式合并 control plane 与 node agent，但不降低隔离等级。
7. 所有 destructive lifecycle action 都必须经过 lease、generation 和最终状态校验。

## 总体架构

```text
                         Client / SDK / Agent
                                  │
                         API Gateway and Auth
                                  │
                    ┌─────────────┴─────────────┐
                    │                           │
              Rollout Controller          Service Controller
                    │                           │
                    └─────────────┬─────────────┘
                                  │
                    Global Control Plane
              placement · lifecycle · catalog · quota
                                  │
                 ┌────────────────┴────────────────┐
                 │                                 │
          PostgreSQL metadata                 Redis cache/locks
                 │                                 │
                 └────────────────┬────────────────┘
                                  │
                         OSS / S3 artifact store
                                  │
             ┌────────────────────┴────────────────────┐
             │                                         │
        Node Agent A                              Node Agent B
             │                                         │
        Firecracker / RustVMM                    Firecracker / RustVMM
        eBPF network                              eBPF network
        local cache                               local cache
        guest agent                               guest agent
```

Control plane 的请求只管理状态和调度。sandbox 的业务流量通过 node data plane、service gateway 和 egress proxy 处理。

## 原语边界

### Sandbox Runtime

```text
create
start
pause
resume
stop
checkpoint
restore
fork
exec
attach_volume
bind_route
```

### VolumeBackend

```text
prepare
snapshot
clone
commit
discard
```

第一阶段支持本地 XFS reflink。后续支持 OverlayBD/ublk、EROFS immutable base 和 OSS/S3 remote layer。

### MemoryBackend

```text
full_checkpoint
dirty_checkpoint
write_protected_checkpoint
restore
fork
```

Firecracker 标准 full snapshot 需要短暂暂停 vCPU 和设备。`userfaultfd` write-protect 和 KVM dirty ring 作为 live fork 和增量 checkpoint 的可选能力。

### NetworkBackend

```text
allocate_slot
apply_policy
bind_route
drain_connections
release_slot
```

内核 eBPF 或 nftables 负责网络边界和 policy floor。L7 proxy 负责 Host、SNI、method、path、credential injection 和审计。

### VaultBackend

secret 以 scoped lease 形式提供。真实值通过 proxy 或 guest agent 的受控通道使用，不写入 snapshot、rootfs 或长期环境变量。

## 工作负载控制器

### Rollout Controller

```text
template
  → local checkpoint
  → fork N children
  → run attempts
  → discard failures
  → promote winner
```

Rollout controller 负责 fork 数量、预算、超时、结果选择和 durable promotion。runtime 只提供 checkpoint、fork、resource budget 和 discard 原语。

### Service Controller

```text
service spec
  → sandbox generation
  → durable volumes
  → stable endpoint
  → checkpoint / handoff
  → restore on another node
```

Service controller 负责 desired replicas、endpoint、迁移、升级和业务级 checkpoint。sandbox runtime 负责 VM、volume、memory 和 network 状态。

## Agent Service 生命周期原语

### Lifecycle Lease

sandbox 内的 guest agent 可以查询自己的生命周期并申请续约。续约请求受 tenant policy、最大截止时间、资源预算和 generation 限制。

```text
inspect
acquire
renew
release
revoke
```

### Pause Guard

```text
prepare_pause
block_pause
allow_pause
cancel_pause
```

guest 可以声明当前存在不可中断任务。控制面仍然拥有最大保护时长和最终 pause 权限。

### Checkpoint Transaction

```text
begin_checkpoint
flush_application_state
flush_volumes
capture_vm_state
commit_manifest
abort_checkpoint
```

数据库、队列和 agent conversation state 需要通过应用级 checkpoint 或 WAL 先达到一致点。VM snapshot 单独承担运行态恢复。

### Drain and Handoff

```text
stop_admission
wait_active_requests
checkpoint
restore_on_target
switch_route
retire_source
```

service endpoint 使用逻辑 service identity。节点迁移后 sandbox IP 可以改变，外部访问地址保持稳定。

### Wake Ticket

paused service 收到请求时，gateway 为同一 sandbox 建立一个 resume flight。并发请求加入同一 flight，避免重复 restore。

### Branch / Promote / Discard

```text
branch(source, budget)
promote(child)
discard(child)
```

所有 fork 都默认使用 copy-on-write。只有被选中的 branch 才升级为 durable snapshot。

## Autopause 和 TTL

autopause 属于 controller policy。runtime 只执行 pause、checkpoint 和 resume。

```text
Running
  → IdleCandidate
  → RenewalWindow
  → GracePeriod
  → Checkpointing
  → Paused
```

idle 判断使用组合信号。

- active exec、PTY、WebSocket、SSE 和 guest session
- service lease 和 task lease
- guest agent activity
- 网络流量和后台任务
- memory dirty rate
- CPU、memory 和 IO pressure

TTL 分成独立类型。

```text
hard_ttl             最长生命周期
idle_ttl             无活动后的 autopause 时间
paused_ttl           paused 状态保留时间
snapshot_ttl         artifact 保留时间
volume_ttl           volume 回收时间
lease_ttl            controller 管理权有效期
operation_timeout    checkpoint/restore/fork 超时
```

过期动作必须经过两阶段流程。

```text
ExpiryCandidate
  → stop admission
  → grace period
  → re-read state
  → compare generation/version
  → checkpoint or pause or stop
```

网络分区或状态不确定时，durable service 默认保持运行。rollout 可以使用更短的本地保护窗口。

## Guest 生命周期控制和越权边界

guest agent 通过 vsock 或受控 guest channel 提供以下接口。

```text
GET  /lifecycle
POST /lifecycle/renew
POST /lifecycle/prepare-checkpoint
POST /lifecycle/pause-self
POST /lifecycle/stop-self
```

guest 只能操作自己的 sandbox。请求必须绑定：

```text
sandbox_id
generation
lease_token
allowed_actions
max_until
nonce
```

guest 不能修改最大 TTL、资源配额、网络策略、vault 权限、host mount 或其他 sandbox。续约是申请，不是直接延长。

## 持久化模型

### DurabilityClass

```text
ephemeral
  rollout 临时分支，允许节点级丢失

local
  节点本地 fork 和 pause，快速恢复，允许节点故障丢失

durable
  OSS/S3 持久化，支持跨节点恢复

critical
  应用 WAL、多副本 metadata、持久卷和 fencing
```

### SnapshotManifest

```text
snapshot_id
template_ref
parent_snapshot_ref
filesystem_layers
memory_layers
vm_state_ref
volume_refs
mount_declarations
network_policy_digest
route_identity
vault_refs
application_checkpoint_ref
generation
runtime_compatibility
durability_class
audit_cursor
```

snapshot、volume 和 vault 的 GC 使用引用计数加 mark-and-sweep。sandbox 到期不直接删除仍被 service 或 snapshot 引用的对象。

## 存储路径

```text
EROFS / immutable OCI base
              ↓
OverlayBD or reflink writable layer
              ↓
guest filesystem
              ↓
local NVMe cache
              ↓
OSS / S3 durable artifact
```

单机优先使用 XFS reflink。大规模远程镜像和 memory layer 使用 OverlayBD/ublk。POSIX 和 OSS volume 作为独立 VolumeBackend，不自动混入 VM snapshot，除非 mount declaration 明确要求包含。

## 性能和成本策略

核心路径是 fork storm 和 durable service 混合运行。

- 一个 local checkpoint 服务多个 fork
- fork 默认不立即上传 OSS/S3
- 失败分支只消耗 dirty memory 和 writable disk
- winner 才 promote 为 durable snapshot
- warm pool 按 template、memory epoch、network slot 和 cache locality 分组
- scheduler 使用 CPU、memory、IO pressure、cache warmness、dirty page rate 和节点成本进行 placement
- service 通过独立 durable volume 避免反复上传完整 VM snapshot

关键指标如下。

```text
parent checkpoint pause p99
fork to child ready latency
dirty memory per fork
dirty disk per fork
remote bytes per fork
service restore latency
node failure recovery time
storage cost per durable service
```

## 安全模型

- Firecracker/RustVMM 是 guest 与 host 的主要隔离边界
- Jailer、seccomp、cgroup v2 和最小权限运行
- guest 不获得 host control socket
- 网络策略先执行不可放宽的 private、metadata 和 inter-sandbox deny floor
- L7 proxy 负责 credential injection 和 audit
- secret lease 不进入 snapshot
- route、volume、vault 和 lifecycle 操作使用 sandbox generation fencing
- capability 不满足时 fail-closed，不降级为宿主机进程执行

## 非目标

- 自研 hypervisor
- 把 rollout 或 agent service 语义写入 Firecracker runtime
- 让 Kubernetes CRD 成为 sandbox 状态的唯一来源
- 第一版实现完全零暂停的 full VM fork
- 第一版支持跨租户 KSM、CXL memory pooling 或完整 post-copy VM restore

## 后果

### 正面后果

- 单机、裸机和 Kubernetes 使用同一套 sandbox 状态模型
- rollout 和 durable agent service 可以共享 checkpoint、fork、volume 和 network 原语
- 可按 durability class 控制远程存储和内存成本
- guest 可以安全地表达活跃任务和续约需求
- runtime、volume、memory 和 network backend 可以独立替换

### 成本

- 需要维护 control plane、node agent、guest agent 和 gateway 的协议
- 需要处理 generation fencing、lease、drain、restore 和 GC 的并发竞态
- 强隔离依赖 Linux KVM、cgroup v2、网络权限和合适的 kernel capability
- durable agent service 需要应用级 checkpoint 或 WAL 协作

## 首个可验证闭环

1. 两个 Linux KVM 节点和一个 control plane
2. OSS/S3 snapshot repository
3. Firecracker full snapshot 与 filesystem-only snapshot
4. local checkpoint 加 N-way fork
5. lifecycle inspect、renew、pause-self 和 stop-self
6. autopause 的 renewal window、grace period 和 generation fence
7. durable volume、stable endpoint 和 node handoff
8. egress policy、vault lease 和 JSONL audit
9. 节点故障后的 service restore
10. rollout winner promote 和失败分支回收

## 参考资料

- [AgentENV architecture](https://github.com/kvcache-ai/AgentENV/blob/main/docs/src/internals/architecture.md)
- [E2B runtime architecture](https://github.com/e2b-dev/runtime/blob/main/docs/ARCHITECTURE.md)
- [CubeSandbox architecture](https://docs.cubesandbox.com/architecture/overview.html)
- [BoxLite](https://github.com/boxlite-ai/boxlite)
- [Microsandbox](https://github.com/superradcompany/microsandbox)
- [Firecracker snapshot support](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md)
- [Linux userfaultfd](https://www.kernel.org/doc/html/latest/admin-guide/mm/userfaultfd.html)
- [Linux EROFS](https://www.kernel.org/doc/html/latest/filesystems/erofs.html)
- [Linux ublk](https://docs.kernel.org/block/ublk.html)
