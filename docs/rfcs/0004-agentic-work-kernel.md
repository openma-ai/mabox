# RFC-0004: Agentic Work Kernel — 面向全白领领域的 Agent-First 事务性协作原语层

- **状态**：Draft
- **定位**：位于 `mabox` 执行内核（Layer 1）与具体垂直平台（Layer 3：`mabox git`、Linear/PM、金融/法务工作台、企业 SaaS 自动化）之间的通用协作原语层（Layer 2），对 `mabox` 内核**零侵入**
- **日期**：2026-12-07
- **关联文档**：
  - [AGENTS.md](../../AGENTS.md)（Pareto Frontier 与极简克制原则）
  - [RFC-0002](0002-isolated-agent-workspace.md)（`mabox-workspace` 隔离工作区）
  - [RFC-0003](0003-mabox-git-ai-first-forge.md)（`mabox git`：本内核在软件工程领域的首个旗舰投影）
  - [ADR-014](../adr/ADR-014-abstract-isolation-tiers-and-serverless-services.md)（抽象隔离等级、`Service` 与 `Dormant`）
  - [ADR-015](../adr/ADR-015-host-managed-vfs.md)（`mabox-vfs`：`ObjectStore` `BarrierSync` 与 `CommitGuard`）
  - [ADR-018](../adr/ADR-018-fvdd-sans-io-core-and-verification-matrix.md)（FVDD 纯 Sans-I/O 状态机、`TenantScoped<T>` 与 Lean 4 非干扰证明）
  - [ADR-019](../adr/ADR-019-memory-layer-compaction-pareto-frontier.md)（Pareto 内存层压缩与共享祖先层保护）
  - [ADR-020](../adr/ADR-020-pluggable-harness-and-serverless-scaling.md)（可插拔 `HarnessCatalog` 与纯净 3-pipe `mabox acp`）

---

## 1. 背景与三层总拓扑

在 [RFC-0003](0003-mabox-git-ai-first-forge.md) 中，我们基于 `mabox` 重构了软件工程协作（`mabox git`）。但从第一性原理看，**软件工程只是所有白领工作里“形式化程度最高、反馈闭环最快”的特例**——无论研发、产品、数据分析、投行估值、法务审合同还是企业运营，剥掉行业外壳后，在系统层面都是同一件事：

> **读取受控上下文 → 在安全边界内调用工具执行与推演 → 产出可验证交付物与拟执行副作用 → 人类低成本决策审批 → 原子提交或发布为长期服务 → 沉淀轨迹反哺组织专属 AI。**

把这层共性向上抽象一步，系统天然收束为清晰的三层架构：

```mermaid
flowchart TB
    subgraph L3["Layer 3: 领域投影与适配器 (薄应用层，按行业插拔 Diff / Verifier / Connector)"]
        GIT["mabox git (首个旗舰)<br/>Git 网关 · 代码 Diff · 投机队列 · L3->L0 1s 部署"]
        PM["Linear / PM 调度台<br/>Executable Intent · 告警/反馈自动建单 · 双向同步"]
        PRO["金融 / 法务 / 咨询工作台<br/>Excel/Docx 语义红线 · 勾稽/法条验真 · 交互看板"]
        OPS["企业 SaaS 运营自动化<br/>Gmail / Slack / Salesforce / Stripe / ERP 动作连接器"]
    end

    subgraph L2["Layer 2: Agentic Work Kernel (事务性人机协作内核 — 6 个不可约原语)"]
        P1["Space (活体空间)"]
        P2["Intent (意图与验收契约)"]
        P3["Grant (OBO ∩ Ceiling 能力租约)"]
        P4["Attempt (可分叉沙箱探索树)"]
        P5["Proposal (2PC 审批与提交门)"]
        P6["Trace (可执行溯源与进化账本)"]
    end

    subgraph L1["Layer 1: mabox 执行与存储内核 (Agent 时代 AWS — 100% 领域无关)"]
        CORE["Dormant / L0 / L1 / L2(GPU) / L3 · Template / Checkpoint / Fork<br/>统一 CAS · mabox-vfs (BarrierSync) · mabox-proxy (零密钥) · Edge · ACP"]
    end

    GIT & PM & PRO & OPS --> L2
    L2 -- "仅调用公开 HTTP / Edge / ACP / VFS API (零内核侵入)" --> L1
```

类比计算基础设施演进：
- **Layer 1（`mabox`）** = **OS + AWS**（虚拟化隔离、状态分叉、内容寻址存储、零信任网络）；
- **Layer 2（Agentic Work Kernel）** = **ACID 事务 + Git + 细粒度 IAM 在 Agent 时代的统一泛化内核**；
- **Layer 3** = 各垂直领域的自然交互界面与行业插件。

---

## 2. Agent-First 七项第一性原理

传统协作软件（GitHub、Jira、Linear、Google Workspace、Salesforce）是为人类手速与人眼浏览设计的，Agent 在其中天然是**二等公民**。Layer 2 从第一天起将七个结构假设彻底反转：

| 维度 | 人类优先软件（Agent 是二等公民） | Agentic Work Kernel（真正 Agent-First） |
| :--- | :--- | :--- |
| **1. 一等身份** | Agent 要么偷借人类 PAT/SSH（权限爆炸、责任模糊），要么当受限 `[bot]`（过不了保护规则、吃人速限流） | **`Actor = Human \| Agent(harness, model, version, owner)`**：Agent 拥有独立身份、配额与成功率档案，可被原生委派与审稿；权责通过 `Grant` 清晰锚定至人类 Owner |
| **2. 协议即本体** | 浏览器 HTML 是主面，API 是事后补丁；Agent 被迫解析杂乱 Markdown 评论、爬万行乱码日志 | **Protocol-First**：强类型 JSON / 事件流 / ACP / MCP 是主接口，Web UI 仅是人类的决策投影；报错输出结构化诊断与 `repro_checkpoint`；读取天然带 **Token 预算感知**与 `Dormant` 分层下钻 |
| **3. 群体与树状并发** | 按人手速限流：单分支线性修改、慢速冷 CI、敌视并发试错 | **Swarm & Tree-Native**：50 路并发 `Attempt`（Best-of-N）与失败探索分支是一等常态；共享模板页 + 祖先内存保护 + 思考期 `Dormant`（0 算力）+ 无锁 CAS 写路径 |
| **4. 协作拓扑** | 只支持“人 ↔ 人异步留言”，多 Agent 协同退化成评论区发小作文 | **原生 Agent ↔ Agent 与人机接管**：Agent 可派生子 `Intent`（**子权限严格单调衰减** `Child_Grant ⊆ Parent_Grant`）；审稿 Agent 直接 Fork 只读 `Checkpoint` 进沙箱**实测验真**；卡住时暂停在精确快照抛出结构化 `NeedsDecision` 或一键 `mabox acp` 接管 |
| **5. 安全与试错解耦** | 给大权限怕删库/发错邮件，锁死又啥也干不了 | **Self-Contained + 默认 `StageWrite`**：领单瞬间拿到热环境、最小 OBO 数据挂卷、零密钥代理与客观 Verifier；所有外部写操作默认进暂存门，允许高频大胆试错而不伤真实世界 |
| **6. 原生进化回路** | 任务结束即失忆，踩过的坑与专家意见沉底消失 | **Learning-Native**：每次协作原生沉淀 `Trace`，驱动**快回路（组织记忆/Skills 检索）**与**慢回路（`mabox` 在线 RL / DPO 后训练）** |
| **7. 人类升维定位** | 人类既要搬砖又要通读海量低信号 Diff 与审批弹窗 | **Agent-First ≠ Human-Last**：人类界面收敛为高信噪比的 **Decision Inbox**——只看意图对齐、签名验证证据、活体交互预览与拟外发副作用清单，30 秒完成高质量拍板 |

### Agent-First 终极试金石（Headless Test）
> **将浏览器 Web UI 全部摘除，仅保留 API / ACP 与 `mabox` 沙箱，100 个异构 Agent 必须能够安全、完整地跑通 `Intent → Grant → 并行 Attempt → 交叉 Verify → Proposal → Trace` 闭环，仅在命中高风险 `CommitGuard` 或 `NeedsDecision` 时才唤醒人类做决策。**

---

## 3. 六个不可约正交原语

Layer 2 严格收敛为 **6 个不可约原语**（删掉任意一个，一整类核心场景就会坍塌；其余产品形态皆由其组合投影而成）：

### 3.1 `Space`（活体上下文空间）
- **结构**：`Space = (Versioned_State_Ref, Warm_Template_Ref, Base_Policy)`
- **职责**：将**永久语义真相**（版本化对象/文档树）与**可丢弃可重建的热执行环境**（`mabox` Golden Snapshot）及默认安全红线绑定。
- **投影**：软件工程是 **Living Repo**；项目管理是 **Team Workspace**；金融/法务是 **Deal Room / 案件卷宗库**。

### 3.2 `Intent`（结构化意图与验收契约）
- **结构**：`Intent = (Context_Bundle, Verifiers[], Budget, Owner, Repro_Checkpoint?)`
- **职责**：把“期望达成的新世界状态”封装为机器可调度、带预算上限与客观验真规则的结构化对象，可选附带崩溃/问题复现快照。
- **投影**：统一了 **GitHub Issue**、**Linear Ticket**、**投行/法务任务简报**与 **RL Eval Prompt**。

### 3.3 `Grant`（委托能力租约）
- **结构**：`Grant = Principal(Human) ∩ Ceiling(Task/Agent) ∩ Capabilities(Deny | Read | StageWrite | DirectWrite) ∩ TTL`
- **职责**：面向 AI Agent 的零信任权限原语，强制满足三条数学不变量：
  1. **委托 ≠ 继承（交集定律）**：有效权限严格不超过发起人权限与任务上限的交集；
  2. **零常驻权限（ZSP）**：空闲/`Dormant` 态不持有有效外部凭证，仅在活跃执行窗口按 TTL 签发；
  3. **子委托单调衰减**：Agent 派生子任务时，控制面强制校核 `Child_Grant ⊆ Parent_Grant`，绝不允许借助子 Agent 提权。

### 3.4 `Attempt`（可分叉沙箱探索树）
- **结构**：`Attempt = (Intent_ID, Parent_Attempt?, Harness_Ref, Sandbox_ID, Step_Chain[], Checkpoint_DAG, Staged_Effects)`
- **职责**：在 `Grant` 约束下于 `mabox` 沙箱中发起的投机式执行，天然支持多 Harness 树搜索（Best-of-N）、毫秒级回退、空闲零算力 `Dormant` 与随时人机 ACP 接管。
- **核心统一**：无论沙箱内修改了代码、Excel 模型还是调用了外部 SaaS 写 API，所有变更全部收敛为一份不可变 **`Staged_Effects`**，在进入提交门前绝不污染外部生产系统。

### 3.5 `Proposal`（事务性审批与两阶段提交门）
- **结构**：`Proposal = (Semantic_Diffs[], Staged_Actions[], Evidence_Bundle, Live_Preview_Ref, Attestation_Sig, Commit_Guard)`
- **职责**：PR/MR 与企业审批单的统一泛化体（2PC Barrier），全行业统一只有 4 个标准操作：
  1. `Verify()`：执行确定性规则 Verifier 与独立对抗审稿 Agent，签发不可伪造 `Attestation`；
  2. `Preview()`：挂载同档 Scale-to-Zero 活体预览（Web 应用、交互财务看板、语义红线文档、拟外发动作干跑预览）；
  3. `Critique() / Takeover()`：人类批注或 `mabox acp` 接管改完交回，自动记录 **Human Preference Delta**；
  4. `Commit() / Promote()`：满足 `Commit_Guard`（客观门禁 + 人类法定审批人数/金额分级）后**原子提交**——合并状态树、由宿主机代理持真实凭据幂等执行外发动作，并可选通过 `promote` 将交付物 1 秒蒸馏上线为 L0/L2/L3 长期服务。

### 3.6 `Trace`（可执行溯源与进化账本）
- **结构**：`Trace = (Base_Snapshot_CAS, Intent, Exploration_Tree[含失败兄弟分支], Verifier_Rewards, Human_Delta, Policy_Audit)`
- **职责**：大对象存入 `ObjectStore` CAS（主状态树仅留内容寻址指针），以同一份账本同时服务三件事：**企业合规审计（SIEM/DLP）**、**组织记忆与 Skills 提炼**、以及 **Fail-Closed 授权下的 SFT/DPO/RLVR 后训练数据集导出**。

### 3.7 原语完备性验证（上层产品一行投影）

| 上层产品 | 用 Layer 2 原语的组合表达式 |
| :--- | :--- |
| **`mabox git`（[RFC-0003](0003-mabox-git-ai-first-forge.md)）** | `Space`(Git) + `Intent`(Issue) + `Grant`(Build/Runtime Policy) + `Attempt`(Executable Branch) + `Proposal`(MR + Preview + L3→L0 Deploy) + `Trace`(Agent Trace + RLVR) |
| **Linear 替代 / Agent 调度台** | `Intent` 队列 + `Attempt` 实时执行流 + `Proposal` 决策收件箱（同一事实源，零跨系统状态漂移） |
| **企业白领 Agent 平台（对标 OpenAI Frontier / Claude Cowork）** | `Space`(企业数据/ERP 知识库) + `Grant`(IdP OBO + ZSP + Action Staging) + `Attempt`(隔离沙箱 + 办公工具) + `Proposal`(合规核签 + SaaS 原子外发) + `Trace`(合规审计 + 组织隐性知识沉淀) |
| **RL 后训练平台** | `Space`(Base Snapshot) + `Intent`(Task + Verifier) + `Attempt`(N 路并行 Rollout) + `Trace`(正负轨迹 + Verifier 奖励 + 人类 DPO) |

---

## 4. 企业级权限与副作用控制模型（对齐前沿 + 宿主机硬强制）

### 4.1 行业共识对照（OpenAI Frontier & Anthropic Cowork / MCP）
2026 年企业级 Agent 治理已形成明确共识：
- **OpenAI `Frontier`**：提出“委托不等于继承（Delegation ≠ Inheritance）”，给 Agent 独立身份与任务级最小权限，在每次工具调用前执行**运行时策略评估（Runtime Policy Evaluation）**，配套 EKM、ZDR 与数据驻留；
- **Anthropic `Claude Cowork` / `Managed Agents` / `MCP`**：推动由企业 IdP（Okta / Entra ID）统一纳管的 **EMA（Enterprise-Managed Authorization）**、**OAuth OBO（RFC 8693 双身份交集）**、**Per-Tool Scopes + 无权工具动态隐藏（Filtered Schemas）**以及 **ZSP（零常驻权限）**。

### 4.2 `mabox` 的结构性优势：把“应用层软策略”变成“宿主机物理硬强制”
仅在 Prompt 或 MCP 网关层做校验，无法阻止沙箱内的代码脚本绕过 MCP 直接外联，也无法防止凭据落入环境变量或内存快照。本架构将企业 IAM 与 `mabox` 底座强制焊死：

1. **宿主机侧零明文凭证**：真实 OAuth / DB / ERP Token 永远只驻留于宿主机 `mabox-proxy` 与授权网关，沙箱内只有短效占位符；无 guest NIC，Agent 写的任何脚本都无法绕过 `mabox-proxy` 外带数据。
2. **读侧行/列动态脱敏**：通过 OBO 令牌在宿主机数据网关 / `mabox-vfs`（[ADR-015](../adr/ADR-015-host-managed-vfs.md)）完成按用户身份与密级的行/列过滤与脱敏，跨租户/跨部门隔离直接继承 [ADR-018](../adr/ADR-018-fvdd-sans-io-core-and-verification-matrix.md) 的 `TenantScoped<T>` 与 Lean 4 非干扰证明基座。
3. **写侧 `Action Staging Proxy`（API 版的 `BarrierSync` + `CommitGuard`）**：
   - 将白名单 SaaS/MCP 端点按副作用分级：`Read` 类请求审计后透传；`Write/Send/Pay` 类请求在未获批前一律被宿主机代理拦截，落入 `Attempt.staged_effects` 并向沙箱返回草稿/仿真回执；
   - 形成清晰的 **“拟执行副作用总账”**（如：拟发 2 封客户邮件全文、拟改 Salesforce 3 条记录前后对比、拟退款 $5,000 触发 CFO 二级 `CommitGuard`）；
   - 审批通过后由宿主机携真实凭据按幂等键原子提交，全链路记入 `Trace` 并同步 SIEM/DLP。

---

## 5. 跨出代码领域必须补齐的三块 Layer 3 适配器

1. **双模文档载体（消灭非程序员的 Git 门槛）**：
   - 交互层彻底隐藏 Git 术语，仅呈现 `Workspace` / `Scenario` / `Proposal` / `Publish`；
   - 底层优先采用 **Code-as-Document**（Markdown/Typst → `.docx`/`.pdf`；Python/DuckDB + 声明式公式模型 → 带真实公式的 `.xlsx`；Web/Slidev → `.pptx` + 交互网页），同时支持将外部传入的真实 `.docx`/`.xlsx` 解包成结构化 XML/JSON 做语义红线对比与无损回写。
2. **白领三层验真引擎（取代单一单元测试）**：
   - **硬不变量 Verifier**：财务三表勾稽配平与零 `#REF!` 检查、法务引用法条/附件真实存在性校验（根治编造判例）、PII 与合规红线扫描；
   - **隔离对抗审稿 Agent**：起草与审稿沙箱物理隔离，独立扮演风控/合伙人视角挑刺；
   - **强制溯源锚定（Citation Grounding）**：关键数字与论断绑定只读 `ObjectStore` 原文页码/单元格/SQL，把 3 小时通读压缩为 3 分钟红点核签。
3. **Linear / 工单覆写与兼容策略**：
   - 原生内置基于 `Intent` 的极简执行调度台（AI-Native 团队可直接取代 Linear/Jira），同时提供对现有 Linear/Jira/Slack/Sentry 的双向同步，降低大企业切入阻力。

---

## 6. 沿“可验证度梯度”的四圈扩张路线

绝不一开始铺开做“全员大杂烩”，按**输出可验证度、安全痛点强度与付费意愿**逐圈外扩：

```text
  高确定性 / 强规则 / 极痛安全需求                                    高主观性 / 强创意
  ───────────────────────────────────────────────────────────────────────────────▶
  Ring 0: 软件工程         Ring 1: 准代码白领            Ring 2: 强合规专业服务         Ring 3: 通用办公全员
  mabox git               • 数据分析 / BI / 量化        • 投行尽调 / FP&A 财务建模     • 运营 / 营销 / 销售
  (代码+CI+1s部署)        • 产品原型 (PM 1秒出L0 Demo)  • 法务合同审阅 / 合规审计      • 客服 / HR / 内部自动化
                          • 科研 / 生信 / 工程仿真      • 咨询研究报告                 • 一次性对话->长期 L0 工具
```

- **Ring 0 → Ring 1**：数据/科研/产品经理天然重度依赖 Python / SQL / 数据集 / Web 原型，几乎零改造复用 `mabox git` + `mabox-vfs` + **L3→L0 1 秒出交互原型**；
- **Ring 1 → Ring 2**：金融、投行、法务、审计高度匹配 `mabox` 最强筹码——BYOC 私有化强隔离、零密钥防泄密、硬规则防幻觉、合伙人审稿红线 DPO 沉淀；
- **Ring 2 → Ring 3**：靠 **`Action Staging Proxy`** 释放企业 SaaS 写权限，并让任何白领把“让 Agent 干过一次的活”1 秒蒸馏固化成 `<5ms` 的公司长期 L0 微应用/自动化流程。

---

## 7. 工程纪律：防“第二系统综合征”（Gall 定律）

抽象上推到这 6 个原语是为了**架构清醒、避免早期 Schema 写死**，但工程落地必须严格克制：

1. **绝不凭空造“宇宙通用空壳框架”**：先全力打穿首个旗舰产品 [RFC-0003](0003-mabox-git-ai-first-forge.md)（`mabox git` + `mabox promote`），用软件工程最高频、最苛刻的真实负载验证这 6 个原语。
2. **在 `mabox git` 第一版 Schema 中仅保留 4 个轻量扩展位（零额外复杂度）**：
   - `Proposal.effects` 使用带标签枚举 `StagedEffect::{ GitPatch, ... }` 而非硬编码单一 Patch 字段；
   - `Grant` 独立建模为 `Principal ∩ Ceiling` 能力交集对象，而非散落在分支 ACL 中；
   - `Intent` 与 `Attempt` 独立于 Git 分支名存在（分支只是代码领域对 `Attempt` 的投影）；
   - `Trace` 以 `(env_snapshot, tree, rewards, human_delta)` 领域无关结构落 `ObjectStore` CAS。
3. **坚持“先有真实行业租户，再写对应 Layer 3 插件”**：在没有真实金融/法务/SaaS 租户验证之前，不在代码库里预埋无人使用的抽象适配器。
