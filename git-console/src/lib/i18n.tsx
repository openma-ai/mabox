import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";

export type Locale = "en" | "zh-CN";

const STORAGE_KEY = "mabox-git-locale";

const EN = {
  nav: {
    forge: "Executable Forge",
    repos: "Living Repos",
    changes: "Merge Requests",
    issues: "Issue Runner",
    queue: "Merge Queue",
    flywheel: "Post-Training & Storage",
    trajectories: "Trajectories & RLVR",
    refs: "Git Refs & WAL",
  },
  common: {
    search: "Search…",
    refresh: "Refresh",
    cancel: "Cancel",
    close: "Close",
    copy: "Copy",
    copied: "Copied",
    apply: "Apply",
    reset: "Reset",
    status: "Status",
    all: "All",
    loading: "Loading…",
    empty: "Nothing here yet",
    connection: "Connection",
    themeDark: "Obsidian Dark",
    themeLight: "Light Mode",
    connected: "Connected",
    disconnected: "Offline",
    demoMode: "Live Demo Mode",
    liveServer: "Live Server",
    switchToDemo: "Enable Live Demo Preview",
  },
  command: {
    title: "Command palette",
    placeholder: "Jump to repos, MRs, issue runner, merge queue, trajectories, or actions…",
    navigate: "Navigate",
    actions: "Quick actions",
  },
  repos: {
    title: "Living Repos & GitHub Mirrors",
    subtitle: "Cloud-native Git repositories paired with incremental main Golden Snapshots (ADR-011 policy-isolated).",
    addMirror: "Add Mirror",
    bakeSnapshot: "Bake Snapshot",
    baking: "Baking…",
    policyIsolated: "ADR-011 Policy Isolated",
  },
  changes: {
    title: "Evidence-First Merge Requests",
    subtitle: "Review signed execution attestations, Scale-to-Zero live previews, and conflict-free stacked diffs.",
    attestation: "Cryptographic Attestation & Egress Audit",
    previewDeploy: "Scale-to-Zero Live Preview & 1-Click Deploy",
    acpTakeover: "Human ACP Takeover & Git Link",
    stackedMerge: "Stacked MR Chain & Speculative CoW Merge",
    diffViewer: "Unified Diff / StagedEffect::GitPatch",
    mergeBtn: "Speculative CoW Merge",
    deployBtn: "Deploy Revision",
    conflictBlocked: "Fail-Closed Merge Guard: conflict_state is conflicted. Resolve conflicts before enqueuing.",
  },
  issues: {
    title: "Multi-Harness Parallel Issue Runner",
    subtitle: "Fan out Best-of-N Agent attempts onto one shared Golden Snapshot with zero N×M image builds.",
    launch: "Launch Parallel Run",
    running: "Running harnesses…",
  },
  queue: {
    title: "Speculative CoW Merge Queue",
    subtitle: "Parallel CoW verification forks (main+MR1, main+MR1+MR2) backed by Per-Ref CAS.",
  },
  trajectories: {
    title: "Trajectories & RLVR / DPO Dataset Studio",
    subtitle: "Replay exploration trees, inspect refs/notes/mabox pointers, and export fail-closed post-training datasets.",
    exportBtn: "Export Dataset",
  },
  refs: {
    title: "Git Refs & Pack WAL Explorer",
    subtitle: "Per-Ref CAS pointers, zero-VM virtual refs/live/*, immutable git_wal, and CHBL NVMe hot pack cache.",
  },
};

const ZH: typeof EN = {
  nav: {
    forge: "可执行 Forge",
    repos: "活体仓库",
    changes: "证据优先 MR",
    issues: "多 Harness 解题",
    queue: "投机合并队列",
    flywheel: "后训练与存储",
    trajectories: "轨迹与数据集",
    refs: "Git Refs 与 WAL",
  },
  common: {
    search: "搜索…",
    refresh: "刷新",
    cancel: "取消",
    close: "关闭",
    copy: "复制",
    copied: "已复制",
    apply: "应用",
    reset: "重置",
    status: "状态",
    all: "全部",
    loading: "加载中…",
    empty: "暂无数据",
    connection: "连接配置",
    themeDark: "黑曜石暗色",
    themeLight: "浅色模式",
    connected: "已连接",
    disconnected: "未连接",
    demoMode: "演示预览模式",
    liveServer: "实时服务",
    switchToDemo: "开启实时演示预览",
  },
  command: {
    title: "命令面板",
    placeholder: "搜索活体仓库、MR、多 Harness、合并队列、轨迹或快捷操作…",
    navigate: "导航",
    actions: "快捷操作",
  },
  repos: {
    title: "活体仓库与 GitHub 镜像",
    subtitle: "云原生 Git 对象库 + 随 main 持续增量烘焙的热 Golden Snapshot（ADR-011 构建/运行策略隔离）。",
    addMirror: "添加镜像",
    bakeSnapshot: "烘焙快照",
    baking: "烘焙中…",
    policyIsolated: "ADR-011 策略隔离",
  },
  changes: {
    title: "证据优先 Merge Requests",
    subtitle: "先审签名执行证明、同档 Scale-to-Zero 活体预览与零冲突堆叠链路，再看 Diff。",
    attestation: "加密签名证明与出站审计",
    previewDeploy: "Scale-to-Zero 活体预览与一键 Deploy",
    acpTakeover: "人类 ACP 接管与原生 Git Link",
    stackedMerge: "堆叠 MR 链与投机式 CoW 合并",
    diffViewer: "统一 Diff / StagedEffect::GitPatch",
    mergeBtn: "投机 CoW 合并",
    deployBtn: "立即部署",
    conflictBlocked: "Fail-Closed 合入保护：conflict_state 处于冲突状态，必须解决冲突后才可入队。",
  },
  issues: {
    title: "多 Harness 并行 Issue 执行器",
    subtitle: "在同一热 Golden Snapshot 上正交挂载多路 Agent 并行 Best-of-N 探索（零 N×M 镜像膨胀）。",
    launch: "发起并行执行",
    running: "并行执行中…",
  },
  queue: {
    title: "投机式 CoW 合并队列",
    subtitle: "基于 Per-Ref CAS 的并行投机验证链（main+MR1、main+MR1+MR2），精准驱逐失败 culprit。",
  },
  trajectories: {
    title: "可执行轨迹与 RLVR / DPO 数据集工坊",
    subtitle: "回放正负样本探索树、检查 refs/notes/mabox 指针、导出 Fail-Closed 后训练数据集。",
    exportBtn: "导出数据集",
  },
  refs: {
    title: "Git Refs 与 Pack WAL 浏览器",
    subtitle: "无锁 Per-Ref CAS、0-VM 虚拟 refs/live/*、不可变 git_wal 与 CHBL NVMe 热包缓存。",
  },
};

function detectLocale(): Locale {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === "en" || saved === "zh-CN") return saved;
  } catch {
    // ignore
  }
  return "en";
}

interface I18nContextValue {
  locale: Locale;
  setLocale: (next: Locale) => void;
  t: typeof EN;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export function I18nProvider({ children }: { children: ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>(detectLocale);

  const setLocale = useCallback((next: Locale) => {
    setLocaleState(next);
    try {
      localStorage.setItem(STORAGE_KEY, next);
    } catch {
      // ignore
    }
  }, []);

  const value = useMemo(
    () => ({
      locale,
      setLocale,
      t: locale === "zh-CN" ? ZH : EN,
    }),
    [locale, setLocale],
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n() {
  const ctx = useContext(I18nContext);
  if (!ctx) throw new Error("useI18n must be used within I18nProvider");
  return ctx;
}
