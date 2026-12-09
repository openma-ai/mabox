import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";

export type Locale = "en" | "zh-CN";

const STORAGE_KEY = "mabox-git-locale";

const EN = {
  nav: {
    forge: "Forge",
    repos: "Living Repos",
    changes: "Merge Requests",
    issues: "Issue Runner",
    queue: "Merge Queue",
    flywheel: "Storage & RL",
    trajectories: "Trajectories",
    refs: "Code & Refs",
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
    themeDark: "Dark",
    themeLight: "Light",
    connected: "Connected",
    disconnected: "Offline",
    demoMode: "Demo Preview",
    demoShort: "Demo",
    liveServer: "Live Server",
    switchToDemo: "Enable Demo Preview",
  },
  command: {
    title: "Command palette",
    placeholder: "Jump to repos, merge requests, issue runner, queue, trajectories…",
    navigate: "Navigate",
    actions: "Actions",
  },
  repos: {
    title: "Living Repos",
    addMirror: "Mirror",
    bakeSnapshot: "Bake",
    baking: "Baking…",
  },
  changes: {
    title: "Merge Requests",
    mergeBtn: "Merge",
    deployBtn: "Deploy",
    attachBtn: "Attach ACP",
    conflictBlocked: "Merge blocked: unresolved conflicts in this change. Rebase or resolve before enqueuing.",
  },
  issues: {
    title: "Issue Runner",
    launch: "Launch Run",
    running: "Running…",
  },
  queue: {
    title: "Merge Queue",
  },
  trajectories: {
    title: "Trajectories",
    exportBtn: "Export Dataset",
  },
  refs: {
    title: "Code, Refs & WAL",
  },
};

const ZH: typeof EN = {
  nav: {
    forge: "代码工坊",
    repos: "活体仓库",
    changes: "合并请求",
    issues: "并行解题",
    queue: "合并队列",
    flywheel: "轨迹与存储",
    trajectories: "执行轨迹",
    refs: "代码与 Refs",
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
    themeDark: "暗色",
    themeLight: "浅色",
    connected: "已连接",
    disconnected: "离线",
    demoMode: "演示预览",
    demoShort: "演示",
    liveServer: "实时服务",
    switchToDemo: "开启演示预览",
  },
  command: {
    title: "命令面板",
    placeholder: "跳转到仓库、合并请求、并行解题、队列或轨迹…",
    navigate: "导航",
    actions: "快捷操作",
  },
  repos: {
    title: "活体仓库",
    addMirror: "添加镜像",
    bakeSnapshot: "烘焙",
    baking: "烘焙中…",
  },
  changes: {
    title: "合并请求",
    mergeBtn: "合入",
    deployBtn: "部署",
    attachBtn: "接入 ACP",
    conflictBlocked: "合入已拦截：当前变更存在未解决的冲突，请先解决冲突后再入队。",
  },
  issues: {
    title: "并行解题",
    launch: "发起运行",
    running: "运行中…",
  },
  queue: {
    title: "合并队列",
  },
  trajectories: {
    title: "执行轨迹",
    exportBtn: "导出数据集",
  },
  refs: {
    title: "代码、Refs 与 WAL",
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
