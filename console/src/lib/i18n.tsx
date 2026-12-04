import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";

export type Locale = "en" | "zh-CN";

const STORAGE_KEY = "mabox-locale";

const EN = {
  nav: {
    overview: "Overview",
    dashboard: "Overview",
    compute: "Compute",
    sandboxes: "Sandboxes",
    templates: "Templates",
    profiles: "Profiles",
    storage: "Storage",
    checkpoints: "Checkpoints",
    volumes: "Volumes",
    infrastructure: "Infrastructure",
    nodes: "Nodes & Fleet",
    releases: "Releases & Rollouts",
    observability: "Observability",
    operations: "Operations & Audit",
    usage: "Usage & Quotas",
    apiKeys: "API Keys",
  },
  common: {
    search: "Search…",
    columns: "Columns",
    visibleColumns: "Visible columns",
    refresh: "Refresh",
    create: "Create",
    cancel: "Cancel",
    delete: "Delete",
    close: "Close",
    copy: "Copy",
    copied: "Copied",
    save: "Save",
    reset: "Reset",
    status: "Status",
    tenant: "Tenant",
    pool: "Pool",
    all: "All",
    allTenants: "All tenants",
    multiTenantShow: "Enable multi-tenant view",
    multiTenantHide: "Single-tenant view",
    viewAll: "View all",
    loading: "Loading…",
    empty: "Nothing here yet",
    noMatches: "No matching results",
    dryRun: "Dry run",
    execute: "Execute",
    connection: "Connection",
    themeDark: "Obsidian Dark",
    themeLight: "Light Mode",
    connected: "Connected",
    disconnected: "Offline",
    draining: "Draining",
    authRequired: "Authentication required",
    forbidden: "Insufficient permissions",
  },
  command: {
    title: "Command palette",
    description: "Jump to any resource, view, or cluster action",
    placeholder: "Jump to sandboxes, nodes, templates, or actions…",
    recent: "Recent",
    navigate: "Navigate",
    actions: "Quick actions",
  },
};

const ZH: typeof EN = {
  nav: {
    overview: "总览",
    dashboard: "总览",
    compute: "计算",
    sandboxes: "沙箱",
    templates: "镜像模板",
    profiles: "运行配置",
    storage: "存储",
    checkpoints: "快照检查点",
    volumes: "持久卷",
    infrastructure: "基础设施",
    nodes: "节点与集群",
    releases: "发布与滚动升级",
    observability: "观测与权限",
    operations: "操作与审计",
    usage: "用量与配额",
    apiKeys: "API 密钥",
  },
  common: {
    search: "搜索…",
    columns: "列设置",
    visibleColumns: "显示列",
    refresh: "刷新",
    create: "创建",
    cancel: "取消",
    delete: "删除",
    close: "关闭",
    copy: "复制",
    copied: "已复制",
    save: "保存",
    reset: "重置",
    status: "状态",
    tenant: "租户",
    pool: "资源池",
    all: "全部",
    allTenants: "全部租户",
    multiTenantShow: "开启多租户视图",
    multiTenantHide: "切回单租户视图",
    viewAll: "查看全部",
    loading: "加载中…",
    empty: "暂无数据",
    noMatches: "没有匹配项",
    dryRun: "演练预览",
    execute: "立即执行",
    connection: "连接配置",
    themeDark: "黑曜石暗色",
    themeLight: "浅色模式",
    connected: "已连接",
    disconnected: "未连接",
    draining: "排水中",
    authRequired: "需要身份认证",
    forbidden: "权限不足",
  },
  command: {
    title: "命令面板",
    description: "快速跳转到任意资源视图或集群操作",
    placeholder: "搜索沙箱、节点、模板或快捷操作…",
    recent: "最近访问",
    navigate: "导航",
    actions: "快捷操作",
  },
};

function detectLocale(): Locale {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === "en" || saved === "zh-CN") return saved;
  } catch {
    // ignore
  }
  if (typeof navigator !== "undefined" && navigator.language.toLowerCase().startsWith("zh")) {
    return "zh-CN";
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
