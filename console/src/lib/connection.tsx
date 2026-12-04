import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";

const STORAGE_KEY = "mabox-console-connection";

export type TenantMode = "auto" | "on" | "off";

export interface ConnectionSettings {
  /** Empty string uses same-origin (Vite proxy in dev, or control server static host). */
  endpoint: string;
  token: string;
  /** Empty string = all tenants / default unscoped; non-empty = filter/default tenant. */
  tenant: string;
  /**
   * Controls whether multi-tenant UI chrome (tenant switcher, table columns, form inputs) is shown:
   * - "auto" (default): hidden when only the implicit "default" tenant exists; reveals automatically when >1 or non-default tenant appears.
   * - "on": always show multi-tenant controls.
   * - "off": force single-tenant view (clears tenant scope).
   */
  tenantMode: TenantMode;
  pollIntervalMs: number;
}

const DEFAULT_SETTINGS: ConnectionSettings = {
  endpoint: "",
  token: "",
  tenant: "",
  tenantMode: "auto",
  pollIntervalMs: 4_000,
};

function parseTenantMode(raw: unknown): TenantMode {
  return raw === "on" || raw === "off" || raw === "auto" ? raw : "auto";
}

function loadSettings(): ConnectionSettings {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return DEFAULT_SETTINGS;
    const parsed = JSON.parse(raw) as Partial<ConnectionSettings>;
    const tenantMode = parseTenantMode(parsed.tenantMode);
    return {
      endpoint: typeof parsed.endpoint === "string" ? parsed.endpoint.trim() : "",
      token: typeof parsed.token === "string" ? parsed.token : "",
      tenant:
        tenantMode === "off"
          ? ""
          : typeof parsed.tenant === "string"
            ? parsed.tenant.trim()
            : "",
      tenantMode,
      pollIntervalMs:
        typeof parsed.pollIntervalMs === "number" && parsed.pollIntervalMs >= 0
          ? parsed.pollIntervalMs
          : DEFAULT_SETTINGS.pollIntervalMs,
    };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

interface ConnectionContextValue {
  settings: ConnectionSettings;
  updateSettings: (patch: Partial<ConnectionSettings>) => void;
  resetSettings: () => void;
  configOpen: boolean;
  setConfigOpen: (open: boolean) => void;
  authRequired: boolean;
  setAuthRequired: (required: boolean) => void;
}

const ConnectionContext = createContext<ConnectionContextValue | null>(null);

let activeSettings: ConnectionSettings = loadSettings();

export function getActiveConnectionSettings(): ConnectionSettings {
  return activeSettings;
}

export function ConnectionProvider({ children }: { children: ReactNode }) {
  const [settings, setSettings] = useState<ConnectionSettings>(loadSettings);
  const [configOpen, setConfigOpen] = useState(false);
  const [authRequired, setAuthRequired] = useState(false);

  useEffect(() => {
    activeSettings = settings;
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(settings));
    } catch {
      // Non-fatal in private browsing.
    }
  }, [settings]);

  const updateSettings = useCallback((patch: Partial<ConnectionSettings>) => {
    setSettings((prev) => {
      const nextMode =
        patch.tenantMode !== undefined ? parseTenantMode(patch.tenantMode) : prev.tenantMode;
      const rawTenant = patch.tenant !== undefined ? patch.tenant.trim() : prev.tenant;
      const next: ConnectionSettings = {
        ...prev,
        ...patch,
        endpoint:
          patch.endpoint !== undefined ? patch.endpoint.trim().replace(/\/+$/, "") : prev.endpoint,
        tenantMode: nextMode,
        tenant: nextMode === "off" ? "" : rawTenant,
      };
      activeSettings = next;
      return next;
    });
    if (patch.token !== undefined || patch.endpoint !== undefined) {
      setAuthRequired(false);
    }
  }, []);

  const resetSettings = useCallback(() => {
    activeSettings = DEFAULT_SETTINGS;
    setSettings(DEFAULT_SETTINGS);
    setAuthRequired(false);
  }, []);

  const value = useMemo(
    () => ({
      settings,
      updateSettings,
      resetSettings,
      configOpen,
      setConfigOpen,
      authRequired,
      setAuthRequired,
    }),
    [settings, updateSettings, resetSettings, configOpen, authRequired],
  );

  return <ConnectionContext.Provider value={value}>{children}</ConnectionContext.Provider>;
}

export function useConnection() {
  const ctx = useContext(ConnectionContext);
  if (!ctx) throw new Error("useConnection must be used within ConnectionProvider");
  return ctx;
}
