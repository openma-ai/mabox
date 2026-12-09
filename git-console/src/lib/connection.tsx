import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";

const STORAGE_KEY = "mabox-git-console-connection";

export interface GitConnectionSettings {
  /** Base URL for `mabox-git-server`. Empty string uses same-origin (Vite proxy / embedded host). */
  endpoint: string;
  token: string;
  pollIntervalMs: number;
  /** Built-in interactive Live Demo / Seed Preview mode when no live backend is running. */
  demoMode: boolean;
}

export const DEFAULT_GIT_ENDPOINT = "http://127.0.0.1:8090";

const DEFAULT_SETTINGS: GitConnectionSettings = {
  endpoint: "",
  token: "",
  pollIntervalMs: 5_000,
  demoMode: false,
};

function loadSettings(): GitConnectionSettings {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return DEFAULT_SETTINGS;
    const parsed = JSON.parse(raw) as Partial<GitConnectionSettings>;
    return {
      endpoint: typeof parsed.endpoint === "string" ? parsed.endpoint.trim() : "",
      token: typeof parsed.token === "string" ? parsed.token : "",
      pollIntervalMs:
        typeof parsed.pollIntervalMs === "number" && parsed.pollIntervalMs >= 0
          ? parsed.pollIntervalMs
          : DEFAULT_SETTINGS.pollIntervalMs,
      demoMode: Boolean(parsed.demoMode),
    };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

interface ConnectionContextValue {
  settings: GitConnectionSettings;
  updateSettings: (patch: Partial<GitConnectionSettings>) => void;
  resetSettings: () => void;
  configOpen: boolean;
  setConfigOpen: (open: boolean) => void;
}

const ConnectionContext = createContext<ConnectionContextValue | null>(null);

let activeSettings: GitConnectionSettings = loadSettings();

export function getActiveGitConnectionSettings(): GitConnectionSettings {
  return activeSettings;
}

export function setActiveGitConnectionSettingsForTest(next: Partial<GitConnectionSettings>) {
  activeSettings = { ...activeSettings, ...next };
}

export function ConnectionProvider({
  children,
  initialSettings,
}: {
  children: ReactNode;
  initialSettings?: Partial<GitConnectionSettings>;
}) {
  const [settings, setSettings] = useState<GitConnectionSettings>(() => {
    const base = loadSettings();
    const merged = initialSettings ? { ...base, ...initialSettings } : base;
    activeSettings = merged;
    return merged;
  });
  const [configOpen, setConfigOpen] = useState(false);

  useEffect(() => {
    activeSettings = settings;
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(settings));
    } catch {
      // ignore
    }
  }, [settings]);

  const updateSettings = useCallback((patch: Partial<GitConnectionSettings>) => {
    setSettings((prev) => {
      const next: GitConnectionSettings = {
        ...prev,
        ...patch,
        endpoint:
          patch.endpoint !== undefined ? patch.endpoint.trim().replace(/\/+$/, "") : prev.endpoint,
      };
      activeSettings = next;
      return next;
    });
  }, []);

  const resetSettings = useCallback(() => {
    activeSettings = DEFAULT_SETTINGS;
    setSettings(DEFAULT_SETTINGS);
  }, []);

  const value = useMemo(
    () => ({
      settings,
      updateSettings,
      resetSettings,
      configOpen,
      setConfigOpen,
    }),
    [settings, updateSettings, resetSettings, configOpen],
  );

  return <ConnectionContext.Provider value={value}>{children}</ConnectionContext.Provider>;
}

export function useConnection() {
  const ctx = useContext(ConnectionContext);
  if (!ctx) throw new Error("useConnection must be used within ConnectionProvider");
  return ctx;
}
