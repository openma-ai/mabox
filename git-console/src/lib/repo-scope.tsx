import { createContext, useContext, useMemo, useState, type ReactNode } from "react";

interface RepoScopeContextValue {
  /** Empty string means "All repos". */
  activeRepo: string;
  setActiveRepo: (repoId: string) => void;
}

const RepoScopeContext = createContext<RepoScopeContextValue>({
  activeRepo: "",
  setActiveRepo: () => {},
});

export function RepoScopeProvider({ children }: { children: ReactNode }) {
  const [activeRepo, setActiveRepo] = useState("");
  const value = useMemo(() => ({ activeRepo, setActiveRepo }), [activeRepo]);
  return <RepoScopeContext.Provider value={value}>{children}</RepoScopeContext.Provider>;
}

export function useRepoScope() {
  return useContext(RepoScopeContext);
}
