import { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";

import { maboxApi } from "./api";
import { useConnection, type TenantMode } from "./connection";
import type { ControlState } from "./types";

export const DEFAULT_TENANT = "default";

/**
 * Extracts distinct non-empty tenant IDs observed in cluster control state.
 * Always returns a sorted array (without fabricating "default" if empty).
 */
export function collectObservedTenants(state?: ControlState | null): string[] {
  if (!state) return [];
  const seen = new Set<string>();
  const add = (tenant?: string | null) => {
    const trimmed = tenant?.trim();
    if (trimmed) seen.add(trimmed);
  };
  for (const s of state.sandboxes ?? []) add(s.tenant);
  for (const t of state.templates ?? []) add(t.tenant);
  for (const v of state.volumes ?? []) add(v.tenant);
  for (const c of state.checkpoints ?? []) add(c.tenant);
  for (const a of state.audit_events ?? []) add(a.tenant);
  return Array.from(seen).sort();
}

/**
 * Multi-tenancy is optional in mabox: when `mode` is `"auto"` (the default),
 * single-tenant clusters that only use `"default"` stay free of tenant UI chrome.
 * Tenant controls reveal automatically as soon as any non-default tenant appears,
 * an explicit tenant scope is configured, or the user opts in via `"on"`.
 */
export function isMultiTenantVisible(
  mode: TenantMode,
  activeTenant: string,
  observedTenants: readonly string[],
): boolean {
  if (mode === "on") return true;
  if (mode === "off") return false;
  const trimmedActive = activeTenant.trim();
  if (trimmedActive.length > 0 && trimmedActive !== DEFAULT_TENANT) {
    return true;
  }
  const unique = new Set<string>();
  for (const raw of observedTenants) {
    const t = raw.trim();
    if (!t) continue;
    if (t !== DEFAULT_TENANT) return true;
    unique.add(t);
  }
  return unique.size > 1;
}

export function useTenantVisibility() {
  const { settings } = useConnection();
  const stateQuery = useQuery({
    queryKey: ["state", settings.endpoint, settings.token],
    queryFn: ({ signal }) => maboxApi.getState(signal),
    refetchInterval: settings.pollIntervalMs || false,
  });

  const observedTenants = useMemo(
    () => collectObservedTenants(stateQuery.data),
    [stateQuery.data],
  );

  const tenants = useMemo(() => {
    const set = new Set<string>([DEFAULT_TENANT, ...observedTenants]);
    if (settings.tenant) set.add(settings.tenant);
    return Array.from(set).sort();
  }, [observedTenants, settings.tenant]);

  const showTenants = isMultiTenantVisible(
    settings.tenantMode,
    settings.tenant,
    observedTenants,
  );

  return {
    showTenants,
    tenants,
    observedTenants,
    tenantMode: settings.tenantMode,
    activeTenant: settings.tenant,
  };
}
