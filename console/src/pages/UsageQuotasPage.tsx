import { useQuery } from "@tanstack/react-query";
import { GaugeIcon } from "lucide-react";

import {
  ConsolePanel,
  EmptyState,
  KpiCard,
  MeterBar,
  Page,
  Skeleton,
} from "@/components/ConsoleSurface";
import { TagPill } from "@/components/StatusPill";
import { maboxApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { useTenantVisibility } from "@/lib/tenants";
import { formatBytes, formatDurationMs, formatMiB, formatNumber } from "@/lib/format";

function QuotaBar({
  label,
  used,
  limit,
  usedLabel,
  limitLabel,
}: {
  label: string;
  used: number;
  limit: number | null | undefined;
  usedLabel: string;
  limitLabel: string;
}) {
  const pct = limit && limit > 0 ? Math.min(100, Math.round((used / limit) * 100)) : 0;
  return (
    <div className="space-y-1.5 rounded-md border border-[var(--border-chrome)] bg-bg-sidebar p-3">
      <div className="flex items-center justify-between text-xs">
        <span className="text-fg-muted">{label}</span>
        <span className="font-mono text-fg">
          {usedLabel} <span className="text-fg-subtle">/ {limitLabel}</span>
        </span>
      </div>
      <MeterBar pct={limit ? pct : 0} />
    </div>
  );
}

export function UsageQuotasPage() {
  const { settings } = useConnection();
  const { showTenants } = useTenantVisibility();
  const tenantParam = settings.tenant || "default";
  const poll = settings.pollIntervalMs || false;

  const quotasQuery = useQuery({
    queryKey: ["quotas", settings.endpoint, settings.token, tenantParam],
    queryFn: ({ signal }) => maboxApi.getQuotas(tenantParam, signal),
    refetchInterval: poll,
  });

  const meteringQuery = useQuery({
    queryKey: ["metering", settings.endpoint, settings.token, settings.tenant],
    queryFn: ({ signal }) => maboxApi.getMetering(settings.tenant || undefined, signal),
    refetchInterval: poll,
  });

  const q = quotasQuery.data;
  const m = meteringQuery.data;

  return (
    <Page>
      <div className="mb-5 flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-fg">Usage &amp; Quotas</h1>
          <p className="mt-1 text-sm text-fg-muted">
            Compute metering (vCPU-s, memory GiB-s, storage, proxy egress) and live admission
            guardrails.
          </p>
        </div>
        {showTenants && <TagPill mono>tenant: {q?.tenant ?? tenantParam}</TagPill>}
      </div>

      <div className="space-y-5">
        <div className="console-kpi-row">
          <KpiCard
            label="Active vCPU-seconds"
            value={m ? formatNumber(m.total_active_vcpu_seconds, 1) : undefined}
          />
          <KpiCard
            label="Memory GiB-seconds"
            value={m ? formatNumber(m.total_active_memory_gib_seconds, 2) : undefined}
          />
          <KpiCard
            label="Paused storage"
            value={m ? formatBytes(m.total_paused_storage_bytes) : undefined}
          />
          <KpiCard
            label="Proxy egress"
            value={m ? formatBytes(m.total_proxy_egress_bytes) : undefined}
          />
        </div>

        <ConsolePanel
          title={showTenants ? `Tenant quotas (${q?.tenant ?? tenantParam})` : "Resource quotas"}
          description={
            q?.limits.rate_limit_rps
              ? `Rate limit: ${q.limits.rate_limit_rps} req/s (burst ${q.limits.rate_limit_burst ?? q.limits.rate_limit_rps}) · egress window ${formatDurationMs(q.limits.egress_window_ms)}`
              : `No rate limit configured · egress window ${formatDurationMs(q?.limits.egress_window_ms)}`
          }
        >
          {quotasQuery.isLoading ? (
            <div className="grid gap-3 p-4 sm:grid-cols-2 lg:grid-cols-3">
              {Array.from({ length: 5 }).map((_, i) => (
                <Skeleton key={i} className="h-16 w-full" />
              ))}
            </div>
          ) : !q ? (
            <div className="p-6">
              <EmptyState size="sm" icon={<GaugeIcon className="size-6" />} title="Quota data unavailable" />
            </div>
          ) : (
            <div className="grid gap-3 p-4 sm:grid-cols-2 lg:grid-cols-3">
              <QuotaBar
                label="Active sandboxes"
                used={q.usage.active_sandboxes}
                limit={q.limits.max_sandboxes}
                usedLabel={String(q.usage.active_sandboxes)}
                limitLabel={q.limits.max_sandboxes ? String(q.limits.max_sandboxes) : "unlimited"}
              />
              <QuotaBar
                label="Allocated disk"
                used={q.usage.allocated_disk_mib}
                limit={q.limits.max_disk_mib}
                usedLabel={formatMiB(q.usage.allocated_disk_mib)}
                limitLabel={q.limits.max_disk_mib ? formatMiB(q.limits.max_disk_mib) : "unlimited"}
              />
              <QuotaBar
                label="Concurrent builds"
                used={q.usage.concurrent_builds}
                limit={q.limits.max_concurrent_builds}
                usedLabel={String(q.usage.concurrent_builds)}
                limitLabel={
                  q.limits.max_concurrent_builds ? String(q.limits.max_concurrent_builds) : "unlimited"
                }
              />
              <QuotaBar
                label="Snapshot + volume storage"
                used={q.usage.storage_bytes}
                limit={q.limits.max_storage_bytes}
                usedLabel={formatBytes(q.usage.storage_bytes)}
                limitLabel={
                  q.limits.max_storage_bytes ? formatBytes(q.limits.max_storage_bytes) : "unlimited"
                }
              />
              <QuotaBar
                label="Rolling proxy egress"
                used={q.usage.egress_bytes}
                limit={q.limits.max_egress_bytes}
                usedLabel={formatBytes(q.usage.egress_bytes)}
                limitLabel={
                  q.limits.max_egress_bytes ? formatBytes(q.limits.max_egress_bytes) : "unlimited"
                }
              />
            </div>
          )}
        </ConsolePanel>

        {(showTenants || (m?.tenants.length ?? 0) > 1) && (
          <ConsolePanel
            title="Per-tenant breakdown"
            description="Aggregated compute and egress metrics across sandboxes."
          >
            {meteringQuery.isLoading ? (
              <div className="p-4">
                <Skeleton className="h-24 w-full" />
              </div>
            ) : (m?.tenants.length ?? 0) === 0 ? (
              <div className="p-6">
                <EmptyState
                  size="sm"
                  title="No metered activity yet"
                  body="Metering populates automatically as sandboxes run, pause, or route egress."
                />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[var(--border-chrome)] text-[11px] text-fg-subtle">
                      <th className="px-4 py-2 font-medium">Tenant</th>
                      <th className="px-3 py-2 font-medium">Sandboxes</th>
                      <th className="px-3 py-2 font-medium">vCPU-seconds</th>
                      <th className="px-3 py-2 font-medium">Mem GiB-seconds</th>
                      <th className="px-3 py-2 font-medium">Paused storage</th>
                      <th className="px-4 py-2 text-right font-medium">Proxy egress</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-chrome)]">
                    {m!.tenants.map((tu) => (
                      <tr key={tu.tenant} className="hover:bg-[var(--surface-row-hover)]">
                        <td className="px-4 py-2.5 font-mono font-medium text-fg">{tu.tenant}</td>
                        <td className="px-3 py-2.5 font-mono text-fg-muted">{tu.sandbox_count}</td>
                        <td className="px-3 py-2.5 font-mono text-fg-muted">
                          {formatNumber(tu.active_vcpu_seconds, 1)}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-fg-muted">
                          {formatNumber(tu.active_memory_gib_seconds, 2)}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-fg-muted">
                          {formatBytes(tu.paused_storage_bytes)}
                        </td>
                        <td className="px-4 py-2.5 text-right font-mono text-fg-muted">
                          {formatBytes(tu.proxy_egress_bytes)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </ConsolePanel>
        )}
      </div>
    </Page>
  );
}
