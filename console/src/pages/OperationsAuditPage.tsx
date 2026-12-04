import { useMemo, useState } from "react";
import { useNavigate } from "react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ClockIcon, PauseIcon, SearchIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ConsolePanel, EmptyState, Page, Skeleton } from "@/components/ConsoleSurface";
import { SelectFilterChip } from "@/components/FilterChip";
import { StatusPill, TagPill } from "@/components/StatusPill";
import { MaboxApiError, maboxApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { useTenantVisibility } from "@/lib/tenants";
import { formatTimestamp } from "@/lib/format";

export function OperationsAuditPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { settings } = useConnection();
  const { showTenants } = useTenantVisibility();

  const [search, setSearch] = useState("");
  const [actionFilter, setActionFilter] = useState("");
  const [phaseFilter, setPhaseFilter] = useState("");
  const [expandedAudit, setExpandedAudit] = useState<string | null>(null);

  const poll = settings.pollIntervalMs || false;

  const versionQuery = useQuery({
    queryKey: ["version", settings.endpoint],
    queryFn: ({ signal }) => maboxApi.getVersion(signal),
    staleTime: 30_000,
  });
  const auditStoreExplicitlyDisabled = versionQuery.data?.audit_store_enabled === false;

  const auditQuery = useQuery({
    queryKey: ["audit", settings.endpoint, settings.token, settings.tenant],
    queryFn: ({ signal }) => maboxApi.listAuditEvents(settings.tenant || undefined, signal),
    refetchInterval: poll,
    enabled: !auditStoreExplicitlyDisabled,
  });

  const auditStoreDisabled =
    auditStoreExplicitlyDisabled ||
    (auditQuery.error instanceof MaboxApiError && auditQuery.error.status === 501);

  const stateQuery = useQuery({
    queryKey: ["state", settings.endpoint, settings.token],
    queryFn: ({ signal }) => maboxApi.getState(signal),
    refetchInterval: poll,
  });

  const autopauseMutation = useMutation({
    mutationFn: () => maboxApi.reconcileAutopause(),
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ["state"] });
      void queryClient.invalidateQueries({ queryKey: ["audit"] });
      toast.success(`Autopause reconciled (${res.operations.length} operation(s))`);
    },
    onError: (err: Error) => toast.error(err.message),
  });

  const leasesMutation = useMutation({
    mutationFn: () => maboxApi.reconcileLeases(),
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ["state"] });
      void queryClient.invalidateQueries({ queryKey: ["audit"] });
      toast.success(`Expired leases reclaimed (${res.operations.length} operation(s))`);
    },
    onError: (err: Error) => toast.error(err.message),
  });

  const audits = useMemo(() => [...(auditQuery.data ?? [])].reverse(), [auditQuery.data]);
  const operations = useMemo(() => {
    const raw = [...(stateQuery.data?.operations ?? [])].reverse();
    return settings.tenant ? raw.filter((o) => o.tenant === settings.tenant) : raw;
  }, [stateQuery.data?.operations, settings.tenant]);

  const actionOptions = useMemo(() => {
    const counts = new Map<string, number>();
    for (const ev of audits) counts.set(ev.action, (counts.get(ev.action) ?? 0) + 1);
    return Array.from(counts.entries())
      .sort((a, b) => b[1] - a[1])
      .map(([value, count]) => ({ value, label: value, count }));
  }, [audits]);

  const phaseOptions = useMemo(() => {
    const counts = new Map<string, number>();
    for (const op of operations) counts.set(op.phase, (counts.get(op.phase) ?? 0) + 1);
    return Array.from(counts.entries()).map(([value, count]) => ({ value, label: value, count }));
  }, [operations]);

  const q = search.trim().toLowerCase();

  const filteredAudits = useMemo(
    () =>
      audits.filter((ev) => {
        if (actionFilter && ev.action !== actionFilter) return false;
        if (!q) return true;
        return (
          ev.action.toLowerCase().includes(q) ||
          ev.sandbox.toLowerCase().includes(q) ||
          ev.tenant.toLowerCase().includes(q) ||
          ev.actor.toLowerCase().includes(q)
        );
      }),
    [audits, actionFilter, q],
  );

  const filteredOps = useMemo(
    () =>
      operations.filter((op) => {
        if (phaseFilter && op.phase !== phaseFilter) return false;
        if (!q) return true;
        return (
          op.id.toLowerCase().includes(q) ||
          op.kind.toLowerCase().includes(q) ||
          op.sandbox.toLowerCase().includes(q) ||
          op.tenant.toLowerCase().includes(q) ||
          (op.error ?? "").toLowerCase().includes(q)
        );
      }),
    [operations, phaseFilter, q],
  );

  return (
    <Page>
      <div className="mb-5 flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-fg">Operations &amp; Audit</h1>
          <p className="mt-1 text-sm text-fg-muted">
            Durable control-plane operation log, tamper-evident audit stream, and reaper
            reconcilers.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            loading={autopauseMutation.isPending}
            onClick={() => autopauseMutation.mutate()}
          >
            <PauseIcon className="size-3.5" />
            Reconcile autopause
          </Button>
          <Button
            variant="outline"
            size="sm"
            loading={leasesMutation.isPending}
            onClick={() => leasesMutation.mutate()}
          >
            <ClockIcon className="size-3.5" />
            Reclaim expired leases
          </Button>
        </div>
      </div>

      <Tabs defaultValue="audit">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <TabsList className="w-auto border-b-0">
            <TabsTrigger value="audit">Audit trail ({filteredAudits.length})</TabsTrigger>
            <TabsTrigger value="operations">Operations ({filteredOps.length})</TabsTrigger>
          </TabsList>

          <div className="flex items-center gap-2">
            <div className="relative flex w-60 items-center">
              <SearchIcon className="pointer-events-none absolute left-2.5 size-3.5 text-fg-subtle" />
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter sandbox, action, id…"
                className="h-[var(--control-h)] w-full rounded-md border border-[var(--pill-border)] bg-bg-sidebar pr-2.5 pl-8 text-sm text-fg placeholder:text-fg-subtle outline-none focus:border-border-strong"
              />
            </div>
          </div>
        </div>

        <TabsContent value="audit" className="space-y-3">
          <div className="flex items-center gap-2">
            <SelectFilterChip
              label="Action"
              value={actionFilter}
              options={actionOptions}
              onChange={setActionFilter}
            />
          </div>

          <ConsolePanel title="Audit events">
            {auditStoreDisabled ? (
              <div className="p-6">
                <EmptyState
                  size="sm"
                  title="Audit store is disabled"
                  body="This control plane is running with MABOX_AUDIT_STORE=disabled. Configure MABOX_AUDIT_DATABASE_DSN or MABOX_AUDIT_SQLITE_PATH to enable isolated audit storage."
                />
              </div>
            ) : auditQuery.isLoading ? (
              <div className="space-y-2 p-4">
                <Skeleton className="h-8 w-full" />
                <Skeleton className="h-8 w-full" />
              </div>
            ) : filteredAudits.length === 0 ? (
              <div className="p-6">
                <EmptyState size="sm" title="No audit events match" />
              </div>
            ) : (
              <div className="divide-y divide-[var(--border-chrome)]">
                {filteredAudits.slice(0, 150).map((ev) => {
                  const isOpen = expandedAudit === ev.event_id;
                  return (
                    <div key={ev.event_id} className="px-4 py-2.5 text-xs">
                      <div
                        className="flex cursor-pointer flex-wrap items-center justify-between gap-2"
                        onClick={() => setExpandedAudit(isOpen ? null : ev.event_id)}
                      >
                        <div className="flex min-w-0 items-center gap-2">
                          <TagPill mono>{ev.action}</TagPill>
                          {ev.sandbox && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                navigate(
                                  `/sandboxes/${encodeURIComponent(ev.tenant)}/${encodeURIComponent(ev.sandbox)}`,
                                );
                              }}
                              className="font-mono text-fg hover:underline cursor-pointer"
                            >
                              {showTenants || ev.tenant !== "default"
                                ? `${ev.tenant}/${ev.sandbox}`
                                : ev.sandbox}
                            </button>
                          )}
                          <span className="text-fg-subtle">by {ev.actor}</span>
                        </div>
                        <span className="font-mono text-[11px] text-fg-subtle">
                          {formatTimestamp(ev.at_unix_ms)}
                        </span>
                      </div>
                      {isOpen && (
                        <pre className="console-detail-code-block mt-2 max-h-48 text-[11px]">
                          {JSON.stringify(
                            {
                              event_id: ev.event_id,
                              operation_id: ev.operation_id,
                              details: ev.details,
                            },
                            null,
                            2,
                          )}
                        </pre>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </ConsolePanel>
        </TabsContent>

        <TabsContent value="operations" className="space-y-3">
          <div className="flex items-center gap-2">
            <SelectFilterChip
              label="Phase"
              value={phaseFilter}
              options={phaseOptions}
              onChange={setPhaseFilter}
            />
          </div>

          <ConsolePanel title="Durable operations">
            {stateQuery.isLoading ? (
              <div className="space-y-2 p-4">
                <Skeleton className="h-8 w-full" />
                <Skeleton className="h-8 w-full" />
              </div>
            ) : filteredOps.length === 0 ? (
              <div className="p-6">
                <EmptyState size="sm" title="No operations match" />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[var(--border-chrome)] text-[11px] text-fg-subtle">
                      <th className="px-4 py-2 font-medium">Operation ID</th>
                      <th className="px-3 py-2 font-medium">Kind</th>
                      <th className="px-3 py-2 font-medium">Phase</th>
                      <th className="px-3 py-2 font-medium">Sandbox</th>
                      <th className="px-3 py-2 font-medium">Gen / Fence</th>
                      <th className="px-4 py-2 font-medium">Error</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-chrome)]">
                    {filteredOps.slice(0, 150).map((op) => (
                      <tr
                        key={op.id}
                        className="transition-colors hover:bg-[var(--surface-row-hover)]"
                      >
                        <td className="px-4 py-2 font-mono text-fg-muted">{op.id}</td>
                        <td className="px-3 py-2 font-mono text-fg">{op.kind}</td>
                        <td className="px-3 py-2">
                          <StatusPill status={op.phase} />
                        </td>
                        <td className="px-3 py-2 font-mono">
                          <button
                            type="button"
                            onClick={() =>
                              navigate(
                                `/sandboxes/${encodeURIComponent(op.tenant)}/${encodeURIComponent(op.sandbox)}`,
                              )
                            }
                            className="text-fg hover:underline cursor-pointer"
                          >
                            {showTenants || op.tenant !== "default"
                              ? `${op.tenant}/${op.sandbox}`
                              : op.sandbox}
                          </button>
                        </td>
                        <td className="px-3 py-2 font-mono text-fg-subtle">
                          g{op.generation} / f{op.fence_token}
                        </td>
                        <td className="max-w-xs truncate px-4 py-2 text-danger" title={op.error ?? ""}>
                          {op.error ?? "–"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </ConsolePanel>
        </TabsContent>
      </Tabs>
    </Page>
  );
}
