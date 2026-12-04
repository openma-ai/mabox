import { useState } from "react";
import { useNavigate } from "react-router";
import { useQuery } from "@tanstack/react-query";
import {
  ArrowRightIcon,
  CheckIcon,
  CopyIcon,
  PlusIcon,
  ServerIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  ConsolePanel,
  DashboardLayout,
  EmptyState,
  KpiCard,
  MeterBar,
  Skeleton,
} from "@/components/ConsoleSurface";
import { StatusPill, TagPill } from "@/components/StatusPill";
import { maboxApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { formatMiB, formatRelativeTime } from "@/lib/format";
import { CreateSandboxDialog } from "./sandboxes/CreateSandboxDialog";

export function Dashboard() {
  const navigate = useNavigate();
  const { settings } = useConnection();
  const [createOpen, setCreateOpen] = useState(false);
  const [copied, setCopied] = useState<string | null>(null);

  const poll = settings.pollIntervalMs || false;

  const stateQuery = useQuery({
    queryKey: ["state", settings.endpoint, settings.token],
    queryFn: ({ signal }) => maboxApi.getState(signal),
    refetchInterval: poll,
  });

  const nodesQuery = useQuery({
    queryKey: ["nodes", settings.endpoint, settings.token],
    queryFn: ({ signal }) => maboxApi.listNodes(signal),
    refetchInterval: poll,
  });

  const templatesQuery = useQuery({
    queryKey: ["templates", settings.endpoint, settings.token, settings.tenant],
    queryFn: ({ signal }) => maboxApi.listTemplates(settings.tenant || undefined, signal),
    refetchInterval: poll,
  });

  const volumesQuery = useQuery({
    queryKey: ["volumes", settings.endpoint, settings.token, settings.tenant],
    queryFn: ({ signal }) => maboxApi.listVolumes(settings.tenant || undefined, signal),
    refetchInterval: poll,
  });

  const checkpointsQuery = useQuery({
    queryKey: ["checkpoints", settings.endpoint, settings.token, settings.tenant],
    queryFn: ({ signal }) =>
      maboxApi.listCheckpoints({ tenant: settings.tenant || undefined }, signal),
    refetchInterval: poll,
  });

  const versionQuery = useQuery({
    queryKey: ["version", settings.endpoint],
    queryFn: ({ signal }) => maboxApi.getVersion(signal),
  });

  const auditQuery = useQuery({
    queryKey: ["audit", settings.endpoint, settings.token, settings.tenant],
    queryFn: ({ signal }) => maboxApi.listAuditEvents(settings.tenant || undefined, signal),
    refetchInterval: poll,
    enabled: versionQuery.data?.audit_store_enabled !== false,
  });

  const allSandboxes = stateQuery.data?.sandboxes ?? [];
  const sandboxes = settings.tenant
    ? allSandboxes.filter((s) => s.tenant === settings.tenant)
    : allSandboxes;

  const runningSandboxes = sandboxes.filter((s) => s.observed === "Running");
  const pausedSandboxes = sandboxes.filter((s) => s.observed === "Paused");
  const nodes = nodesQuery.data ?? [];
  const schedulableNodes = nodes.filter((n) => n.schedulable);
  const templates = templatesQuery.data ?? [];
  const readyTemplates = templates.filter((t) => t.status === "ready");
  const volumes = volumesQuery.data ?? [];
  const attachedVolumes = volumes.filter((v) => v.status === "attached");
  const checkpoints = checkpointsQuery.data ?? [];

  const totalCapCpu = nodes.reduce((sum, n) => sum + n.capacity_cpu, 0);
  const totalAllocCpu = nodes.reduce((sum, n) => sum + n.allocated_cpu, 0);
  const totalCapMem = nodes.reduce((sum, n) => sum + n.capacity_memory_mib, 0);
  const totalAllocMem = nodes.reduce((sum, n) => sum + n.allocated_memory_mib, 0);
  const auditCount =
    versionQuery.data?.audit_store_enabled === false
      ? null
      : (auditQuery.data?.length ?? stateQuery.data?.audit_events?.length ?? 0);

  const recentSandboxes = [...sandboxes]
    .sort((a, b) => (b.last_activity_unix_ms || 0) - (a.last_activity_unix_ms || 0))
    .slice(0, 7);

  const copyCmd = async (cmd: string, key: string) => {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopied(key);
      toast.success("Command copied");
      window.setTimeout(() => setCopied(null), 1500);
    } catch {
      toast.error("Copy failed");
    }
  };

  const version = versionQuery.data;

  return (
    <>
      <DashboardLayout
        intro={
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h1>mabox control plane</h1>
                {version && (
                  <TagPill mono>
                    {version.release_id || `v${version.version}`}
                  </TagPill>
                )}
              </div>
              <p>
                Strongly isolated microVM sandboxes, OCI templates, durable checkpoints, and
                worker fleets.
              </p>
            </div>

            <div className="flex items-center gap-2">
              <Button variant="outline" onClick={() => navigate("/templates")}>
                Build template
              </Button>
              <Button onClick={() => setCreateOpen(true)}>
                <PlusIcon className="size-3.5" />
                Launch sandbox
              </Button>
            </div>
          </div>
        }
        kpis={
          <>
            <KpiCard
              label="Running sandboxes"
              value={stateQuery.isLoading ? undefined : runningSandboxes.length}
              sub={
                stateQuery.data
                  ? `${pausedSandboxes.length} paused · ${sandboxes.length} total`
                  : undefined
              }
              onClick={() => navigate("/sandboxes")}
            />
            <KpiCard
              label="Worker nodes"
              value={nodesQuery.isLoading ? undefined : schedulableNodes.length}
              sub={nodesQuery.data ? `${nodes.length} registered` : undefined}
              onClick={() => navigate("/nodes")}
            />
            <KpiCard
              label="OCI templates"
              value={templatesQuery.isLoading ? undefined : readyTemplates.length}
              sub={templatesQuery.data ? `${templates.length} total` : undefined}
              onClick={() => navigate("/templates")}
            />
            <KpiCard
              label="Persistent volumes"
              value={volumesQuery.isLoading ? undefined : volumes.length}
              sub={volumesQuery.data ? `${attachedVolumes.length} attached` : undefined}
              onClick={() => navigate("/volumes")}
            />
          </>
        }
        secondary={
          <div className="console-secondary-stats">
            <button
              type="button"
              className="console-secondary-stat cursor-pointer"
              onClick={() => navigate("/nodes")}
            >
              <span>vCPU allocated</span>
              <strong>
                {totalAllocCpu} / {totalCapCpu || "–"}
              </strong>
            </button>
            <button
              type="button"
              className="console-secondary-stat cursor-pointer"
              onClick={() => navigate("/nodes")}
            >
              <span>Memory allocated</span>
              <strong>
                {formatMiB(totalAllocMem)} / {totalCapMem ? formatMiB(totalCapMem) : "–"}
              </strong>
            </button>
            <button
              type="button"
              className="console-secondary-stat cursor-pointer"
              onClick={() => navigate("/checkpoints")}
            >
              <span>Checkpoints</span>
              <strong>{checkpoints.length}</strong>
            </button>
            <button
              type="button"
              className="console-secondary-stat cursor-pointer"
              onClick={() => navigate("/operations")}
            >
              <span>Audit events</span>
              <strong>{auditCount ?? "off"}</strong>
            </button>
          </div>
        }
      >
        <ConsolePanel
          title="Recent sandboxes"
          description="Live microVM instances ordered by most recent guest activity."
          action={
            <Button variant="ghost" size="sm" onClick={() => navigate("/sandboxes")}>
              View all
              <ArrowRightIcon className="size-3.5" />
            </Button>
          }
        >
          {stateQuery.isLoading ? (
            <div className="divide-y divide-[var(--border-chrome)]">
              {Array.from({ length: 5 }).map((_, i) => (
                <div key={i} className="flex h-10 items-center gap-3 px-4">
                  <Skeleton className="h-3 w-40" />
                  <Skeleton className="ml-auto h-3 w-16" />
                </div>
              ))}
            </div>
          ) : recentSandboxes.length === 0 ? (
            <div className="p-4">
              <EmptyState
                size="sm"
                title="No sandboxes running yet"
                body="Launch your first isolated microVM from the console or via mabox CLI."
                action={
                  <Button size="sm" onClick={() => setCreateOpen(true)}>
                    <PlusIcon className="size-3.5" />
                    Launch sandbox
                  </Button>
                }
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-[var(--border-chrome)] text-[11px] font-medium text-fg-subtle">
                    <th className="px-3.5 py-2 font-medium">Sandbox</th>
                    <th className="px-3 py-2 font-medium">State</th>
                    <th className="px-3 py-2 font-medium">Shape</th>
                    <th className="px-3 py-2 font-medium">Node</th>
                    <th className="px-3.5 py-2 text-right font-medium">Activity</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-chrome)]">
                  {recentSandboxes.map((sb) => (
                    <tr
                      key={`${sb.tenant}/${sb.sandbox}`}
                      onClick={() =>
                        navigate(
                          `/sandboxes/${encodeURIComponent(sb.tenant)}/${encodeURIComponent(sb.sandbox)}`,
                        )
                      }
                      className="cursor-pointer transition-colors hover:bg-[var(--surface-row-hover)]"
                    >
                      <td className="px-3.5 py-2.5">
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-medium text-fg">{sb.sandbox}</span>
                          {sb.policy.profile && <TagPill>{sb.policy.profile}</TagPill>}
                        </div>
                      </td>
                      <td className="px-3 py-2.5">
                        <StatusPill status={sb.observed} />
                      </td>
                      <td className="px-3 py-2.5 font-mono text-xs text-fg-muted">
                        {sb.spec.vcpu_count} vCPU · {formatMiB(sb.spec.memory_mib)}
                      </td>
                      <td className="px-3 py-2.5 font-mono text-xs text-fg-muted">
                        {sb.assigned_node ?? "unassigned"}
                      </td>
                      <td className="px-3.5 py-2.5 text-right text-xs text-fg-subtle">
                        {formatRelativeTime(sb.last_activity_unix_ms)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </ConsolePanel>

        <div className="flex flex-col gap-3">
          <ConsolePanel
            title="Worker fleet"
            description="Live capacity, overcommit, and physical RAM pressure."
            action={
              <Button variant="ghost" size="sm" onClick={() => navigate("/nodes")}>
                Fleet
                <ArrowRightIcon className="size-3.5" />
              </Button>
            }
          >
            {nodesQuery.isLoading ? (
              <div className="space-y-3 p-4">
                <Skeleton className="h-12 w-full" />
                <Skeleton className="h-12 w-full" />
              </div>
            ) : nodes.length === 0 ? (
              <div className="p-4">
                <EmptyState
                  size="sm"
                  icon={<ServerIcon className="size-6" />}
                  title="No worker nodes registered"
                  body="Start mabox dev or connect a mabox-node-agent worker."
                />
              </div>
            ) : (
              <div className="divide-y divide-[var(--border-chrome)]">
                {nodes.slice(0, 5).map((node) => {
                  const cpuPct = node.capacity_cpu
                    ? Math.round((node.allocated_cpu / node.capacity_cpu) * 100)
                    : 0;
                  const memPct = node.capacity_memory_mib
                    ? Math.round((node.allocated_memory_mib / node.capacity_memory_mib) * 100)
                    : 0;
                  return (
                    <div
                      key={node.id}
                      onClick={() => navigate("/nodes")}
                      className="cursor-pointer space-y-2 px-4 py-3 transition-colors hover:bg-[var(--surface-row-hover)]"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex min-w-0 items-center gap-2">
                          <span className="truncate font-mono text-xs font-medium text-fg">
                            {node.id}
                          </span>
                          <TagPill mono>{node.pool}</TagPill>
                        </div>
                        <StatusPill
                          status={node.preempting ? "preempting" : node.lifecycle_state}
                        />
                      </div>

                      <div className="grid grid-cols-2 gap-3 text-[11px]">
                        <div className="space-y-1">
                          <div className="flex justify-between text-fg-subtle">
                            <span>CPU</span>
                            <span className="font-mono text-fg-muted">
                              {node.allocated_cpu}/{node.capacity_cpu}
                            </span>
                          </div>
                          <MeterBar pct={cpuPct} />
                        </div>
                        <div className="space-y-1">
                          <div className="flex justify-between text-fg-subtle">
                            <span>Memory</span>
                            <span className="font-mono text-fg-muted">
                              {formatMiB(node.allocated_memory_mib)}/{formatMiB(node.capacity_memory_mib)}
                            </span>
                          </div>
                          <MeterBar pct={memPct} />
                        </div>
                      </div>

                      <div className="flex items-center justify-between text-[11px] text-fg-subtle">
                        <span>{node.active_sandboxes} active sandbox(es)</span>
                        <span className="font-mono">
                          host RAM {node.host_memory_used_pct}% ·{" "}
                          {formatRelativeTime(node.last_heartbeat_unix_ms)}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </ConsolePanel>

          <ConsolePanel
            title="CLI quickstart"
            description="Same HTTP contract locally and in production clusters."
          >
            <div className="console-quickstart-step">
              <div>
                <div className="console-step-index">01 · LOCAL</div>
                <div className="console-step-title">Start dev node</div>
              </div>
              <div className="console-step-body">
                <p>Boot embedded SQLite control plane + native microVM runtime.</p>
                <button
                  type="button"
                  className="console-copy-control"
                  onClick={() => void copyCmd("mabox dev", "dev")}
                >
                  <span>mabox dev</span>
                  {copied === "dev" ? (
                    <CheckIcon className="size-3.5 text-success" />
                  ) : (
                    <CopyIcon className="size-3.5 text-fg-subtle" />
                  )}
                </button>
              </div>
            </div>
            <div className="console-quickstart-step">
              <div>
                <div className="console-step-index">02 · RUN</div>
                <div className="console-step-title">Ephemeral exec</div>
              </div>
              <div className="console-step-body">
                <p>Launch a microVM, run a command over vsock, and auto-destroy.</p>
                <button
                  type="button"
                  className="console-copy-control"
                  onClick={() => void copyCmd('mabox run -- uname -a', "run")}
                >
                  <span>mabox run -- uname -a</span>
                  {copied === "run" ? (
                    <CheckIcon className="size-3.5 text-success" />
                  ) : (
                    <CopyIcon className="size-3.5 text-fg-subtle" />
                  )}
                </button>
              </div>
            </div>
          </ConsolePanel>
        </div>
      </DashboardLayout>

      <CreateSandboxDialog open={createOpen} onOpenChange={setCreateOpen} />
    </>
  );
}
