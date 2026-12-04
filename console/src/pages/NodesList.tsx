import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowDownUpIcon,
  CheckCircle2Icon,
  LayersIcon,
  PauseCircleIcon,
  PlayCircleIcon,
  ScaleIcon,
  ServerIcon,
  ShieldAlertIcon,
  SparklesIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { ConsolePanel, EmptyState, MeterBar, Page, Skeleton } from "@/components/ConsoleSurface";
import { StatusPill, TagPill } from "@/components/StatusPill";
import { MaboxApiError, maboxApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { formatMiB, formatRelativeTime } from "@/lib/format";
import type { NodeCapacityView } from "@/lib/types";

export function NodesList() {
  const queryClient = useQueryClient();
  const { settings } = useConnection();
  const [dryRun, setDryRun] = useState(true);
  const [reportTitle, setReportTitle] = useState<string | null>(null);
  const [reportData, setReportData] = useState<unknown>(null);

  const poll = settings.pollIntervalMs || false;

  const nodesQuery = useQuery({
    queryKey: ["nodes", settings.endpoint, settings.token],
    queryFn: ({ signal }) => maboxApi.listNodes(signal),
    refetchInterval: poll,
  });

  const edgesQuery = useQuery({
    queryKey: ["edges", settings.endpoint, settings.token],
    queryFn: ({ signal }) => maboxApi.listEdges(undefined, signal),
    refetchInterval: poll,
  });

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ["nodes"] });
    void queryClient.invalidateQueries({ queryKey: ["state"] });
  };

  const nodeLifecycleMutation = useMutation({
    mutationFn: async (input: { kind: "cordon" | "uncordon" | "drain"; node: NodeCapacityView }) => {
      if (input.kind === "cordon") return maboxApi.cordonNode(input.node.id, "console");
      if (input.kind === "uncordon") return maboxApi.uncordonNode(input.node.id);
      return maboxApi.drainNode(input.node.id, { reason: "console drain", dryRun });
    },
    onSuccess: (res, vars) => {
      invalidate();
      if (vars.kind === "drain") {
        setReportTitle(`Drain ${vars.node.id}${dryRun ? " (dry run)" : ""}`);
        setReportData(res);
      }
      toast.success(`${vars.kind} completed on ${vars.node.id}`);
    },
    onError: (err: Error) => toast.error(err.message),
  });

  const fleetMutation = useMutation({
    mutationFn: async (kind: "defrag" | "rebalance" | "claim" | "autoscaler") => {
      if (kind === "defrag") return maboxApi.defragNodes(dryRun);
      if (kind === "rebalance") return maboxApi.rebalanceNodes(dryRun);
      if (kind === "claim") return maboxApi.claimPending();
      return maboxApi.reconcileAutoscaler(dryRun);
    },
    onSuccess: (res, kind) => {
      invalidate();
      setReportTitle(`Fleet ${kind}${kind !== "claim" && dryRun ? " (dry run)" : ""}`);
      setReportData(res);
      toast.success(`Fleet ${kind} finished`);
    },
    onError: (err: Error) => toast.error(err.message),
  });

  const nodes = nodesQuery.data ?? [];
  const edges = edgesQuery.data ?? [];
  const isForbidden =
    edgesQuery.error instanceof MaboxApiError && edgesQuery.error.status === 403;

  return (
    <Page>
      <div className="mb-5 flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-fg">Nodes & Fleet</h1>
          <p className="mt-1 text-sm text-fg-muted">
            Oversubscription-aware worker capacity, physical RAM guardrails, lifecycle drains, and
            edge proxy tunnels.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <label className="inline-flex h-[var(--control-h)] cursor-pointer items-center gap-2 rounded-md border border-[var(--pill-border)] bg-[var(--pill-bg)] px-2.5 text-xs text-fg-muted">
            <input
              type="checkbox"
              checked={dryRun}
              onChange={(e) => setDryRun(e.target.checked)}
              className="accent-fg"
            />
            Dry run
          </label>
          <Button
            variant="outline"
            size="sm"
            loading={fleetMutation.isPending}
            onClick={() => fleetMutation.mutate("rebalance")}
          >
            <ScaleIcon className="size-3.5" />
            Rebalance
          </Button>
          <Button
            variant="outline"
            size="sm"
            loading={fleetMutation.isPending}
            onClick={() => fleetMutation.mutate("defrag")}
          >
            <ArrowDownUpIcon className="size-3.5" />
            Defrag
          </Button>
          <Button
            variant="outline"
            size="sm"
            loading={fleetMutation.isPending}
            onClick={() => fleetMutation.mutate("claim")}
          >
            <SparklesIcon className="size-3.5" />
            Claim pending
          </Button>
          <Button
            variant="outline"
            size="sm"
            loading={fleetMutation.isPending}
            onClick={() => fleetMutation.mutate("autoscaler")}
          >
            Autoscaler
          </Button>
        </div>
      </div>

      <div className="space-y-4">
        <ConsolePanel
          title={`Worker nodes (${nodes.length})`}
          description="Live heartbeat telemetry, comfort-zone vs overcommit headroom, and cached artifact counts."
        >
          {nodesQuery.isLoading ? (
            <div className="space-y-3 p-4">
              <Skeleton className="h-20 w-full" />
              <Skeleton className="h-20 w-full" />
            </div>
          ) : nodes.length === 0 ? (
            <div className="p-6">
              <EmptyState
                size="md"
                icon={<ServerIcon className="size-7" />}
                title="No worker nodes registered"
                body="Start mabox dev locally or connect mabox-node-agent workers via /v1/node/poll."
              />
            </div>
          ) : (
            <div className="divide-y divide-[var(--border-chrome)]">
              {nodes.map((node) => {
                const cpuPct = node.capacity_cpu
                  ? Math.round((node.allocated_cpu / node.capacity_cpu) * 100)
                  : 0;
                const memPct = node.capacity_memory_mib
                  ? Math.round((node.allocated_memory_mib / node.capacity_memory_mib) * 100)
                  : 0;
                return (
                  <div key={node.id} className="space-y-3 p-4">
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-sm font-semibold text-fg">{node.id}</span>
                        <StatusPill
                          status={node.preempting ? "preempting" : node.lifecycle_state}
                        />
                        <TagPill mono>pool:{node.pool}</TagPill>
                        {node.release_id && <TagPill mono>{node.release_id}</TagPill>}
                        {node.reattach_capable && <TagPill mono>shim-reattach</TagPill>}
                        {node.overcommitted && (
                          <span className="rounded bg-warning-subtle px-1.5 py-0.5 font-mono text-[10px] text-warning">
                            overcommitted
                          </span>
                        )}
                      </div>

                      <div className="flex items-center gap-1.5">
                        {node.lifecycle_state === "active" ? (
                          <Button
                            variant="outline"
                            size="xs"
                            loading={nodeLifecycleMutation.isPending}
                            onClick={() =>
                              nodeLifecycleMutation.mutate({ kind: "cordon", node })
                            }
                          >
                            <PauseCircleIcon className="size-3" />
                            Cordon
                          </Button>
                        ) : (
                          <Button
                            variant="outline"
                            size="xs"
                            loading={nodeLifecycleMutation.isPending}
                            onClick={() =>
                              nodeLifecycleMutation.mutate({ kind: "uncordon", node })
                            }
                          >
                            <PlayCircleIcon className="size-3" />
                            Uncordon
                          </Button>
                        )}
                        <Button
                          variant="destructive"
                          size="xs"
                          loading={nodeLifecycleMutation.isPending}
                          onClick={() =>
                            nodeLifecycleMutation.mutate({ kind: "drain", node })
                          }
                        >
                          Drain
                        </Button>
                      </div>
                    </div>

                    <div className="grid gap-4 md:grid-cols-3">
                      <div className="space-y-1">
                        <div className="flex justify-between text-xs">
                          <span className="text-fg-subtle">vCPU allocation</span>
                          <span className="font-mono text-fg">
                            {node.allocated_cpu} / {node.capacity_cpu}
                            {node.physical_cpu ? ` (phys ${node.physical_cpu})` : ""}
                          </span>
                        </div>
                        <MeterBar pct={cpuPct} />
                      </div>

                      <div className="space-y-1">
                        <div className="flex justify-between text-xs">
                          <span className="text-fg-subtle">Guest memory</span>
                          <span className="font-mono text-fg">
                            {formatMiB(node.allocated_memory_mib)} /{" "}
                            {formatMiB(node.capacity_memory_mib)}
                          </span>
                        </div>
                        <MeterBar pct={memPct} />
                      </div>

                      <div className="space-y-1">
                        <div className="flex justify-between text-xs">
                          <span className="text-fg-subtle">Host physical RAM</span>
                          <span className="font-mono text-fg">
                            {node.host_memory_used_pct}%
                            {node.physical_memory_mib
                              ? ` of ${formatMiB(node.physical_memory_mib)}`
                              : ""}
                          </span>
                        </div>
                        <MeterBar
                          pct={node.host_memory_used_pct}
                          tone={
                            node.host_memory_used_pct >= 90
                              ? "danger"
                              : node.host_memory_used_pct >= 75
                                ? "warning"
                                : "info"
                          }
                        />
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-fg-subtle">
                      <span>
                        Active sandboxes:{" "}
                        <strong className="font-mono text-fg-muted">
                          {node.active_sandboxes}
                        </strong>
                      </span>
                      <span>
                        Live ingress:{" "}
                        <strong className="font-mono text-fg-muted">
                          {node.active_ingress_count}
                        </strong>
                      </span>
                      <span>
                        Cached artifacts:{" "}
                        <strong className="font-mono text-fg-muted">
                          {node.cached_artifacts?.length ?? 0}
                        </strong>
                      </span>
                      {(node.supported_compat_classes?.length ?? 0) > 0 && (
                        <span className="inline-flex items-center gap-1">
                          <LayersIcon className="size-3" />
                          <span className="font-mono text-fg-muted">
                            {node.supported_compat_classes!.join(", ")}
                          </span>
                        </span>
                      )}
                      <span className="ml-auto font-mono">
                        heartbeat {formatRelativeTime(node.last_heartbeat_unix_ms)}
                      </span>
                    </div>

                    {node.drain_reason && (
                      <div className="rounded border border-warning/25 bg-warning-subtle px-2.5 py-1.5 text-xs text-warning">
                        Drain reason: {node.drain_reason}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </ConsolePanel>

        <ConsolePanel
          title={`Edge proxies (${edges.length})`}
          description="Healthy mabox-edge-proxy reverse tunnels serving direct exec/fs/preview ingress."
        >
          {isForbidden ? (
            <div className="flex items-center gap-2 p-4 text-xs text-fg-muted">
              <ShieldAlertIcon className="size-4 text-warning" />
              Edge fleet inspection requires an admin API token.
            </div>
          ) : edges.length === 0 ? (
            <div className="p-4 text-xs text-fg-subtle">
              No edge proxy instances currently registered (normal for local mabox dev).
            </div>
          ) : (
            <div className="divide-y divide-[var(--border-chrome)]">
              {edges.map((edge) => (
                <div
                  key={edge.edge_id}
                  className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs"
                >
                  <div className="flex items-center gap-2">
                    <CheckCircle2Icon className="size-3.5 text-success" />
                    <span className="font-mono font-medium text-fg">{edge.edge_id}</span>
                    <TagPill mono>{edge.pool}</TagPill>
                  </div>
                  <div className="flex flex-wrap items-center gap-4 font-mono text-fg-muted">
                    <span>tunnel {edge.tunnel_addr}</span>
                    {edge.public_addr && <span>public {edge.public_addr}</span>}
                    <span>{edge.connected_workers} workers</span>
                    <span className="text-fg-subtle">
                      {formatRelativeTime(edge.last_heartbeat_unix_ms)}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </ConsolePanel>
      </div>

      <Dialog open={reportTitle !== null} onOpenChange={(o) => !o && setReportTitle(null)}>
        <DialogContent className="max-w-xl">
          <DialogHeader>
            <DialogTitle>{reportTitle}</DialogTitle>
            <DialogDescription>Control-plane execution report</DialogDescription>
          </DialogHeader>
          <DialogBody>
            <pre className="console-detail-code-block">{JSON.stringify(reportData, null, 2)}</pre>
          </DialogBody>
          <DialogFooter>
            <Button variant="outline" onClick={() => setReportTitle(null)}>
              Close
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Page>
  );
}
