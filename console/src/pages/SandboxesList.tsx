import { useMemo, useState } from "react";
import { useNavigate } from "react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CameraIcon,
  ClockIcon,
  GitForkIcon,
  PauseIcon,
  PlayIcon,
  TerminalIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { DataTable, type ColumnDef } from "@/components/DataTable";
import { SelectFilterChip } from "@/components/FilterChip";
import { StatusPill, TagPill } from "@/components/StatusPill";
import type { RowAction } from "@/components/RowContextMenu";
import { Button } from "@/components/ui/button";
import { maboxApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { useTenantVisibility } from "@/lib/tenants";
import { formatMiB, formatRelativeTime, randomId } from "@/lib/format";
import type { PersistedSandbox } from "@/lib/types";
import { CreateSandboxDialog } from "./sandboxes/CreateSandboxDialog";

export function SandboxesList() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { settings } = useConnection();
  const { showTenants } = useTenantVisibility();

  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [poolFilter, setPoolFilter] = useState("");
  const [createOpen, setCreateOpen] = useState(false);

  const stateQuery = useQuery({
    queryKey: ["state", settings.endpoint, settings.token],
    queryFn: ({ signal }) => maboxApi.getState(signal),
    refetchInterval: settings.pollIntervalMs || false,
  });

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ["state"] });
    void queryClient.invalidateQueries({ queryKey: ["nodes"] });
    void queryClient.invalidateQueries({ queryKey: ["checkpoints"] });
  };

  const actionMutation = useMutation({
    mutationFn: async (action: { kind: string; sb: PersistedSandbox }) => {
      const { sb } = action;
      switch (action.kind) {
        case "pause":
          return maboxApi.pauseSandbox(sb.tenant, sb.sandbox, sb.revision);
        case "snapshot":
          return maboxApi.snapshotSandbox(sb.tenant, sb.sandbox, sb.revision);
        case "resume":
          return maboxApi.resumeSandbox(sb.tenant, sb.sandbox, sb.revision);
        case "renew":
          return maboxApi.renewLease(sb.tenant, sb.sandbox, sb.revision, 30 * 60_000);
        case "fork":
          return maboxApi.forkSandbox({
            sourceTenant: sb.tenant,
            sourceSandbox: sb.sandbox,
            childTenant: sb.tenant,
            childSandbox: `${sb.sandbox}-${randomId("fk").slice(-4)}`,
            nodeId: sb.assigned_node ?? "auto",
          });
        case "destroy":
          return maboxApi.destroySandbox(sb.tenant, sb.sandbox, sb.revision);
        default:
          throw new Error(`Unknown action: ${action.kind}`);
      }
    },
    onSuccess: (_res, vars) => {
      invalidate();
      toast.success(`${vars.kind} queued for ${vars.sb.sandbox}`);
    },
    onError: (err: Error) => toast.error(err.message),
  });

  const rawSandboxes = stateQuery.data?.sandboxes ?? [];
  const scopedSandboxes = settings.tenant
    ? rawSandboxes.filter((s) => s.tenant === settings.tenant)
    : rawSandboxes;

  const statusCounts = useMemo(() => {
    const map = new Map<string, number>();
    for (const s of scopedSandboxes) {
      map.set(s.observed, (map.get(s.observed) ?? 0) + 1);
    }
    return Array.from(map.entries()).map(([value, count]) => ({
      value,
      label: value,
      count,
    }));
  }, [scopedSandboxes]);

  const poolOptions = useMemo(() => {
    const map = new Map<string, number>();
    for (const s of scopedSandboxes) {
      const p = s.policy.pool || "default";
      map.set(p, (map.get(p) ?? 0) + 1);
    }
    return Array.from(map.entries()).map(([value, count]) => ({
      value,
      label: value,
      count,
    }));
  }, [scopedSandboxes]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return [...scopedSandboxes]
      .filter((s) => {
        if (statusFilter && s.observed !== statusFilter) return false;
        if (poolFilter && (s.policy.pool || "default") !== poolFilter) return false;
        if (!q) return true;
        return (
          s.sandbox.toLowerCase().includes(q) ||
          s.tenant.toLowerCase().includes(q) ||
          (s.assigned_node ?? "").toLowerCase().includes(q) ||
          (s.policy.profile ?? "").toLowerCase().includes(q) ||
          (s.policy.template ?? "").toLowerCase().includes(q)
        );
      })
      .sort((a, b) => (b.last_activity_unix_ms || 0) - (a.last_activity_unix_ms || 0));
  }, [scopedSandboxes, statusFilter, poolFilter, search]);

  const columns = useMemo<ColumnDef<PersistedSandbox, unknown>[]>(
    () => [
      {
        id: "sandbox",
        header: "Sandbox",
        size: 220,
        enableHiding: false,
        cell: ({ row }) => {
          const sb = row.original;
          return (
            <div className="flex min-w-0 items-center gap-2">
              <span className="truncate font-mono font-medium text-fg">{sb.sandbox}</span>
              {sb.policy.template && <TagPill mono>{sb.policy.template}</TagPill>}
              {!sb.policy.template && sb.policy.profile && <TagPill>{sb.policy.profile}</TagPill>}
            </div>
          );
        },
      },
      {
        id: "status",
        header: "State",
        size: 110,
        cell: ({ row }) => {
          const sb = row.original;
          return (
            <div className="flex items-center gap-1.5">
              <StatusPill status={sb.observed} />
              {sb.desired !== sb.observed && sb.observed !== "Stopped" && (
                <span className="font-mono text-[10px] text-fg-subtle">→ {sb.desired}</span>
              )}
            </div>
          );
        },
      },
      ...(showTenants
        ? [
            {
              id: "tenant",
              header: "Tenant",
              size: 95,
              cell: ({ row }: { row: { original: PersistedSandbox } }) => (
                <span className="truncate font-mono text-xs text-fg-muted">
                  {row.original.tenant}
                </span>
              ),
            } satisfies ColumnDef<PersistedSandbox, unknown>,
          ]
        : []),
      {
        id: "resources",
        header: "Resources",
        size: 135,
        cell: ({ row }) => {
          const sb = row.original;
          return (
            <span className="font-mono text-xs text-fg-muted">
              {sb.spec.vcpu_count} vCPU · {formatMiB(sb.spec.memory_mib)}
              {sb.policy.disk_size_mib ? ` · ${formatMiB(sb.policy.disk_size_mib)}` : ""}
            </span>
          );
        },
      },
      {
        id: "node",
        header: "Node / Pool",
        size: 125,
        cell: ({ row }) => {
          const sb = row.original;
          return (
            <div className="flex min-w-0 items-center gap-1.5">
              <span className="truncate font-mono text-xs text-fg-muted">
                {sb.assigned_node ?? (sb.pending_assignment ? "queued" : "unassigned")}
              </span>
              {sb.policy.pool && sb.policy.pool !== "default" && (
                <TagPill mono>{sb.policy.pool}</TagPill>
              )}
            </div>
          );
        },
      },
      {
        id: "checkpoint",
        header: "Checkpoint",
        size: 135,
        cell: ({ row }) => (
          <span className="truncate font-mono text-xs text-fg-subtle">
            {row.original.checkpoint?.checkpoint_id ?? "–"}
          </span>
        ),
      },
      {
        id: "lease",
        header: "Lease",
        size: 85,
        cell: ({ row }) => (
          <span className="font-mono text-xs text-fg-muted">
            {row.original.lease.expires_at_unix_ms
              ? formatRelativeTime(row.original.lease.expires_at_unix_ms)
              : "–"}
          </span>
        ),
      },
      {
        id: "activity",
        header: "Last activity",
        size: 95,
        cell: ({ row }) => (
          <span className="text-xs text-fg-subtle">
            {formatRelativeTime(row.original.last_activity_unix_ms)}
          </span>
        ),
      },
    ],
    [showTenants],
  );

  const rowActions = (sb: PersistedSandbox): RowAction[] => {
    const actions: RowAction[] = [
      {
        label: "Open terminal & inspector",
        icon: <TerminalIcon />,
        onSelect: () =>
          navigate(`/sandboxes/${encodeURIComponent(sb.tenant)}/${encodeURIComponent(sb.sandbox)}`),
      },
    ];
    if (sb.observed === "Running") {
      actions.push(
        {
          label: "Pause & checkpoint",
          icon: <PauseIcon />,
          onSelect: () => actionMutation.mutate({ kind: "pause", sb }),
        },
        {
          label: "Take snapshot",
          icon: <CameraIcon />,
          onSelect: () => actionMutation.mutate({ kind: "snapshot", sb }),
        },
        {
          label: "Renew lease (+30m)",
          icon: <ClockIcon />,
          onSelect: () => actionMutation.mutate({ kind: "renew", sb }),
        },
      );
    }
    if (sb.observed === "Paused") {
      actions.push({
        label: "Resume sandbox",
        icon: <PlayIcon />,
        onSelect: () => actionMutation.mutate({ kind: "resume", sb }),
      });
    }
    if (sb.checkpoint) {
      actions.push({
        label: "Fork from checkpoint",
        icon: <GitForkIcon />,
        onSelect: () => actionMutation.mutate({ kind: "fork", sb }),
      });
    }
    if (sb.observed !== "Stopped") {
      actions.push({
        label: "Destroy sandbox",
        icon: <Trash2Icon />,
        destructive: true,
        onSelect: () => actionMutation.mutate({ kind: "destroy", sb }),
      });
    }
    return actions;
  };

  return (
    <DataTable
      title="Sandboxes"
      createLabel="Launch sandbox"
      onCreate={() => setCreateOpen(true)}
      searchPlaceholder="Search sandboxes, nodes, profiles…"
      searchValue={search}
      onSearchChange={setSearch}
      filters={
        <>
          <SelectFilterChip
            label="State"
            value={statusFilter}
            options={statusCounts}
            onChange={setStatusFilter}
          />
          {poolOptions.length > 1 && (
            <SelectFilterChip
              label="Pool"
              value={poolFilter}
              options={poolOptions}
              onChange={setPoolFilter}
            />
          )}
        </>
      }
      columns={columns}
      data={filtered}
      getRowId={(s) => `${s.tenant}/${s.sandbox}`}
      loading={stateQuery.isLoading}
      emptyTitle="No sandboxes match"
      emptySubtitle="Launch a strongly isolated Firecracker or Apple VZ microVM sandbox."
      emptyAction={
        <Button onClick={() => setCreateOpen(true)}>Launch sandbox</Button>
      }
      onRowClick={(sb) =>
        navigate(`/sandboxes/${encodeURIComponent(sb.tenant)}/${encodeURIComponent(sb.sandbox)}`)
      }
      rowActions={rowActions}
    >
      <CreateSandboxDialog open={createOpen} onOpenChange={setCreateOpen} />
    </DataTable>
  );
}
