import { useMemo, useState } from "react";
import { useNavigate } from "react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ExternalLinkIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { DataTable, type ColumnDef } from "@/components/DataTable";
import { SelectFilterChip } from "@/components/FilterChip";
import type { RowAction } from "@/components/RowContextMenu";
import { StatusPill, TagPill } from "@/components/StatusPill";
import { maboxApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { useTenantVisibility } from "@/lib/tenants";
import { formatBytes, formatRelativeTime, formatTimestamp } from "@/lib/format";
import type { CheckpointRecord } from "@/lib/types";

export function CheckpointsList() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { settings } = useConnection();
  const { showTenants } = useTenantVisibility();

  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");

  const checkpointsQuery = useQuery({
    queryKey: ["checkpoints", settings.endpoint, settings.token, settings.tenant],
    queryFn: ({ signal }) =>
      maboxApi.listCheckpoints({ tenant: settings.tenant || undefined }, signal),
    refetchInterval: settings.pollIntervalMs || false,
  });

  const deleteMutation = useMutation({
    mutationFn: (cp: CheckpointRecord) =>
      maboxApi.deleteCheckpoint(cp.tenant, cp.sandbox, cp.checkpoint_id),
    onSuccess: (res, cp) => {
      void queryClient.invalidateQueries({ queryKey: ["checkpoints"] });
      void queryClient.invalidateQueries({ queryKey: ["state"] });
      toast.success(
        res.deleted
          ? `Checkpoint ${cp.checkpoint_id} reclaimed`
          : `Checkpoint ${cp.checkpoint_id} queued for GC`,
      );
    },
    onError: (err: Error) => toast.error(err.message),
  });

  const checkpoints = checkpointsQuery.data ?? [];

  const statusOptions = useMemo(() => {
    const counts = new Map<string, number>();
    for (const c of checkpoints) counts.set(c.status, (counts.get(c.status) ?? 0) + 1);
    return Array.from(counts.entries()).map(([value, count]) => ({ value, label: value, count }));
  }, [checkpoints]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return [...checkpoints]
      .filter((c) => {
        if (statusFilter && c.status !== statusFilter) return false;
        if (!q) return true;
        return (
          c.checkpoint_id.toLowerCase().includes(q) ||
          c.sandbox.toLowerCase().includes(q) ||
          c.tenant.toLowerCase().includes(q) ||
          (c.node_id ?? "").toLowerCase().includes(q)
        );
      })
      .sort((a, b) => b.created_unix_ms - a.created_unix_ms);
  }, [checkpoints, statusFilter, search]);

  const columns = useMemo<ColumnDef<CheckpointRecord, unknown>[]>(
    () => [
      {
        id: "checkpoint_id",
        header: "Checkpoint ID",
        size: 185,
        enableHiding: false,
        cell: ({ row }) => (
          <span className="truncate font-mono font-medium text-fg">
            {row.original.checkpoint_id}
          </span>
        ),
      },
      {
        id: "status",
        header: "Status",
        size: 100,
        cell: ({ row }) => <StatusPill status={row.original.status} />,
      },
      {
        id: "sandbox",
        header: "Source Sandbox",
        size: 165,
        cell: ({ row }) => (
          <span className="truncate font-mono text-xs text-fg-muted">{row.original.sandbox}</span>
        ),
      },
      ...(showTenants
        ? [
            {
              id: "tenant",
              header: "Tenant",
              size: 95,
              cell: ({ row }: { row: { original: CheckpointRecord } }) => (
                <span className="truncate font-mono text-xs text-fg-subtle">
                  {row.original.tenant}
                </span>
              ),
            } satisfies ColumnDef<CheckpointRecord, unknown>,
          ]
        : []),
      {
        id: "size",
        header: "Storage",
        size: 95,
        cell: ({ row }) => (
          <span className="font-mono text-xs text-fg-muted">
            {formatBytes(row.original.storage_bytes)}
          </span>
        ),
      },
      {
        id: "node",
        header: "Node / Pool",
        size: 130,
        cell: ({ row }) => (
          <div className="flex items-center gap-1.5">
            <span className="truncate font-mono text-xs text-fg-muted">
              {row.original.node_id ?? "–"}
            </span>
            {row.original.pool && row.original.pool !== "default" && (
              <TagPill mono>{row.original.pool}</TagPill>
            )}
          </div>
        ),
      },
      {
        id: "compat",
        header: "Compat Class",
        size: 120,
        cell: ({ row }) => (
          <span className="truncate font-mono text-xs text-fg-subtle">
            {row.original.compat_class_id ?? "–"}
          </span>
        ),
      },
      {
        id: "created",
        header: "Created",
        size: 100,
        cell: ({ row }) => (
          <span
            className="text-xs text-fg-subtle"
            title={formatTimestamp(row.original.created_unix_ms)}
          >
            {formatRelativeTime(row.original.created_unix_ms)}
          </span>
        ),
      },
    ],
    [showTenants],
  );

  const rowActions = (cp: CheckpointRecord): RowAction[] => [
    {
      label: "Inspect source sandbox",
      icon: <ExternalLinkIcon />,
      onSelect: () =>
        navigate(`/sandboxes/${encodeURIComponent(cp.tenant)}/${encodeURIComponent(cp.sandbox)}`),
    },
    {
      label: "Delete checkpoint",
      icon: <Trash2Icon />,
      destructive: true,
      disabled: cp.status === "deleting",
      onSelect: () => deleteMutation.mutate(cp),
    },
  ];

  return (
    <DataTable
      title="Checkpoints"
      searchPlaceholder="Search checkpoints, sandboxes, nodes…"
      searchValue={search}
      onSearchChange={setSearch}
      filters={
        <SelectFilterChip
          label="Status"
          value={statusFilter}
          options={statusOptions}
          onChange={setStatusFilter}
        />
      }
      columns={columns}
      data={filtered}
      getRowId={(c) => `${c.tenant}/${c.sandbox}/${c.checkpoint_id}`}
      loading={checkpointsQuery.isLoading}
      emptyTitle="No checkpoints yet"
      emptySubtitle="Pause or snapshot a running sandbox to capture durable memory + disk checkpoints."
      onRowClick={(cp) =>
        navigate(`/sandboxes/${encodeURIComponent(cp.tenant)}/${encodeURIComponent(cp.sandbox)}`)
      }
      rowActions={rowActions}
    />
  );
}
