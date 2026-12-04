import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link2Icon, Trash2Icon, Unlink2Icon } from "lucide-react";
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
import { Input, SelectInput } from "@/components/ui/input";
import { Field } from "@/components/ConsoleSurface";
import { DataTable, type ColumnDef } from "@/components/DataTable";
import { SelectFilterChip } from "@/components/FilterChip";
import type { RowAction } from "@/components/RowContextMenu";
import { StatusPill, TagPill } from "@/components/StatusPill";
import { maboxApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { useTenantVisibility } from "@/lib/tenants";
import { formatMiB, formatRelativeTime, truncateMiddle } from "@/lib/format";
import type { VolumeRecord } from "@/lib/types";

export function VolumesList() {
  const queryClient = useQueryClient();
  const { settings } = useConnection();
  const { showTenants } = useTenantVisibility();

  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");

  // Provision dialog
  const [createOpen, setCreateOpen] = useState(false);
  const [volumeId, setVolumeId] = useState("");
  const [tenant, setTenant] = useState(settings.tenant || "default");
  const [sizeMib, setSizeMib] = useState("2048");
  const [pool, setPool] = useState("default");

  // Attach dialog
  const [attachVol, setAttachVol] = useState<VolumeRecord | null>(null);
  const [attachSandbox, setAttachSandbox] = useState("");
  const [attachPath, setAttachPath] = useState("/data");
  const [attachRo, setAttachRo] = useState(false);
  const [attachEphemeral, setAttachEphemeral] = useState(false);

  const poll = settings.pollIntervalMs || false;

  const volumesQuery = useQuery({
    queryKey: ["volumes", settings.endpoint, settings.token, settings.tenant],
    queryFn: ({ signal }) => maboxApi.listVolumes(settings.tenant || undefined, signal),
    refetchInterval: poll,
  });

  const stateQuery = useQuery({
    queryKey: ["state", settings.endpoint, settings.token],
    queryFn: ({ signal }) => maboxApi.getState(signal),
    enabled: Boolean(attachVol),
  });

  const createMutation = useMutation({
    mutationFn: () =>
      maboxApi.createVolume({
        tenant: tenant.trim() || "default",
        volumeId: volumeId.trim(),
        sizeMib: Math.max(64, Number(sizeMib) || 2048),
        pool: pool.trim() || "default",
      }),
    onSuccess: (vol) => {
      void queryClient.invalidateQueries({ queryKey: ["volumes"] });
      toast.success(`Provisioned volume ${vol.volume_id} (${formatMiB(vol.size_mib)})`);
      setCreateOpen(false);
      setVolumeId("");
    },
    onError: (err: Error) => toast.error(err.message),
  });

  const attachMutation = useMutation({
    mutationFn: () => {
      if (!attachVol) throw new Error("No volume selected");
      return maboxApi.attachVolume({
        tenant: attachVol.tenant,
        volumeId: attachVol.volume_id,
        sandbox: attachSandbox.trim(),
        mountPath: attachPath.trim() || "/data",
        readOnly: attachRo,
        ephemeral: attachEphemeral,
        pool: attachVol.pool || "default",
      });
    },
    onSuccess: (vol) => {
      void queryClient.invalidateQueries({ queryKey: ["volumes"] });
      toast.success(`Attached ${vol.volume_id} to ${attachSandbox}`);
      setAttachVol(null);
    },
    onError: (err: Error) => toast.error(err.message),
  });

  const detachMutation = useMutation({
    mutationFn: (input: { vol: VolumeRecord; sandbox: string }) =>
      maboxApi.detachVolume({
        tenant: input.vol.tenant,
        volumeId: input.vol.volume_id,
        sandbox: input.sandbox,
      }),
    onSuccess: (_res, vars) => {
      void queryClient.invalidateQueries({ queryKey: ["volumes"] });
      toast.success(`Detached ${vars.vol.volume_id} from ${vars.sandbox}`);
    },
    onError: (err: Error) => toast.error(err.message),
  });

  const deleteMutation = useMutation({
    mutationFn: (vol: VolumeRecord) => maboxApi.deleteVolume(vol.tenant, vol.volume_id),
    onSuccess: (_res, vol) => {
      void queryClient.invalidateQueries({ queryKey: ["volumes"] });
      toast.success(`Deleted volume ${vol.volume_id}`);
    },
    onError: (err: Error) => toast.error(err.message),
  });

  const volumes = volumesQuery.data ?? [];

  const statusOptions = useMemo(() => {
    const counts = new Map<string, number>();
    for (const v of volumes) counts.set(v.status, (counts.get(v.status) ?? 0) + 1);
    return Array.from(counts.entries()).map(([value, count]) => ({ value, label: value, count }));
  }, [volumes]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return [...volumes]
      .filter((v) => {
        if (statusFilter && v.status !== statusFilter) return false;
        if (!q) return true;
        return (
          v.volume_id.toLowerCase().includes(q) ||
          v.tenant.toLowerCase().includes(q) ||
          (v.pool ?? "default").toLowerCase().includes(q)
        );
      })
      .sort((a, b) => b.updated_unix_ms - a.updated_unix_ms);
  }, [volumes, statusFilter, search]);

  const columns = useMemo<ColumnDef<VolumeRecord, unknown>[]>(
    () => [
      {
        id: "volume_id",
        header: "Volume ID",
        size: 180,
        enableHiding: false,
        cell: ({ row }) => (
          <span className="truncate font-mono font-medium text-fg">{row.original.volume_id}</span>
        ),
      },
      {
        id: "status",
        header: "Status",
        size: 105,
        cell: ({ row }) => <StatusPill status={row.original.status} />,
      },
      {
        id: "size",
        header: "Size",
        size: 95,
        cell: ({ row }) => (
          <span className="font-mono text-xs text-fg-muted">
            {formatMiB(row.original.size_mib)}
          </span>
        ),
      },
      {
        id: "pool",
        header: "Pool",
        size: 95,
        cell: ({ row }) => <TagPill mono>{row.original.pool || "default"}</TagPill>,
      },
      {
        id: "attachments",
        header: "Attachments",
        size: 205,
        cell: ({ row }) => {
          const atts = row.original.attachments ?? [];
          if (atts.length === 0) return <span className="text-xs text-fg-subtle">unattached</span>;
          return (
            <div className="flex min-w-0 items-center gap-1.5 overflow-hidden">
              {atts.slice(0, 2).map((a) => (
                <TagPill key={`${a.sandbox}:${a.mount_path}`} mono>
                  {a.sandbox}:{a.mount_path}
                  {a.read_only ? " (ro)" : a.ephemeral ? " (cow)" : ""}
                </TagPill>
              ))}
              {atts.length > 2 && <TagPill>+{atts.length - 2}</TagPill>}
            </div>
          );
        },
      },
      {
        id: "digest",
        header: "CAS Digest",
        size: 140,
        cell: ({ row }) => (
          <span className="truncate font-mono text-xs text-fg-subtle">
            {row.original.storage_digest ? truncateMiddle(row.original.storage_digest, 20) : "–"}
          </span>
        ),
      },
      ...(showTenants
        ? [
            {
              id: "tenant",
              header: "Tenant",
              size: 90,
              cell: ({ row }: { row: { original: VolumeRecord } }) => (
                <span className="truncate font-mono text-xs text-fg-subtle">
                  {row.original.tenant}
                </span>
              ),
            } satisfies ColumnDef<VolumeRecord, unknown>,
          ]
        : []),
      {
        id: "updated",
        header: "Updated",
        size: 95,
        cell: ({ row }) => (
          <span className="text-xs text-fg-subtle">
            {formatRelativeTime(row.original.updated_unix_ms)}
          </span>
        ),
      },
    ],
    [showTenants],
  );

  const rowActions = (vol: VolumeRecord): RowAction[] => {
    const actions: RowAction[] = [
      {
        label: "Attach to sandbox…",
        icon: <Link2Icon />,
        disabled: vol.status === "deleting",
        onSelect: () => {
          setAttachVol(vol);
          setAttachSandbox("");
          setAttachPath("/data");
          setAttachRo(false);
          setAttachEphemeral(false);
        },
      },
    ];
    for (const att of vol.attachments ?? []) {
      actions.push({
        label: `Detach from ${att.sandbox}`,
        icon: <Unlink2Icon />,
        onSelect: () => detachMutation.mutate({ vol, sandbox: att.sandbox }),
      });
    }
    actions.push({
      label: "Delete volume",
      icon: <Trash2Icon />,
      destructive: true,
      disabled: vol.status === "deleting",
      onSelect: () => deleteMutation.mutate(vol),
    });
    return actions;
  };

  const attachableSandboxes = (stateQuery.data?.sandboxes ?? []).filter(
    (s) => (!attachVol || s.tenant === attachVol.tenant) && s.observed !== "Stopped",
  );

  return (
    <>
      <DataTable
        title="Persistent Volumes"
        createLabel="Provision volume"
        onCreate={() => {
          setTenant(settings.tenant || "default");
          setCreateOpen(true);
        }}
        searchPlaceholder="Search volumes, pools, tenants…"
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
        getRowId={(v) => `${v.tenant}/${v.volume_id}`}
        loading={volumesQuery.isLoading}
        emptyTitle="No persistent volumes"
        emptySubtitle="Provision durable ext4 volumes that survive sandbox destroy with single-writer safety."
        emptyAction={<Button onClick={() => setCreateOpen(true)}>Provision volume</Button>}
        rowActions={rowActions}
      />

      {/* Provision Volume Dialog */}
      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="max-w-md">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              createMutation.mutate();
            }}
          >
            <DialogHeader>
              <DialogTitle>Provision persistent volume</DialogTitle>
              <DialogDescription>
                Create a durable CAS-backed ext4 volume (64 MiB – 1 TiB).
              </DialogDescription>
            </DialogHeader>
            <DialogBody>
              <Field label="Volume ID" required>
                <Input
                  value={volumeId}
                  onChange={(e) => setVolumeId(e.target.value)}
                  placeholder="shared-cache"
                  className="font-mono text-xs"
                  required
                />
              </Field>
              <div className={showTenants ? "grid grid-cols-3 gap-3" : "grid grid-cols-2 gap-3"}>
                <Field label="Size (MiB)" required>
                  <Input
                    type="number"
                    min={64}
                    max={1048576}
                    step={256}
                    value={sizeMib}
                    onChange={(e) => setSizeMib(e.target.value)}
                    className="font-mono text-xs"
                    required
                  />
                </Field>
                <Field label="Pool">
                  <Input
                    value={pool}
                    onChange={(e) => setPool(e.target.value)}
                    className="font-mono text-xs"
                  />
                </Field>
                {showTenants && (
                  <Field label="Tenant">
                    <Input
                      value={tenant}
                      onChange={(e) => setTenant(e.target.value)}
                      className="font-mono text-xs"
                    />
                  </Field>
                )}
              </div>
            </DialogBody>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setCreateOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" loading={createMutation.isPending}>
                Provision
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Attach Volume Dialog */}
      <Dialog open={Boolean(attachVol)} onOpenChange={(o) => !o && setAttachVol(null)}>
        <DialogContent className="max-w-md">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              attachMutation.mutate();
            }}
          >
            <DialogHeader>
              <DialogTitle className="font-mono">Attach {attachVol?.volume_id}</DialogTitle>
              <DialogDescription>
                Single-writer enforced: 1 read-write sandbox, or multiple concurrent read-only /
                ephemeral CoW readers.
              </DialogDescription>
            </DialogHeader>
            <DialogBody>
              <Field label="Target sandbox" required>
                {attachableSandboxes.length > 0 ? (
                  <SelectInput
                    value={attachSandbox}
                    onChange={(e) => setAttachSandbox(e.target.value)}
                    required
                  >
                    <option value="">Select sandbox…</option>
                    {attachableSandboxes.map((s) => (
                      <option key={s.sandbox} value={s.sandbox}>
                        {s.sandbox} ({s.observed})
                      </option>
                    ))}
                  </SelectInput>
                ) : (
                  <Input
                    value={attachSandbox}
                    onChange={(e) => setAttachSandbox(e.target.value)}
                    placeholder="sandbox-id"
                    className="font-mono text-xs"
                    required
                  />
                )}
              </Field>
              <Field label="Guest mount path" required>
                <Input
                  value={attachPath}
                  onChange={(e) => setAttachPath(e.target.value)}
                  className="font-mono text-xs"
                  required
                />
              </Field>
              <div className="flex flex-wrap gap-4 text-xs">
                <label className="flex cursor-pointer items-center gap-2 text-fg">
                  <input
                    type="checkbox"
                    checked={attachRo}
                    onChange={(e) => setAttachRo(e.target.checked)}
                    className="accent-fg"
                  />
                  Read-only
                </label>
                <label className="flex cursor-pointer items-center gap-2 text-fg">
                  <input
                    type="checkbox"
                    checked={attachEphemeral}
                    onChange={(e) => setAttachEphemeral(e.target.checked)}
                    className="accent-fg"
                  />
                  Ephemeral CoW clone (discard writes)
                </label>
              </div>
            </DialogBody>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setAttachVol(null)}>
                Cancel
              </Button>
              <Button type="submit" loading={attachMutation.isPending}>
                Attach
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  );
}
