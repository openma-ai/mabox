import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PlayIcon, TerminalIcon, Trash2Icon } from "lucide-react";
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
import { Input, SelectInput, Textarea } from "@/components/ui/input";
import { CopyChip, Field } from "@/components/ConsoleSurface";
import { DataTable, type ColumnDef } from "@/components/DataTable";
import { SelectFilterChip } from "@/components/FilterChip";
import type { RowAction } from "@/components/RowContextMenu";
import { StatusPill, TagPill } from "@/components/StatusPill";
import { maboxApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { useTenantVisibility } from "@/lib/tenants";
import { formatMiB, formatRelativeTime, truncateMiddle } from "@/lib/format";
import type { TemplateBuildStep, TemplateRecord } from "@/lib/types";
import { CreateSandboxDialog } from "./sandboxes/CreateSandboxDialog";

export function TemplatesList() {
  const queryClient = useQueryClient();
  const { settings } = useConnection();
  const { showTenants } = useTenantVisibility();

  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [buildOpen, setBuildOpen] = useState(false);
  const [inspectTpl, setInspectTpl] = useState<TemplateRecord | null>(null);
  const [launchTemplate, setLaunchTemplate] = useState<string | null>(null);

  // Build form state
  const [templateId, setTemplateId] = useState("");
  const [alias, setAlias] = useState("");
  const [tenant, setTenant] = useState(settings.tenant || "default");
  const [baseImage, setBaseImage] = useState("python:3.12-slim");
  const [arch, setArch] = useState("arm64");
  const [pool, setPool] = useState("default");
  const [vcpu, setVcpu] = useState("1");
  const [memoryMib, setMemoryMib] = useState("512");
  const [diskMib, setDiskMib] = useState("");
  const [workdir, setWorkdir] = useState("/workspace");
  const [allowedHosts, setAllowedHosts] = useState("pypi.org, files.pythonhosted.org");
  const [runSteps, setRunSteps] = useState("");
  const [bakeSnapshot, setBakeSnapshot] = useState(true);

  const templatesQuery = useQuery({
    queryKey: ["templates", settings.endpoint, settings.token, settings.tenant],
    queryFn: ({ signal }) => maboxApi.listTemplates(settings.tenant || undefined, signal),
    refetchInterval: settings.pollIntervalMs || false,
  });

  const buildMutation = useMutation({
    mutationFn: async () => {
      const steps: TemplateBuildStep[] = [];
      if (workdir.trim()) {
        steps.push({ kind: "workdir", path: workdir.trim() });
      }
      for (const line of runSteps.split("\n")) {
        const trimmed = line.trim();
        if (trimmed) {
          steps.push({ kind: "run", cmd: trimmed });
        }
      }
      const hosts = allowedHosts
        .split(/[\s,]+/)
        .map((h) => h.trim())
        .filter(Boolean);

      return maboxApi.createTemplate({
        tenant: tenant.trim() || "default",
        templateId: templateId.trim(),
        alias: alias.trim() || undefined,
        build: true,
        spec: {
          base_image: baseImage.trim(),
          steps: steps.length > 0 ? steps : undefined,
          vcpu_count: Math.max(1, Number(vcpu) || 1),
          memory_mib: Math.max(128, Number(memoryMib) || 512),
          ...(diskMib.trim() ? { disk_size_mib: Number(diskMib) } : {}),
          arch,
          pool: pool.trim() || "default",
          build_network_allowed_hosts: hosts.length > 0 ? hosts : undefined,
          bake_snapshot: bakeSnapshot,
        },
      });
    },
    onSuccess: (tpl) => {
      void queryClient.invalidateQueries({ queryKey: ["templates"] });
      toast.success(`Template "${tpl.template_id}" queued (${tpl.status})`);
      setBuildOpen(false);
      setTemplateId("");
      setAlias("");
      setRunSteps("");
    },
    onError: (err: Error) => toast.error(err.message),
  });

  const deleteMutation = useMutation({
    mutationFn: (tpl: TemplateRecord) => maboxApi.deleteTemplate(tpl.tenant, tpl.template_id),
    onSuccess: (_res, tpl) => {
      void queryClient.invalidateQueries({ queryKey: ["templates"] });
      if (inspectTpl?.template_id === tpl.template_id) setInspectTpl(null);
      toast.success(`Deleted template "${tpl.template_id}"`);
    },
    onError: (err: Error) => toast.error(err.message),
  });

  const templates = templatesQuery.data ?? [];

  const statusOptions = useMemo(() => {
    const counts = new Map<string, number>();
    for (const t of templates) counts.set(t.status, (counts.get(t.status) ?? 0) + 1);
    return Array.from(counts.entries()).map(([value, count]) => ({ value, label: value, count }));
  }, [templates]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return [...templates]
      .filter((t) => {
        if (statusFilter && t.status !== statusFilter) return false;
        if (!q) return true;
        return (
          t.template_id.toLowerCase().includes(q) ||
          (t.alias ?? "").toLowerCase().includes(q) ||
          t.spec.base_image.toLowerCase().includes(q) ||
          t.tenant.toLowerCase().includes(q)
        );
      })
      .sort((a, b) => b.updated_unix_ms - a.updated_unix_ms);
  }, [templates, statusFilter, search]);

  const columns = useMemo<ColumnDef<TemplateRecord, unknown>[]>(
    () => [
      {
        id: "template",
        header: "Template",
        size: 200,
        enableHiding: false,
        cell: ({ row }) => {
          const tpl = row.original;
          return (
            <div className="flex min-w-0 items-center gap-2">
              <span className="truncate font-mono font-medium text-fg">{tpl.template_id}</span>
              {tpl.alias && <TagPill mono>{tpl.alias}</TagPill>}
            </div>
          );
        },
      },
      {
        id: "status",
        header: "Status",
        size: 105,
        cell: ({ row }) => <StatusPill status={row.original.status} />,
      },
      {
        id: "base_image",
        header: "Base OCI Image",
        size: 205,
        cell: ({ row }) => (
          <span className="truncate font-mono text-xs text-fg-muted">
            {row.original.spec.base_image}
          </span>
        ),
      },
      {
        id: "shape",
        header: "Resources",
        size: 145,
        cell: ({ row }) => {
          const s = row.original.spec;
          return (
            <span className="font-mono text-xs text-fg-muted">
              {s.vcpu_count ?? 1} vCPU · {formatMiB(s.memory_mib ?? 512)}
              {s.arch ? ` · ${s.arch}` : ""}
            </span>
          );
        },
      },
      {
        id: "snapshot",
        header: "Golden Snapshot",
        size: 140,
        cell: ({ row }) =>
          row.original.golden_snapshot ? (
            <TagPill mono>{row.original.golden_snapshot.checkpoint_id}</TagPill>
          ) : (
            <span className="text-xs text-fg-subtle">rootfs only</span>
          ),
      },
      ...(showTenants
        ? [
            {
              id: "tenant",
              header: "Tenant",
              size: 95,
              cell: ({ row }: { row: { original: TemplateRecord } }) => (
                <span className="truncate font-mono text-xs text-fg-subtle">
                  {row.original.tenant}
                </span>
              ),
            } satisfies ColumnDef<TemplateRecord, unknown>,
          ]
        : []),
      {
        id: "updated",
        header: "Updated",
        size: 100,
        cell: ({ row }) => (
          <span className="text-xs text-fg-subtle">
            {formatRelativeTime(row.original.updated_unix_ms)}
          </span>
        ),
      },
    ],
    [showTenants],
  );

  const rowActions = (tpl: TemplateRecord): RowAction[] => [
    {
      label: "Inspect & build logs",
      icon: <TerminalIcon />,
      onSelect: () => setInspectTpl(tpl),
    },
    ...(tpl.status === "ready"
      ? [
          {
            label: "Launch sandbox from template",
            icon: <PlayIcon />,
            onSelect: () => setLaunchTemplate(tpl.alias || tpl.template_id),
          },
        ]
      : []),
    {
      label: "Delete template",
      icon: <Trash2Icon />,
      destructive: true,
      onSelect: () => deleteMutation.mutate(tpl),
    },
  ];

  // Keep inspected template live from query cache
  const liveInspect = inspectTpl
    ? templates.find(
        (t) => t.tenant === inspectTpl.tenant && t.template_id === inspectTpl.template_id,
      ) ?? inspectTpl
    : null;

  return (
    <>
      <DataTable
        title="OCI Templates"
        createLabel="Build template"
        onCreate={() => {
          setTenant(settings.tenant || "default");
          setBuildOpen(true);
        }}
        searchPlaceholder="Search templates, aliases, OCI images…"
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
        getRowId={(t) => `${t.tenant}/${t.template_id}`}
        loading={templatesQuery.isLoading}
        emptyTitle="No OCI templates registered"
        emptySubtitle="Build rootfs images + Golden Snapshots directly from any OCI registry without Docker."
        emptyAction={<Button onClick={() => setBuildOpen(true)}>Build template</Button>}
        onRowClick={(tpl) => setInspectTpl(tpl)}
        rowActions={rowActions}
      />

      {/* Build Template Dialog */}
      <Dialog open={buildOpen} onOpenChange={setBuildOpen}>
        <DialogContent className="max-w-xl">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              buildMutation.mutate();
            }}
          >
            <DialogHeader>
              <DialogTitle>Build OCI template</DialogTitle>
              <DialogDescription>
                Pulls OCI layers natively in Rust, runs declarative steps inside an isolated build
                VM, and bakes a CAS ext4 rootfs + optional Golden Snapshot.
              </DialogDescription>
            </DialogHeader>
            <DialogBody>
              <div className={showTenants ? "grid grid-cols-3 gap-3" : "grid grid-cols-2 gap-3"}>
                <Field label="Template ID" required>
                  <Input
                    value={templateId}
                    onChange={(e) => setTemplateId(e.target.value)}
                    placeholder="py-ds-v1"
                    className="font-mono text-xs"
                    required
                  />
                </Field>
                <Field label="Alias (optional)">
                  <Input
                    value={alias}
                    onChange={(e) => setAlias(e.target.value)}
                    placeholder="py-ds"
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

              <Field label="Base OCI image" required>
                <Input
                  value={baseImage}
                  onChange={(e) => setBaseImage(e.target.value)}
                  placeholder="python:3.12-slim"
                  className="font-mono text-xs"
                  required
                />
              </Field>

              <div className="grid grid-cols-4 gap-3">
                <Field label="vCPU">
                  <Input
                    type="number"
                    min={1}
                    value={vcpu}
                    onChange={(e) => setVcpu(e.target.value)}
                    className="font-mono text-xs"
                  />
                </Field>
                <Field label="Memory (MiB)">
                  <Input
                    type="number"
                    min={128}
                    step={128}
                    value={memoryMib}
                    onChange={(e) => setMemoryMib(e.target.value)}
                    className="font-mono text-xs"
                  />
                </Field>
                <Field label="Disk (MiB)">
                  <Input
                    type="number"
                    min={64}
                    value={diskMib}
                    onChange={(e) => setDiskMib(e.target.value)}
                    placeholder="auto"
                    className="font-mono text-xs"
                  />
                </Field>
                <Field label="Arch">
                  <SelectInput value={arch} onChange={(e) => setArch(e.target.value)}>
                    <option value="arm64">arm64</option>
                    <option value="amd64">amd64</option>
                  </SelectInput>
                </Field>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <Field label="Default WORKDIR">
                  <Input
                    value={workdir}
                    onChange={(e) => setWorkdir(e.target.value)}
                    className="font-mono text-xs"
                  />
                </Field>
                <Field label="Worker pool">
                  <Input
                    value={pool}
                    onChange={(e) => setPool(e.target.value)}
                    className="font-mono text-xs"
                  />
                </Field>
              </div>

              <Field
                label="Build-only allowed egress hosts"
                hint="Strictly isolated to build time; never inherited by runtime sandboxes."
              >
                <Input
                  value={allowedHosts}
                  onChange={(e) => setAllowedHosts(e.target.value)}
                  placeholder="pypi.org, files.pythonhosted.org"
                  className="font-mono text-xs"
                />
              </Field>

              <Field label="RUN steps (one command per line)">
                <Textarea
                  value={runSteps}
                  onChange={(e) => setRunSteps(e.target.value)}
                  placeholder="pip install --no-cache-dir numpy pandas"
                  className="font-mono text-xs"
                  rows={3}
                />
              </Field>

              <label className="flex cursor-pointer items-center gap-2 rounded-md border border-[var(--border-chrome)] bg-bg-sidebar px-3 py-2 text-xs text-fg">
                <input
                  type="checkbox"
                  checked={bakeSnapshot}
                  onChange={(e) => setBakeSnapshot(e.target.checked)}
                  className="accent-fg"
                />
                Bake Golden Snapshot for sub-50ms clone launches
              </label>
            </DialogBody>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setBuildOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" loading={buildMutation.isPending} loadingLabel="Queueing…">
                Start build
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Inspect Template Dialog */}
      <Dialog open={Boolean(liveInspect)} onOpenChange={(o) => !o && setInspectTpl(null)}>
        <DialogContent className="max-w-2xl">
          {liveInspect && (
            <>
              <DialogHeader>
                <div className="flex items-center gap-2">
                  <DialogTitle className="font-mono">{liveInspect.template_id}</DialogTitle>
                  <StatusPill status={liveInspect.status} />
                  {liveInspect.alias && <TagPill mono>{liveInspect.alias}</TagPill>}
                </div>
                <DialogDescription className="font-mono">
                  {liveInspect.spec.base_image}
                  {showTenants || liveInspect.tenant !== "default"
                    ? ` · tenant ${liveInspect.tenant}`
                    : ""}{" "}
                  · v{liveInspect.version}
                </DialogDescription>
              </DialogHeader>
              <DialogBody>
                {liveInspect.error && (
                  <div className="rounded-md border border-danger/30 bg-danger-subtle p-3 font-mono text-xs text-danger">
                    {liveInspect.error}
                  </div>
                )}

                <div className="grid grid-cols-2 gap-3 text-xs">
                  <div className="rounded-md border border-[var(--border-chrome)] bg-bg-sidebar p-3">
                    <div className="text-fg-subtle">Rootfs CAS digest</div>
                    <div className="mt-1">
                      {liveInspect.rootfs_digest ? (
                        <CopyChip
                          value={liveInspect.rootfs_digest}
                          display={truncateMiddle(liveInspect.rootfs_digest, 30)}
                        />
                      ) : (
                        <span className="font-mono text-fg-subtle">pending</span>
                      )}
                    </div>
                  </div>
                  <div className="rounded-md border border-[var(--border-chrome)] bg-bg-sidebar p-3">
                    <div className="text-fg-subtle">Golden Snapshot</div>
                    <div className="mt-1 font-mono text-fg">
                      {liveInspect.golden_snapshot
                        ? `${liveInspect.golden_snapshot.source_sandbox}/${liveInspect.golden_snapshot.checkpoint_id}`
                        : "none"}
                    </div>
                  </div>
                </div>

                <div>
                  <div className="mb-1.5 text-xs font-medium text-fg-muted">
                    Build logs ({liveInspect.build_logs?.length ?? 0} lines)
                  </div>
                  <pre className="console-detail-code-block max-h-64">
                    {(liveInspect.build_logs ?? []).length > 0
                      ? liveInspect.build_logs!.join("\n")
                      : "No build logs recorded yet."}
                  </pre>
                </div>
              </DialogBody>
              <DialogFooter className="justify-between">
                <Button
                  variant="destructive"
                  size="sm"
                  loading={deleteMutation.isPending}
                  onClick={() => deleteMutation.mutate(liveInspect)}
                >
                  <Trash2Icon className="size-3.5" />
                  Delete
                </Button>
                <div className="flex items-center gap-2">
                  <Button variant="outline" onClick={() => setInspectTpl(null)}>
                    Close
                  </Button>
                  {liveInspect.status === "ready" && (
                    <Button
                      onClick={() => {
                        const target = liveInspect.alias || liveInspect.template_id;
                        setInspectTpl(null);
                        setLaunchTemplate(target);
                      }}
                    >
                      <PlayIcon className="size-3.5" />
                      Launch sandbox
                    </Button>
                  )}
                </div>
              </DialogFooter>
            </>
          )}
        </DialogContent>
      </Dialog>

      <CreateSandboxDialog
        open={launchTemplate !== null}
        onOpenChange={(o) => !o && setLaunchTemplate(null)}
        initialTemplate={launchTemplate ?? undefined}
      />
    </>
  );
}
