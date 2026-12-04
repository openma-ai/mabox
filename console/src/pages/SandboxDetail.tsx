import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CameraIcon,
  ClockIcon,
  ExternalLinkIcon,
  GitForkIcon,
  GlobeIcon,
  PauseIcon,
  PlayIcon,
  RotateCcwIcon,
  ShieldIcon,
  TerminalIcon,
  Trash2Icon,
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
import { Input, SelectInput } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  ConsolePanel,
  CopyChip,
  EmptyState,
  Field,
  Page,
  Skeleton,
} from "@/components/ConsoleSurface";
import { StatusPill, TagPill } from "@/components/StatusPill";
import { maboxApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { useTenantVisibility } from "@/lib/tenants";
import {
  formatBytes,
  formatDurationMs,
  formatMiB,
  formatRelativeTime,
  formatTimestamp,
} from "@/lib/format";
import { SandboxExecPanel } from "./sandboxes/SandboxExecPanel";

export function SandboxDetail() {
  const { tenant = "default", sandbox: sandboxParam = "" } = useParams();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { settings } = useConnection();
  const { showTenants } = useTenantVisibility();

  const [forkOpen, setForkOpen] = useState(false);
  const [forkChildId, setForkChildId] = useState("");
  const [forkCheckpoint, setForkCheckpoint] = useState("");

  const [previewOpen, setPreviewOpen] = useState(false);
  const [previewPort, setPreviewPort] = useState("3000");
  const [previewPath, setPreviewPath] = useState("/");
  const [previewResult, setPreviewResult] = useState<string | null>(null);

  const poll = settings.pollIntervalMs || false;

  const versionQuery = useQuery({
    queryKey: ["version", settings.endpoint],
    queryFn: ({ signal }) => maboxApi.getVersion(signal),
    staleTime: 30_000,
  });
  const requireGeneratedId = versionQuery.data?.require_generated_sandbox_id === true;

  const stateQuery = useQuery({
    queryKey: ["state", settings.endpoint, settings.token],
    queryFn: ({ signal }) => maboxApi.getState(signal),
    refetchInterval: poll,
  });

  const checkpointsQuery = useQuery({
    queryKey: ["sandbox-checkpoints", settings.endpoint, settings.token, tenant, sandboxParam],
    queryFn: ({ signal }) => maboxApi.listSandboxCheckpoints(tenant, sandboxParam, signal),
    refetchInterval: poll,
    enabled: Boolean(sandboxParam),
  });

  const sb = stateQuery.data?.sandboxes.find(
    (item) => item.tenant === tenant && item.sandbox === sandboxParam,
  );

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ["state"] });
    void queryClient.invalidateQueries({ queryKey: ["nodes"] });
    void queryClient.invalidateQueries({ queryKey: ["sandbox-checkpoints"] });
    void queryClient.invalidateQueries({ queryKey: ["checkpoints"] });
  };

  const lifecycleMutation = useMutation({
    mutationFn: async (op: { kind: string; checkpointId?: string }) => {
      if (!sb) throw new Error("Sandbox not loaded");
      switch (op.kind) {
        case "pause":
          return maboxApi.pauseSandbox(sb.tenant, sb.sandbox, sb.revision, op.checkpointId);
        case "snapshot":
          return maboxApi.snapshotSandbox(sb.tenant, sb.sandbox, sb.revision, op.checkpointId);
        case "resume":
          return maboxApi.resumeSandbox(sb.tenant, sb.sandbox, sb.revision);
        case "restore":
          return maboxApi.restoreSandbox(
            sb.tenant,
            sb.sandbox,
            sb.revision,
            sb.assigned_node ?? "auto",
            op.checkpointId,
          );
        case "renew":
          return maboxApi.renewLease(sb.tenant, sb.sandbox, sb.revision, 30 * 60_000);
        case "destroy":
          return maboxApi.destroySandbox(sb.tenant, sb.sandbox, sb.revision);
        default:
          throw new Error(`Unsupported op: ${op.kind}`);
      }
    },
    onSuccess: (_res, vars) => {
      invalidate();
      toast.success(`Action "${vars.kind}" dispatched`);
    },
    onError: (err: Error) => toast.error(err.message),
  });

  const forkMutation = useMutation({
    mutationFn: async () => {
      if (!sb) throw new Error("Sandbox not loaded");
      return maboxApi.forkSandbox({
        sourceTenant: sb.tenant,
        sourceSandbox: sb.sandbox,
        childTenant: sb.tenant,
        childSandbox: !requireGeneratedId && forkChildId.trim() ? forkChildId.trim() : undefined,
        checkpointId: forkCheckpoint || undefined,
        nodeId: sb.assigned_node ?? "auto",
      });
    },
    onSuccess: (res) => {
      invalidate();
      setForkOpen(false);
      toast.success(`Forked child sandbox ${res.sandbox.sandbox}`);
      navigate(
        `/sandboxes/${encodeURIComponent(res.sandbox.tenant)}/${encodeURIComponent(res.sandbox.sandbox)}`,
      );
    },
    onError: (err: Error) => toast.error(err.message),
  });

  const deleteCpMutation = useMutation({
    mutationFn: (checkpointId: string) =>
      maboxApi.deleteCheckpoint(tenant, sandboxParam, checkpointId),
    onSuccess: () => {
      invalidate();
      toast.success("Checkpoint deleted");
    },
    onError: (err: Error) => toast.error(err.message),
  });

  const previewMutation = useMutation({
    mutationFn: () =>
      maboxApi.createPreviewUrl({
        tenant,
        sandbox: sandboxParam,
        port: Number(previewPort) || 3000,
        path: previewPath.trim() || "/",
      }),
    onSuccess: (res) => {
      setPreviewResult(res.url);
    },
    onError: (err: Error) => toast.error(err.message),
  });

  if (stateQuery.isLoading) {
    return (
      <Page>
        <div className="space-y-4">
          <Skeleton className="h-8 w-64" />
          <Skeleton className="h-96 w-full" />
        </div>
      </Page>
    );
  }

  if (!sb) {
    return (
      <Page>
        <EmptyState
          size="lg"
          title={`Sandbox "${sandboxParam}" not found`}
          body={`Tenant "${tenant}" does not contain this sandbox in control state.`}
          action={
            <Button variant="outline" onClick={() => navigate("/sandboxes")}>
              Back to sandboxes
            </Button>
          }
        />
      </Page>
    );
  }

  const sbOperations = (stateQuery.data?.operations ?? [])
    .filter((op) => op.tenant === sb.tenant && op.sandbox === sb.sandbox)
    .reverse();
  const sbAudits = (stateQuery.data?.audit_events ?? [])
    .filter((ev) => ev.tenant === sb.tenant && ev.sandbox === sb.sandbox)
    .reverse();
  const sbExecReqs = (stateQuery.data?.exec_requests ?? []).filter(
    (r) => r.tenant === sb.tenant && r.sandbox === sb.sandbox,
  );
  const sbExecResults = stateQuery.data?.exec_results ?? [];
  const checkpoints = checkpointsQuery.data ?? [];

  const openFork = (cpId?: string) => {
    setForkChildId("");
    setForkCheckpoint(cpId ?? sb.checkpoint?.checkpoint_id ?? "");
    setForkOpen(true);
  };

  return (
    <>
      <Page
        layout="rail"
        header={
          <div className="console-page-header border-b border-[var(--border-chrome)]">
            <div className="console-page-header-primary justify-between flex-wrap py-2">
              <div className="flex min-w-0 items-center gap-2.5">
                <h1 className="truncate font-mono text-base font-semibold text-fg">{sb.sandbox}</h1>
                <StatusPill status={sb.observed} />
                {sb.policy.profile && <TagPill>{sb.policy.profile}</TagPill>}
                {sb.policy.template && <TagPill mono>{sb.policy.template}</TagPill>}
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                {sb.observed === "Running" && (
                  <>
                    <Button
                      variant="outline"
                      size="sm"
                      loading={lifecycleMutation.isPending}
                      onClick={() => lifecycleMutation.mutate({ kind: "snapshot" })}
                    >
                      <CameraIcon className="size-3.5" />
                      Snapshot
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      loading={lifecycleMutation.isPending}
                      onClick={() => lifecycleMutation.mutate({ kind: "pause" })}
                    >
                      <PauseIcon className="size-3.5" />
                      Pause
                    </Button>
                  </>
                )}
                {sb.observed === "Paused" && (
                  <Button
                    size="sm"
                    loading={lifecycleMutation.isPending}
                    onClick={() => lifecycleMutation.mutate({ kind: "resume" })}
                  >
                    <PlayIcon className="size-3.5" />
                    Resume
                  </Button>
                )}
                {(sb.checkpoint || checkpoints.length > 0) && (
                  <Button variant="outline" size="sm" onClick={() => openFork()}>
                    <GitForkIcon className="size-3.5" />
                    Fork
                  </Button>
                )}
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    setPreviewResult(null);
                    setPreviewOpen(true);
                  }}
                >
                  <GlobeIcon className="size-3.5" />
                  Preview URL
                </Button>
                {sb.observed !== "Stopped" && (
                  <Button
                    variant="destructive"
                    size="sm"
                    loading={lifecycleMutation.isPending}
                    onClick={() => lifecycleMutation.mutate({ kind: "destroy" })}
                  >
                    <Trash2Icon className="size-3.5" />
                    Destroy
                  </Button>
                )}
              </div>
            </div>
          </div>
        }
        rail={
          <>
            <section className="console-property-group">
              <h2 className="console-property-group-title">Runtime identity</h2>
              <dl className="console-property-list">
                {(showTenants || sb.tenant !== "default") && (
                  <div className="console-property-row">
                    <dt>Tenant</dt>
                    <dd className="font-mono text-xs">{sb.tenant}</dd>
                  </div>
                )}
                <div className="console-property-row">
                  <dt>Desired</dt>
                  <dd>
                    <StatusPill status={sb.desired} />
                  </dd>
                </div>
                <div className="console-property-row">
                  <dt>Node</dt>
                  <dd className="font-mono text-xs">
                    {sb.assigned_node ? (
                      <Link to="/nodes" className="underline decoration-border-strong underline-offset-2 hover:text-fg">
                        {sb.assigned_node}
                      </Link>
                    ) : (
                      "unassigned"
                    )}
                  </dd>
                </div>
                <div className="console-property-row">
                  <dt>Pool</dt>
                  <dd className="font-mono text-xs">{sb.policy.pool || "default"}</dd>
                </div>
                <div className="console-property-row">
                  <dt>Shape</dt>
                  <dd className="font-mono text-xs">
                    {sb.spec.vcpu_count} vCPU · {formatMiB(sb.spec.memory_mib)}
                    {sb.policy.disk_size_mib ? ` · ${formatMiB(sb.policy.disk_size_mib)}` : ""}
                  </dd>
                </div>
                <div className="console-property-row">
                  <dt>Image</dt>
                  <dd>
                    <CopyChip value={sb.spec.image_ref} />
                  </dd>
                </div>
                <div className="console-property-row">
                  <dt>Revision</dt>
                  <dd className="font-mono text-xs">
                    r{sb.revision} · gen {sb.runtime_generation} · fence {sb.fence_token}
                  </dd>
                </div>
                <div className="console-property-row">
                  <dt>Checkpoint</dt>
                  <dd className="font-mono text-xs">
                    {sb.checkpoint?.checkpoint_id ?? "–"}
                  </dd>
                </div>
              </dl>
            </section>

            <section className="console-property-group">
              <div className="mb-2 flex items-center justify-between">
                <h2 className="console-property-group-title !m-0">Lease & lifecycle</h2>
                {sb.observed !== "Stopped" && (
                  <Button
                    variant="ghost"
                    size="xs"
                    loading={lifecycleMutation.isPending}
                    onClick={() => lifecycleMutation.mutate({ kind: "renew" })}
                  >
                    <ClockIcon className="size-3" />
                    +30m
                  </Button>
                )}
              </div>
              <dl className="console-property-list">
                <div className="console-property-row">
                  <dt>Lease exp</dt>
                  <dd className="font-mono text-xs">
                    {sb.lease.expires_at_unix_ms
                      ? formatRelativeTime(sb.lease.expires_at_unix_ms)
                      : "none"}
                  </dd>
                </div>
                <div className="console-property-row">
                  <dt>Hard TTL</dt>
                  <dd className="font-mono text-xs">
                    {sb.lease.hard_deadline_unix_ms
                      ? formatTimestamp(sb.lease.hard_deadline_unix_ms)
                      : "none"}
                  </dd>
                </div>
                <div className="console-property-row">
                  <dt>Renewal win</dt>
                  <dd className="font-mono text-xs">
                    {formatDurationMs(sb.lease.renewal_window_ms)}
                  </dd>
                </div>
                <div className="console-property-row">
                  <dt>Last active</dt>
                  <dd className="text-xs text-fg-muted">
                    {formatRelativeTime(sb.last_activity_unix_ms)}
                  </dd>
                </div>
                <div className="console-property-row">
                  <dt>Disruption</dt>
                  <dd className="font-mono text-xs">
                    {sb.policy.disruption ?? "migrate_when_idle"}
                  </dd>
                </div>
              </dl>
            </section>
          </>
        }
      >
        <Tabs defaultValue="exec">
          <TabsList>
            <TabsTrigger value="exec">
              <TerminalIcon className="size-3.5" />
              Exec terminal
            </TabsTrigger>
            <TabsTrigger value="checkpoints">
              <CameraIcon className="size-3.5" />
              Checkpoints ({checkpoints.length})
            </TabsTrigger>
            <TabsTrigger value="policy">
              <ShieldIcon className="size-3.5" />
              Policy & Spec
            </TabsTrigger>
            <TabsTrigger value="activity">
              Operations & Audit ({sbOperations.length + sbAudits.length})
            </TabsTrigger>
          </TabsList>

          <TabsContent value="exec">
            <SandboxExecPanel
              sandbox={sb}
              historicalRequests={sbExecReqs}
              historicalResults={sbExecResults}
            />
          </TabsContent>

          <TabsContent value="checkpoints">
            <ConsolePanel
              title="Checkpoint history"
              description="Durable VM state & memory snapshots for rollback or copy-on-write fork."
              action={
                sb.observed === "Running" ? (
                  <Button
                    size="sm"
                    loading={lifecycleMutation.isPending}
                    onClick={() => lifecycleMutation.mutate({ kind: "snapshot" })}
                  >
                    <CameraIcon className="size-3.5" />
                    Take snapshot
                  </Button>
                ) : null
              }
            >
              {checkpoints.length === 0 ? (
                <div className="p-4">
                  <EmptyState
                    size="sm"
                    title="No checkpoints recorded"
                    body="Pause or snapshot this sandbox to capture guest memory and writable disk."
                  />
                </div>
              ) : (
                <div className="divide-y divide-[var(--border-chrome)]">
                  {checkpoints.map((cp) => (
                    <div
                      key={cp.checkpoint_id}
                      className="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
                    >
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-xs font-medium text-fg">
                            {cp.checkpoint_id}
                          </span>
                          <StatusPill status={cp.status} />
                          {cp.storage_bytes != null && (
                            <TagPill mono>{formatBytes(cp.storage_bytes)}</TagPill>
                          )}
                        </div>
                        <div className="text-[11px] text-fg-subtle">
                          node {cp.node_id ?? "–"} · created {formatTimestamp(cp.created_unix_ms)}
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5">
                        <Button
                          variant="outline"
                          size="xs"
                          onClick={() =>
                            lifecycleMutation.mutate({
                              kind: "restore",
                              checkpointId: cp.checkpoint_id,
                            })
                          }
                        >
                          <RotateCcwIcon className="size-3" />
                          Restore
                        </Button>
                        <Button
                          variant="outline"
                          size="xs"
                          onClick={() => openFork(cp.checkpoint_id)}
                        >
                          <GitForkIcon className="size-3" />
                          Fork
                        </Button>
                        <Button
                          variant="destructive"
                          size="xs"
                          loading={deleteCpMutation.isPending}
                          onClick={() => deleteCpMutation.mutate(cp.checkpoint_id)}
                        >
                          <Trash2Icon className="size-3" />
                        </Button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </ConsolePanel>
          </TabsContent>

          <TabsContent value="policy" className="space-y-4">
            <ConsolePanel
              title="Network & Egress Policy"
              description="Enforced via zero-NIC virtio-vsock mabox-proxy or virtio-net/TAP nftables."
            >
              <div className="grid gap-3 p-4 sm:grid-cols-2">
                <div>
                  <div className="text-[11px] text-fg-subtle">Mode</div>
                  <div className="mt-0.5 font-mono text-xs text-fg">
                    {sb.policy.network?.mode ?? "airgapped"}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-fg-subtle">Default verdicts</div>
                  <div className="mt-0.5 font-mono text-xs text-fg">
                    egress: {sb.policy.network?.default_egress ?? "Deny"} · ingress:{" "}
                    {sb.policy.network?.default_ingress ?? "Deny"}
                  </div>
                </div>
                <div className="sm:col-span-2">
                  <div className="text-[11px] text-fg-subtle">Allowed hosts (L7)</div>
                  <div className="mt-1 flex flex-wrap gap-1.5">
                    {(sb.policy.network?.allowed_hosts ?? []).length > 0 ? (
                      sb.policy.network!.allowed_hosts!.map((h) => (
                        <TagPill key={h} mono>
                          {h}
                        </TagPill>
                      ))
                    ) : (
                      <span className="text-xs text-fg-subtle">None</span>
                    )}
                  </div>
                </div>
              </div>
            </ConsolePanel>

            {(sb.policy.secrets?.length ?? 0) > 0 && (
              <ConsolePanel
                title="Placeholder Secret Bindings"
                description="Real values resolve strictly in host proxy memory; guests only see placeholders."
              >
                <div className="divide-y divide-[var(--border-chrome)]">
                  {sb.policy.secrets!.map((sec) => (
                    <div key={sec.env_name} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-xs">
                      <span className="font-mono font-medium text-fg">{sec.env_name}</span>
                      <span className="font-mono text-fg-muted">{sec.secret_ref}</span>
                      <div className="flex flex-wrap gap-1">
                        {sec.allowed_hosts.map((h) => (
                          <TagPill key={h} mono>
                            {h}
                          </TagPill>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              </ConsolePanel>
            )}

            {(sb.policy.mounts?.length ?? 0) > 0 && (
              <ConsolePanel title="Mounts">
                <div className="divide-y divide-[var(--border-chrome)]">
                  {sb.policy.mounts!.map((m) => (
                    <div key={m.mount_path} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-xs">
                      <span className="font-mono text-fg">{m.mount_path}</span>
                      <TagPill mono>{m.kind ?? "host_path"}</TagPill>
                      <span className="font-mono text-fg-muted">{m.source || "(tmpfs)"}</span>
                      <TagPill>{m.write_mode ?? (m.read_only ? "read_only" : "read_write")}</TagPill>
                    </div>
                  ))}
                </div>
              </ConsolePanel>
            )}

            <ConsolePanel title="Raw persisted record">
              <div className="p-3">
                <pre className="console-detail-code-block">{JSON.stringify(sb, null, 2)}</pre>
              </div>
            </ConsolePanel>
          </TabsContent>

          <TabsContent value="activity" className="space-y-4">
            <ConsolePanel title={`Operations (${sbOperations.length})`}>
              {sbOperations.length === 0 ? (
                <div className="p-4 text-xs text-fg-subtle">No operations recorded.</div>
              ) : (
                <div className="divide-y divide-[var(--border-chrome)]">
                  {sbOperations.slice(0, 20).map((op) => (
                    <div key={op.id} className="flex items-center justify-between gap-3 px-4 py-2.5 text-xs">
                      <div className="flex min-w-0 items-center gap-2">
                        <span className="font-mono text-fg">{op.kind}</span>
                        <span className="truncate font-mono text-fg-subtle">{op.id}</span>
                      </div>
                      <div className="flex items-center gap-2">
                        {op.error && (
                          <span className="max-w-xs truncate text-danger" title={op.error}>
                            {op.error}
                          </span>
                        )}
                        <StatusPill status={op.phase} />
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </ConsolePanel>

            <ConsolePanel title={`Audit events (${sbAudits.length})`}>
              {sbAudits.length === 0 ? (
                <div className="p-4 text-xs text-fg-subtle">No audit events recorded.</div>
              ) : (
                <div className="divide-y divide-[var(--border-chrome)]">
                  {sbAudits.slice(0, 25).map((ev) => (
                    <div key={ev.event_id} className="flex items-center justify-between gap-3 px-4 py-2.5 text-xs">
                      <div className="flex min-w-0 items-center gap-2">
                        <TagPill mono>{ev.action}</TagPill>
                        <span className="text-fg-muted">{ev.actor}</span>
                      </div>
                      <span className="font-mono text-[11px] text-fg-subtle">
                        {formatTimestamp(ev.at_unix_ms)}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </ConsolePanel>
          </TabsContent>
        </Tabs>
      </Page>

      {/* Fork Dialog */}
      <Dialog open={forkOpen} onOpenChange={setForkOpen}>
        <DialogContent className="max-w-md">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              forkMutation.mutate();
            }}
          >
            <DialogHeader>
              <DialogTitle>Fork sandbox</DialogTitle>
              <DialogDescription>
                Create an instant metadata-only copy-on-write branch from a sealed checkpoint.
              </DialogDescription>
            </DialogHeader>
            <DialogBody>
              {!requireGeneratedId && (
                <Field
                  label="Child sandbox ID (optional)"
                  hint="Leave empty for a server-generated unpredictable ID"
                >
                  <Input
                    value={forkChildId}
                    onChange={(e) => setForkChildId(e.target.value)}
                    placeholder="Auto-generated (sb-…)"
                    className="font-mono text-xs"
                  />
                </Field>
              )}
              <Field label="Source checkpoint">
                <SelectInput
                  value={forkCheckpoint}
                  onChange={(e) => setForkCheckpoint(e.target.value)}
                >
                  <option value="">Latest checkpoint ({sb.checkpoint?.checkpoint_id ?? "auto"})</option>
                  {checkpoints.map((cp) => (
                    <option key={cp.checkpoint_id} value={cp.checkpoint_id}>
                      {cp.checkpoint_id} ({formatTimestamp(cp.created_unix_ms)})
                    </option>
                  ))}
                </SelectInput>
              </Field>
            </DialogBody>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setForkOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" loading={forkMutation.isPending}>
                Fork & start
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Preview URL Dialog */}
      <Dialog open={previewOpen} onOpenChange={setPreviewOpen}>
        <DialogContent className="max-w-md">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              previewMutation.mutate();
            }}
          >
            <DialogHeader>
              <DialogTitle>Generate signed preview URL</DialogTitle>
              <DialogDescription>
                Expose an HTTP/WebSocket port inside the air-gapped guest via mabox-edge-proxy.
              </DialogDescription>
            </DialogHeader>
            <DialogBody>
              <div className="grid grid-cols-2 gap-3">
                <Field label="Guest port" required>
                  <Input
                    type="number"
                    min={1}
                    max={65535}
                    value={previewPort}
                    onChange={(e) => setPreviewPort(e.target.value)}
                    className="font-mono text-xs"
                    required
                  />
                </Field>
                <Field label="Path">
                  <Input
                    value={previewPath}
                    onChange={(e) => setPreviewPath(e.target.value)}
                    className="font-mono text-xs"
                  />
                </Field>
              </div>
              {previewResult && (
                <div className="rounded-md border border-[var(--border-chrome)] bg-bg-sidebar p-3 space-y-2">
                  <div className="text-[11px] text-fg-subtle">Signed preview URL</div>
                  <div className="flex items-center justify-between gap-2">
                    <CopyChip value={previewResult} className="text-fg" />
                    <a
                      href={previewResult}
                      target="_blank"
                      rel="noreferrer"
                      className="text-fg-muted hover:text-fg"
                    >
                      <ExternalLinkIcon className="size-3.5" />
                    </a>
                  </div>
                </div>
              )}
            </DialogBody>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setPreviewOpen(false)}>
                Close
              </Button>
              <Button type="submit" loading={previewMutation.isPending}>
                Generate URL
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  );
}
