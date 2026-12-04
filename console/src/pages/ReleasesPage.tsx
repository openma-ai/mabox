import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  FastForwardIcon,
  PauseIcon,
  PlayIcon,
  PlusIcon,
  RocketIcon,
  RotateCcwIcon,
  ShieldAlertIcon,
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
import { Input, SelectInput, Textarea } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ConsolePanel, EmptyState, Field, Page, Skeleton } from "@/components/ConsoleSurface";
import { StatusPill, TagPill } from "@/components/StatusPill";
import { MaboxApiError, maboxApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { formatRelativeTime } from "@/lib/format";
import type { RolloutPhase, RolloutStrategy } from "@/lib/types";
import { cn } from "@/lib/utils";

const PHASES: RolloutPhase[] = [
  "schema_expand",
  "control_plane",
  "edge_plane",
  "canary_worker",
  "worker_waves",
  "finalize",
];

export function ReleasesPage() {
  const queryClient = useQueryClient();
  const { settings } = useConnection();

  const [newReleaseOpen, setNewReleaseOpen] = useState(false);
  const [relId, setRelId] = useState("");
  const [relSha, setRelSha] = useState("");
  const [relNotes, setRelNotes] = useState("");

  const [newRolloutOpen, setNewRolloutOpen] = useState(false);
  const [rolloutTarget, setRolloutTarget] = useState("");
  const [rolloutPool, setRolloutPool] = useState("default");
  const [rolloutStrategy, setRolloutStrategy] = useState<RolloutStrategy>("auto");

  const poll = settings.pollIntervalMs || false;

  const releasesQuery = useQuery({
    queryKey: ["releases", settings.endpoint, settings.token],
    queryFn: ({ signal }) => maboxApi.listReleases(signal),
    refetchInterval: poll,
  });

  const rolloutsQuery = useQuery({
    queryKey: ["rollouts", settings.endpoint, settings.token],
    queryFn: ({ signal }) => maboxApi.listRollouts(undefined, signal),
    refetchInterval: poll,
  });

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ["releases"] });
    void queryClient.invalidateQueries({ queryKey: ["rollouts"] });
  };

  const registerReleaseMutation = useMutation({
    mutationFn: () =>
      maboxApi.registerRelease({
        release_id: relId.trim(),
        git_sha: relSha.trim() || undefined,
        notes: relNotes.trim() || undefined,
      }),
    onSuccess: (rel) => {
      invalidate();
      toast.success(`Registered release ${rel.release_id}`);
      setNewReleaseOpen(false);
      setRelId("");
      setRelSha("");
      setRelNotes("");
    },
    onError: (err: Error) => toast.error(err.message),
  });

  const startRolloutMutation = useMutation({
    mutationFn: () =>
      maboxApi.startRollout({
        targetReleaseId: rolloutTarget,
        pool: rolloutPool.trim() || "default",
        strategy: rolloutStrategy,
      }),
    onSuccess: (r) => {
      invalidate();
      toast.success(`Started rollout ${r.rollout_id}`);
      setNewRolloutOpen(false);
    },
    onError: (err: Error) => toast.error(err.message),
  });

  const rolloutActionMutation = useMutation({
    mutationFn: async (input: { id: string; kind: "promote" | "pause" | "resume" | "rollback" }) => {
      if (input.kind === "promote") return maboxApi.promoteRollout(input.id, false);
      if (input.kind === "pause") return maboxApi.pauseRollout(input.id);
      if (input.kind === "resume") return maboxApi.resumeRollout(input.id);
      return maboxApi.rollbackRollout(input.id, "manual console rollback");
    },
    onSuccess: (_res, vars) => {
      invalidate();
      toast.success(`Rollout ${vars.kind} succeeded`);
    },
    onError: (err: Error) => toast.error(err.message),
  });

  const forbidden =
    (releasesQuery.error instanceof MaboxApiError && releasesQuery.error.status === 403) ||
    (rolloutsQuery.error instanceof MaboxApiError && rolloutsQuery.error.status === 403);

  const releases = releasesQuery.data ?? [];
  const rollouts = rolloutsQuery.data ?? [];

  return (
    <Page>
      <div className="mb-5 flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-fg">Releases & Rollouts</h1>
          <p className="mt-1 text-sm text-fg-muted">
            Immutable release manifests and multi-plane progressive rollouts with Track A shim
            reattach, Track B Surge-and-Drain, and &lt;10s SLO auto-rollback.
          </p>
        </div>

        {!forbidden && (
          <div className="flex items-center gap-2">
            <Button variant="outline" size="sm" onClick={() => setNewReleaseOpen(true)}>
              <PlusIcon className="size-3.5" />
              Register release
            </Button>
            <Button
              size="sm"
              disabled={releases.length === 0}
              onClick={() => {
                setRolloutTarget(releases[0]?.release_id ?? "");
                setNewRolloutOpen(true);
              }}
            >
              <RocketIcon className="size-3.5" />
              Start rollout
            </Button>
          </div>
        )}
      </div>

      {forbidden ? (
        <EmptyState
          size="lg"
          icon={<ShieldAlertIcon className="size-8 text-warning" />}
          title="Admin privileges required"
          body="Release and rollout orchestration endpoints require an admin API token."
        />
      ) : (
        <Tabs defaultValue="rollouts">
          <TabsList>
            <TabsTrigger value="rollouts">Rollouts ({rollouts.length})</TabsTrigger>
            <TabsTrigger value="releases">Release manifests ({releases.length})</TabsTrigger>
          </TabsList>

          <TabsContent value="rollouts" className="space-y-3">
            {rolloutsQuery.isLoading ? (
              <Skeleton className="h-44 w-full" />
            ) : rollouts.length === 0 ? (
              <EmptyState
                size="lg"
                icon={<RocketIcon className="size-8" />}
                title="No progressive rollouts yet"
                body="Register a release manifest first, then start a staged canary & wave rollout."
              />
            ) : (
              rollouts.map((r) => {
                const phaseIdx = PHASES.indexOf(r.phase);
                return (
                  <ConsolePanel
                    key={r.rollout_id}
                    title={
                      <span className="flex flex-wrap items-center gap-2 font-mono text-sm">
                        <span>{r.rollout_id}</span>
                        <StatusPill status={r.status} />
                        <TagPill mono>{r.effective_strategy}</TagPill>
                        <TagPill mono>pool:{r.pool}</TagPill>
                      </span>
                    }
                    description={`${r.from_release_id || "(initial)"} → ${r.target_release_id} · updated ${formatRelativeTime(r.updated_unix_ms)}`}
                    action={
                      <div className="flex items-center gap-1.5">
                        {r.status === "running" && (
                          <>
                            <Button
                              size="xs"
                              loading={rolloutActionMutation.isPending}
                              onClick={() =>
                                rolloutActionMutation.mutate({ id: r.rollout_id, kind: "promote" })
                              }
                            >
                              <FastForwardIcon className="size-3" />
                              Promote
                            </Button>
                            <Button
                              variant="outline"
                              size="xs"
                              loading={rolloutActionMutation.isPending}
                              onClick={() =>
                                rolloutActionMutation.mutate({ id: r.rollout_id, kind: "pause" })
                              }
                            >
                              <PauseIcon className="size-3" />
                              Pause
                            </Button>
                          </>
                        )}
                        {r.status === "paused" && (
                          <Button
                            size="xs"
                            loading={rolloutActionMutation.isPending}
                            onClick={() =>
                              rolloutActionMutation.mutate({ id: r.rollout_id, kind: "resume" })
                            }
                          >
                            <PlayIcon className="size-3" />
                            Resume
                          </Button>
                        )}
                        {(r.status === "running" || r.status === "paused") && (
                          <Button
                            variant="destructive"
                            size="xs"
                            loading={rolloutActionMutation.isPending}
                            onClick={() =>
                              rolloutActionMutation.mutate({ id: r.rollout_id, kind: "rollback" })
                            }
                          >
                            <RotateCcwIcon className="size-3" />
                            Rollback
                          </Button>
                        )}
                      </div>
                    }
                  >
                    <div className="space-y-4 p-4">
                      {/* Multi-plane DAG visualizer */}
                      <div className="grid grid-cols-2 gap-2 sm:grid-cols-6">
                        {PHASES.map((phase, idx) => {
                          const done = r.status === "succeeded" || idx < phaseIdx;
                          const current = r.status !== "succeeded" && idx === phaseIdx;
                          return (
                            <div
                              key={phase}
                              className={cn(
                                "rounded-md border px-2.5 py-2 font-mono text-[11px]",
                                done
                                  ? "border-success/30 bg-success-subtle text-success"
                                  : current
                                    ? "border-fg/35 bg-[var(--pill-active-bg)] text-fg font-semibold"
                                    : "border-[var(--border-chrome)] bg-bg-sidebar text-fg-subtle",
                              )}
                            >
                              <div className="text-[10px] opacity-60">0{idx + 1}</div>
                              <div className="truncate">{phase}</div>
                            </div>
                          );
                        })}
                      </div>

                      {r.last_slo_report && (
                        <div className="grid grid-cols-2 gap-3 rounded-md border border-[var(--border-chrome)] bg-bg-sidebar p-3 font-mono text-xs sm:grid-cols-4">
                          <div>
                            <div className="text-[10px] text-fg-subtle">v_new / v_old nodes</div>
                            <div className="mt-0.5 text-fg">
                              {r.last_slo_report.v_new_node_count} /{" "}
                              {r.last_slo_report.v_old_node_count}
                            </div>
                          </div>
                          <div>
                            <div className="text-[10px] text-fg-subtle">Error rate</div>
                            <div className="mt-0.5 text-fg">
                              {r.last_slo_report.v_new_error_rate_bps} bps (
                              {r.last_slo_report.v_new_ops_failed}/
                              {r.last_slo_report.v_new_ops_total})
                            </div>
                          </div>
                          <div>
                            <div className="text-[10px] text-fg-subtle">Unexpected restarts</div>
                            <div className="mt-0.5 text-fg">
                              {r.last_slo_report.v_new_unexpected_restarts}
                            </div>
                          </div>
                          <div>
                            <div className="text-[10px] text-fg-subtle">SLO verdict</div>
                            <div className="mt-0.5">
                              <StatusPill
                                status={r.last_slo_report.healthy ? "healthy" : "failed"}
                              />
                            </div>
                          </div>
                        </div>
                      )}

                      {r.rollback_reason && (
                        <div className="rounded border border-danger/30 bg-danger-subtle px-3 py-2 text-xs text-danger">
                          Rollback reason: {r.rollback_reason}
                        </div>
                      )}
                    </div>
                  </ConsolePanel>
                );
              })
            )}
          </TabsContent>

          <TabsContent value="releases">
            {releasesQuery.isLoading ? (
              <Skeleton className="h-44 w-full" />
            ) : releases.length === 0 ? (
              <EmptyState
                size="lg"
                title="No release manifests registered"
                body="Register an immutable release manifest to coordinate progressive worker upgrades."
                action={<Button onClick={() => setNewReleaseOpen(true)}>Register release</Button>}
              />
            ) : (
              <ConsolePanel title={`Releases (${releases.length})`}>
                <div className="divide-y divide-[var(--border-chrome)]">
                  {releases.map((rel) => (
                    <div
                      key={rel.release_id}
                      className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs"
                    >
                      <div className="space-y-1">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-sm font-medium text-fg">
                            {rel.release_id}
                          </span>
                          {rel.git_sha && <TagPill mono>{rel.git_sha.slice(0, 8)}</TagPill>}
                          {rel.runtime_compat && (
                            <TagPill mono>{rel.runtime_compat.compat_class_id}</TagPill>
                          )}
                        </div>
                        {rel.notes && <p className="text-fg-muted">{rel.notes}</p>}
                      </div>
                      <span className="font-mono text-fg-subtle">
                        {formatRelativeTime(rel.created_unix_ms)}
                      </span>
                    </div>
                  ))}
                </div>
              </ConsolePanel>
            )}
          </TabsContent>
        </Tabs>
      )}

      {/* Register Release Dialog */}
      <Dialog open={newReleaseOpen} onOpenChange={setNewReleaseOpen}>
        <DialogContent className="max-w-md">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              registerReleaseMutation.mutate();
            }}
          >
            <DialogHeader>
              <DialogTitle>Register release manifest</DialogTitle>
              <DialogDescription>
                Persist an immutable release bundle on the control plane.
              </DialogDescription>
            </DialogHeader>
            <DialogBody>
              <Field label="Release ID" required>
                <Input
                  value={relId}
                  onChange={(e) => setRelId(e.target.value)}
                  placeholder="2026.12.03-rc1"
                  className="font-mono text-xs"
                  required
                />
              </Field>
              <Field label="Git SHA (optional)">
                <Input
                  value={relSha}
                  onChange={(e) => setRelSha(e.target.value)}
                  placeholder="a1b2c3d4"
                  className="font-mono text-xs"
                />
              </Field>
              <Field label="Release notes">
                <Textarea
                  value={relNotes}
                  onChange={(e) => setRelNotes(e.target.value)}
                  rows={2}
                />
              </Field>
            </DialogBody>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setNewReleaseOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" loading={registerReleaseMutation.isPending}>
                Register
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Start Rollout Dialog */}
      <Dialog open={newRolloutOpen} onOpenChange={setNewRolloutOpen}>
        <DialogContent className="max-w-md">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              startRolloutMutation.mutate();
            }}
          >
            <DialogHeader>
              <DialogTitle>Start progressive rollout</DialogTitle>
              <DialogDescription>
                Orchestrate multi-plane upgrade across control, edge, canary, and worker waves.
              </DialogDescription>
            </DialogHeader>
            <DialogBody>
              <Field label="Target release" required>
                <SelectInput
                  value={rolloutTarget}
                  onChange={(e) => setRolloutTarget(e.target.value)}
                  required
                >
                  {releases.map((r) => (
                    <option key={r.release_id} value={r.release_id}>
                      {r.release_id}
                    </option>
                  ))}
                </SelectInput>
              </Field>
              <div className="grid grid-cols-2 gap-3">
                <Field label="Worker pool">
                  <Input
                    value={rolloutPool}
                    onChange={(e) => setRolloutPool(e.target.value)}
                    className="font-mono text-xs"
                  />
                </Field>
                <Field label="Strategy">
                  <SelectInput
                    value={rolloutStrategy}
                    onChange={(e) => setRolloutStrategy(e.target.value as RolloutStrategy)}
                  >
                    <option value="auto">Auto (Track A/B)</option>
                    <option value="in_place_reattach">Track A — In-place shim reattach</option>
                    <option value="surge_and_drain">Track B — Surge &amp; Drain</option>
                  </SelectInput>
                </Field>
              </div>
            </DialogBody>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setNewRolloutOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" loading={startRolloutMutation.isPending}>
                Start rollout
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </Page>
  );
}
