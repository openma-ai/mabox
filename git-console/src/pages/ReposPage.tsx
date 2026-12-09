import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowDownIcon,
  ArrowLeftRightIcon,
  ArrowUpRightIcon,
  FlameIcon,
  GitBranchIcon,
  PlusIcon,
  RadioIcon,
  RefreshCwIcon,
} from "lucide-react";
import { Link } from "react-router";
import { toast } from "sonner";

import { OfflineDemoBanner } from "@/components/OfflineDemoBanner";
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
import { Field, Input, SelectInput } from "@/components/ui/input";
import { maboxGitApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { formatRelativeTime, parseRepoParts, resolveChangeTitle, shortSha } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import { useRepoScope } from "@/lib/repo-scope";
import type { MirrorSyncMode, MirrorView } from "@/lib/types";
import { cn } from "@/lib/utils";

export function ReposPage() {
  const { t } = useI18n();
  const { settings } = useConnection();
  const { activeRepo } = useRepoScope();
  const queryClient = useQueryClient();

  const [addOpen, setAddOpen] = useState(false);
  const [repoSlug, setRepoSlug] = useState("");
  const [syncMode, setSyncMode] = useState<MirrorSyncMode>("bidirectional");
  const [defaultBranch, setDefaultBranch] = useState("main");
  const [bakeNow, setBakeNow] = useState(true);
  const [bakingRepo, setBakingRepo] = useState<string | null>(null);

  const poll = !settings.demoMode && settings.pollIntervalMs > 0 ? settings.pollIntervalMs : false;

  const mirrorsQuery = useQuery({
    queryKey: ["mirrors", settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.listMirrors(signal),
    refetchInterval: poll,
  });

  const changesQuery = useQuery({
    queryKey: ["changes", settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.listChanges(undefined, signal),
    refetchInterval: poll,
  });

  const queueQuery = useQuery({
    queryKey: ["merge-queue", settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.getMergeQueue(undefined, signal),
    refetchInterval: poll,
  });

  const primaryRepo = activeRepo || mirrorsQuery.data?.mirrors[0]?.repo_id || "acme/shop";
  const primaryParts = parseRepoParts(primaryRepo);

  const refsQuery = useQuery({
    queryKey: ["repo-refs", primaryParts.owner, primaryParts.repo, settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.getRepoRefs(primaryParts.owner, primaryParts.repo, signal),
    enabled: Boolean(primaryParts.owner && primaryParts.repo),
  });

  const registerMutation = useMutation({
    mutationFn: () =>
      maboxGitApi.registerMirror({
        repo: repoSlug.trim(),
        sync_mode: syncMode,
        default_branch: defaultBranch.trim() || undefined,
        bake_now: bakeNow,
      }),
    onSuccess: (res) => {
      toast.success(`Mirror ${res.mirror.repo_id} registered`);
      setAddOpen(false);
      setRepoSlug("");
      void queryClient.invalidateQueries({ queryKey: ["mirrors"] });
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : "Failed to register mirror");
    },
  });

  const bakeMutation = useMutation({
    mutationFn: async (mirror: MirrorView) => {
      setBakingRepo(mirror.repo_id);
      return maboxGitApi.bakeMirror(mirror.owner, mirror.repo);
    },
    onSuccess: (res) => {
      toast.success(`Golden Snapshot baked for ${res.mirror.repo_id}`);
      void queryClient.invalidateQueries({ queryKey: ["mirrors"] });
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : "Snapshot bake failed");
    },
    onSettled: () => setBakingRepo(null),
  });

  const allMirrors = mirrorsQuery.data?.mirrors ?? [];
  const mirrors = activeRepo
    ? allMirrors.filter((m) => m.repo_id === activeRepo)
    : allMirrors;

  const allChanges = changesQuery.data?.changes ?? [];
  const activeChanges = (activeRepo
    ? allChanges.filter((c) => c.repo_id === activeRepo)
    : allChanges
  ).slice(0, 5);

  const queuedTotal = (queueQuery.data?.queues ?? []).reduce(
    (sum, q) => sum + q.queued_changes.length,
    0,
  );
  const bakedCount = allMirrors.filter(
    (m) => m.main_template_id ?? m.current_main_template_id,
  ).length;

  const liveRefs = [
    ...(refsQuery.data?.refs ?? [])
      .filter((r) => r.category === "live")
      .map((r) => ({ repo_id: primaryRepo, ref_name: r.ref_name, oid: r.oid })),
    ...allChanges
      .flatMap((c) =>
        (c.attempts ?? [])
          .filter((a) => a.projected_git_ref)
          .map((a) => ({
            repo_id: c.repo_id,
            ref_name: a.projected_git_ref as string,
            oid: a.head_commit_sha,
          })),
      ),
  ].filter(
    (item, index, arr) =>
      arr.findIndex((x) => x.ref_name === item.ref_name && x.repo_id === item.repo_id) === index,
  );

  return (
    <div className="forge-page">
      {/* Compact Header + Inline Telemetry Strip */}
      <div className="forge-page-header">
        <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
          <h1 className="forge-page-title">{t.repos.title}</h1>
          <div className="forge-telemetry-strip" aria-label="Workspace telemetry">
            <span>
              <strong>{allMirrors.length}</strong> repos
            </span>
            <span aria-hidden="true">·</span>
            <span>
              <strong>{bakedCount}</strong> warm snapshots
            </span>
            <span aria-hidden="true">·</span>
            <Link to="/changes" className="text-fg-subtle no-underline hover:text-fg">
              <strong>{allChanges.length}</strong> active MRs
            </Link>
            <span aria-hidden="true">·</span>
            <Link to="/queue" className="text-fg-subtle no-underline hover:text-fg">
              <strong>{queuedTotal}</strong> queued
            </Link>
          </div>
        </div>

        <div className="flex items-center gap-1.5">
          <Button
            variant="ghost"
            size="xs"
            onClick={() => void queryClient.invalidateQueries()}
            loading={mirrorsQuery.isFetching}
            aria-label={t.common.refresh}
          >
            <RefreshCwIcon className="size-3" />
          </Button>
          <Button size="xs" onClick={() => setAddOpen(true)}>
            <PlusIcon className="size-3" />
            {t.repos.addMirror}
          </Button>
        </div>
      </div>

      {mirrorsQuery.isError && <OfflineDemoBanner error={mirrorsQuery.error} />}

      {/* Borderless Hairline Repo List — Guaranteed Single-Line Aligned Actions */}
      <section aria-label="Mirrored repositories" className="mt-1">
        {mirrors.length === 0 ? (
          <div className="py-12 text-center text-xs text-fg-subtle">
            {mirrorsQuery.isLoading ? t.common.loading : t.common.empty}
          </div>
        ) : (
          <div className="forge-hairline-list">
            {mirrors.map((mirror) => {
              const templateId = mirror.main_template_id ?? mirror.current_main_template_id;
              const mainCommit = mirror.last_main_commit ?? mirror.current_main_sha;
              const updatedAt = mirror.updated_at_unix_ms ?? mirror.last_synced_at_ms;
              const isBaking = bakingRepo === mirror.repo_id;
              const isWarm = Boolean(templateId);

              return (
                <div key={mirror.repo_id} className="forge-repo-row">
                  {/* Col 1: Repo identity + branch/SHA */}
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 min-w-0">
                      <Link
                        to={`/refs?repo=${encodeURIComponent(mirror.repo_id)}`}
                        className="truncate font-mono text-[13px] font-medium text-fg no-underline hover:underline"
                      >
                        {mirror.repo_id}
                      </Link>
                      <span
                        title={
                          mirror.sync_mode === "bidirectional"
                            ? "Bidirectional GitHub mirror"
                            : "Pull-only GitHub mirror"
                        }
                        className="inline-flex shrink-0 items-center text-fg-subtle"
                      >
                        {mirror.sync_mode === "bidirectional" ? (
                          <ArrowLeftRightIcon className="size-3" />
                        ) : (
                          <ArrowDownIcon className="size-3" />
                        )}
                      </span>
                    </div>
                    <div className="mt-0.5 flex items-center gap-2 text-[11.5px] text-fg-subtle">
                      <span className="inline-flex items-center gap-1 font-mono text-fg-muted">
                        <GitBranchIcon className="size-3 text-fg-subtle" />
                        {mirror.default_branch}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono">{shortSha(mainCommit, 7)}</span>
                      <span aria-hidden="true">·</span>
                      <span>{formatRelativeTime(updatedAt)}</span>
                    </div>
                  </div>

                  {/* Col 2: Warm Golden Snapshot status */}
                  <div
                    className="forge-repo-meta-col flex shrink-0 items-center gap-2 text-[12px] whitespace-nowrap"
                    title={
                      templateId
                        ? `Golden Snapshot ${templateId} · ADR-011 Build/Runtime Isolated`
                        : "Not baked yet"
                    }
                  >
                    <span
                      className={cn(
                        "size-1.5 rounded-full shrink-0",
                        isWarm ? "bg-success" : "bg-fg-subtle",
                      )}
                    />
                    <span className={cn("font-mono text-[11.5px]", isWarm ? "text-fg-muted" : "text-fg-subtle")}>
                      {isWarm ? "warm · 42ms fork" : "cold · unbaked"}
                    </span>
                  </div>

                  {/* Col 3: Fixed single-line ghost actions */}
                  <div className="flex shrink-0 items-center gap-1 whitespace-nowrap">
                    <Link
                      to={`/refs?repo=${encodeURIComponent(mirror.repo_id)}`}
                      className="no-underline"
                    >
                      <Button variant="ghost" size="xs">
                        Refs
                      </Button>
                    </Link>
                    <Button
                      size="xs"
                      variant="ghost"
                      loading={isBaking}
                      loadingLabel={t.repos.baking}
                      onClick={() => bakeMutation.mutate(mirror)}
                      aria-label={`Bake ${mirror.repo_id}`}
                    >
                      <FlameIcon className="size-3 text-warning" />
                      {t.repos.bakeSnapshot}
                    </Button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* 2-Column Hairline Activity Feed */}
      <div className="mt-8 grid grid-cols-1 gap-8 lg:grid-cols-2">
        {/* Left: Active Changes */}
        <section aria-label="Active Changes">
          <div className="flex items-center justify-between border-b border-[var(--border-chrome)] pb-2">
            <h2 className="forge-section-label">Active Changes</h2>
            <Link
              to="/changes"
              className="inline-flex items-center gap-0.5 text-[11.5px] text-fg-subtle no-underline hover:text-fg"
            >
              View all
              <ArrowUpRightIcon className="size-3" />
            </Link>
          </div>

          <div className="forge-hairline-list">
            {activeChanges.length === 0 ? (
              <div className="py-6 text-xs text-fg-subtle">No active merge requests.</div>
            ) : (
              activeChanges.map((item) => {
                const isConflicted = item.conflict_state === "conflicted";
                return (
                  <Link
                    key={item.change_id}
                    to={`/changes/${encodeURIComponent(item.change_id)}`}
                    className="forge-hairline-row flex items-center justify-between gap-3 px-1.5 py-2.5 no-underline"
                  >
                    <div className="flex min-w-0 items-center gap-2.5">
                      <span
                        className={cn(
                          "size-1.5 shrink-0 rounded-full",
                          isConflicted
                            ? "bg-danger"
                            : item.status === "ready"
                              ? "bg-success"
                              : item.status === "queued"
                                ? "bg-warning"
                                : item.status === "merged"
                                  ? "bg-purple"
                                  : "bg-fg-subtle",
                        )}
                      />
                      <div className="min-w-0">
                        <div className="flex items-baseline gap-1.5">
                          <span className="truncate text-[12.5px] font-medium text-fg">
                            {resolveChangeTitle(item)}
                          </span>
                          {item.pr_number && (
                            <span className="shrink-0 font-mono text-[11px] text-fg-subtle">
                              #{item.pr_number}
                            </span>
                          )}
                        </div>
                        <div className="text-[11px] text-fg-subtle">
                          <span className="font-mono">{item.repo_id}</span>
                          {item.harness_ref && <span> · {item.harness_ref}</span>}
                          <span> · {formatRelativeTime(item.updated_at_ms)}</span>
                        </div>
                      </div>
                    </div>

                    <div className="shrink-0 font-mono text-[11.5px] tabular-nums">
                      {item.additions !== undefined && item.additions !== null ? (
                        <>
                          <span className="text-success">+{item.additions}</span>{" "}
                          <span className="text-danger">-{item.deletions ?? 0}</span>
                        </>
                      ) : (
                        <span className="text-fg-subtle">{shortSha(item.head_commit_sha, 7)}</span>
                      )}
                    </div>
                  </Link>
                );
              })
            )}
          </div>
        </section>

        {/* Right: Live refs/live/* Branches */}
        <section aria-label="Live sandbox refs">
          <div className="flex items-center justify-between border-b border-[var(--border-chrome)] pb-2">
            <h2 className="forge-section-label">
              Live <code className="font-mono normal-case">refs/live/*</code> Branches
            </h2>
            <Link
              to={`/refs?repo=${encodeURIComponent(primaryRepo)}`}
              className="inline-flex items-center gap-0.5 text-[11.5px] text-fg-subtle no-underline hover:text-fg"
            >
              Browse tree
              <ArrowUpRightIcon className="size-3" />
            </Link>
          </div>

          <div className="forge-hairline-list">
            {liveRefs.length === 0 ? (
              <div className="py-6 text-xs text-fg-subtle">No active virtual live refs.</div>
            ) : (
              liveRefs.slice(0, 5).map((refItem) => (
                <Link
                  key={`${refItem.repo_id}:${refItem.ref_name}`}
                  to={`/refs?repo=${encodeURIComponent(refItem.repo_id)}&ref=${encodeURIComponent(refItem.ref_name)}`}
                  className="forge-hairline-row flex items-center justify-between gap-3 px-1.5 py-2.5 no-underline"
                >
                  <div className="flex min-w-0 items-center gap-2">
                    <RadioIcon className="size-3 shrink-0 text-info" />
                    <div className="min-w-0">
                      <div className="truncate font-mono text-[12px] text-fg">
                        {refItem.ref_name}
                      </div>
                      <div className="font-mono text-[11px] text-fg-subtle">
                        {refItem.repo_id} · 0-VM virtual ref
                      </div>
                    </div>
                  </div>
                  <span className="shrink-0 font-mono text-[11.5px] text-fg-muted">
                    {shortSha(refItem.oid, 7)}
                  </span>
                </Link>
              ))
            )}
          </div>
        </section>
      </div>

      {/* Add Mirror Dialog */}
      <Dialog open={addOpen} onOpenChange={setAddOpen}>
        <DialogContent>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (!repoSlug.trim()) return;
              registerMutation.mutate();
            }}
          >
            <DialogHeader>
              <DialogTitle>Add GitHub Mirror</DialogTitle>
              <DialogDescription>
                Mirror a GitHub repository and optionally bake its initial main Golden Snapshot.
              </DialogDescription>
            </DialogHeader>
            <DialogBody>
              <Field
                label="Repository"
                hint="Accepts owner/repo or https://github.com/owner/repo"
              >
                <Input
                  value={repoSlug}
                  onChange={(e) => setRepoSlug(e.target.value)}
                  placeholder="acme/shop"
                  className="font-mono text-xs"
                  required
                />
              </Field>
              <div className="grid grid-cols-2 gap-3">
                <Field label="Sync Mode">
                  <SelectInput
                    value={syncMode}
                    onChange={(e) => setSyncMode(e.target.value as MirrorSyncMode)}
                  >
                    <option value="bidirectional">bidirectional</option>
                    <option value="pull_only">pull_only</option>
                  </SelectInput>
                </Field>
                <Field label="Default Branch">
                  <Input
                    value={defaultBranch}
                    onChange={(e) => setDefaultBranch(e.target.value)}
                    placeholder="main"
                    className="font-mono text-xs"
                  />
                </Field>
              </div>
              <label className="flex items-center gap-2 text-xs text-fg-muted cursor-pointer">
                <input
                  type="checkbox"
                  checked={bakeNow}
                  onChange={(e) => setBakeNow(e.target.checked)}
                  className="size-3.5 accent-[var(--brand)]"
                />
                Bake initial main Golden Snapshot immediately
              </label>
            </DialogBody>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setAddOpen(false)}>
                {t.common.cancel}
              </Button>
              <Button type="submit" loading={registerMutation.isPending}>
                {t.repos.addMirror}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
