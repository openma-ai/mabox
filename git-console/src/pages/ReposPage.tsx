import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  FlameIcon,
  GitBranchIcon,
  PlusIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
} from "lucide-react";
import { Link } from "react-router";
import { toast } from "sonner";

import { OfflineDemoBanner } from "@/components/OfflineDemoBanner";
import { StatusPill, TagPill } from "@/components/StatusPill";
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
import { formatRelativeTime, shortSha } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import type { MirrorSyncMode, MirrorView } from "@/lib/types";

export function ReposPage() {
  const { t } = useI18n();
  const { settings } = useConnection();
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
      toast.success(
        `Golden Snapshot baked for ${res.mirror.repo_id} (${res.bake.template.template_id})`,
      );
      void queryClient.invalidateQueries({ queryKey: ["mirrors"] });
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : "Snapshot bake failed");
    },
    onSettled: () => setBakingRepo(null),
  });

  const mirrors = mirrorsQuery.data?.mirrors ?? [];
  const changes = changesQuery.data?.changes ?? [];
  const queuedTotal = (queueQuery.data?.queues ?? []).reduce(
    (sum, q) => sum + q.queued_changes.length,
    0,
  );
  const bakedCount = mirrors.filter((m) => m.main_template_id ?? m.current_main_template_id).length;

  return (
    <div className="console-dashboard-layout">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="console-dashboard-intro">
          <h1>{t.repos.title}</h1>
          <p>{t.repos.subtitle}</p>
        </div>
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => void queryClient.invalidateQueries()}
            loading={mirrorsQuery.isFetching}
          >
            <RefreshCwIcon className="size-3.5" />
            {t.common.refresh}
          </Button>
          <Button size="sm" onClick={() => setAddOpen(true)}>
            <PlusIcon className="size-3.5" />
            {t.repos.addMirror}
          </Button>
        </div>
      </div>

      {mirrorsQuery.isError && <OfflineDemoBanner error={mirrorsQuery.error} />}

      <div className="console-kpi-row">
        <div className="console-kpi-card">
          <span className="console-kpi-label">Living Repos</span>
          <span className="console-kpi-value">{mirrors.length}</span>
        </div>
        <div className="console-kpi-card">
          <span className="console-kpi-label">Warm Golden Snapshots</span>
          <span className="console-kpi-value">{bakedCount}</span>
        </div>
        <Link to="/changes" className="console-kpi-card no-underline">
          <span className="console-kpi-label">Verifiable MRs</span>
          <span className="console-kpi-value">{changes.length}</span>
        </Link>
        <Link to="/queue" className="console-kpi-card no-underline">
          <span className="console-kpi-label">Speculative Queue Depth</span>
          <span className="console-kpi-value">{queuedTotal}</span>
        </Link>
      </div>

      <section className="console-panel">
        <div className="console-panel-header">
          <div>
            <div className="console-panel-title">Mirrored Repositories & Golden Snapshots</div>
            <div className="console-panel-description">
              Each push to main incrementally bakes a build/runtime policy-isolated template (ADR-011).
            </div>
          </div>
          <TagPill>
            <ShieldCheckIcon className="size-3 text-success" />
            {t.repos.policyIsolated}
          </TagPill>
        </div>

        <div className="console-panel-content divide-y divide-[var(--border-chrome)]">
          {mirrors.length === 0 ? (
            <div className="px-4 py-10 text-center text-xs text-fg-subtle">
              {mirrorsQuery.isLoading ? t.common.loading : t.common.empty}
            </div>
          ) : (
            mirrors.map((mirror) => {
              const templateId = mirror.main_template_id ?? mirror.current_main_template_id;
              const mainCommit = mirror.last_main_commit ?? mirror.current_main_sha;
              const updatedAt = mirror.updated_at_unix_ms ?? mirror.last_synced_at_ms;
              const isBaking = bakingRepo === mirror.repo_id;

              return (
                <div
                  key={mirror.repo_id}
                  className="flex flex-wrap items-center justify-between gap-4 px-4 py-3.5 transition-colors hover:bg-[var(--surface-row-hover)]"
                >
                  <div className="min-w-0 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <GitBranchIcon className="size-3.5 text-fg-subtle" />
                      <span className="font-mono text-sm font-semibold text-fg">
                        {mirror.repo_id}
                      </span>
                      <StatusPill status={mirror.sync_mode} />
                      <TagPill>
                        <ShieldCheckIcon className="size-3 text-success" />
                        ADR-011 Build/Runtime Isolated
                      </TagPill>
                    </div>
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-fg-muted">
                      <span className="font-mono">{mirror.github_repo}</span>
                      <span>
                        branch: <code className="font-mono text-fg">{mirror.default_branch}</code>
                      </span>
                      <span>
                        main SHA:{" "}
                        <code className="font-mono text-fg">{shortSha(mainCommit, 12)}</code>
                      </span>
                      <span>
                        Golden Snapshot:{" "}
                        <code className="font-mono text-fg">
                          {templateId ?? "unbaked"}
                        </code>
                      </span>
                      <span className="text-fg-subtle">
                        synced {formatRelativeTime(updatedAt)}
                      </span>
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-2">
                    <Link to={`/refs?repo=${encodeURIComponent(mirror.repo_id)}`}>
                      <Button variant="outline" size="sm">
                        Refs & WAL
                      </Button>
                    </Link>
                    <Button
                      size="sm"
                      variant="secondary"
                      loading={isBaking}
                      loadingLabel={t.repos.baking}
                      onClick={() => bakeMutation.mutate(mirror)}
                    >
                      <FlameIcon className="size-3.5 text-warning" />
                      {t.repos.bakeSnapshot}
                    </Button>
                  </div>
                </div>
              );
            })
          )}
        </div>
      </section>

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
              <DialogTitle>Add GitHub Shadow Mirror</DialogTitle>
              <DialogDescription>
                Register a repository with mabox-git-server and optionally bake its initial main
                Golden Snapshot.
              </DialogDescription>
            </DialogHeader>
            <DialogBody>
              <Field
                label="GitHub Repository"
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
