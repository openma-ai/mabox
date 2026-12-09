import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertOctagonIcon,
  CheckCircle2Icon,
  GitBranchIcon,
  Loader2Icon,
  RefreshCwIcon,
} from "lucide-react";
import { Link } from "react-router";

import { OfflineDemoBanner } from "@/components/OfflineDemoBanner";
import { Button } from "@/components/ui/button";
import { maboxGitApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { formatDuration, resolveChangeTitle, shortId, shortSha } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import { useRepoScope } from "@/lib/repo-scope";
import { cn } from "@/lib/utils";

export function MergeQueuePage() {
  const { t } = useI18n();
  const { settings } = useConnection();
  const { activeRepo } = useRepoScope();
  const queryClient = useQueryClient();

  const poll = !settings.demoMode && settings.pollIntervalMs > 0 ? settings.pollIntervalMs : false;

  const queueQuery = useQuery({
    queryKey: ["merge-queue", settings.endpoint, settings.demoMode, activeRepo],
    queryFn: ({ signal }) => maboxGitApi.getMergeQueue(activeRepo || undefined, signal),
    refetchInterval: poll,
  });

  const changesQuery = useQuery({
    queryKey: ["changes", settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.listChanges(undefined, signal),
  });

  const changeMap = new Map(
    (changesQuery.data?.changes ?? []).map((c) => [c.change_id, c]),
  );

  const allQueues = queueQuery.data?.queues ?? [];
  const queues = activeRepo ? allQueues.filter((q) => q.repo_id === activeRepo) : allQueues;

  return (
    <div className="forge-page">
      {/* Compact Header */}
      <div className="forge-page-header">
        <div className="flex items-baseline gap-3">
          <h1 className="forge-page-title">{t.queue.title}</h1>
          <span className="text-[12px] text-fg-subtle">
            Speculative CoW commit train backed by Per-Ref CAS
          </span>
        </div>

        <Button
          size="xs"
          variant="ghost"
          loading={queueQuery.isFetching}
          aria-label={t.common.refresh}
          onClick={() => void queryClient.invalidateQueries({ queryKey: ["merge-queue"] })}
        >
          <RefreshCwIcon className="size-3" />
        </Button>
      </div>

      {queueQuery.isError && <OfflineDemoBanner error={queueQuery.error} />}

      {queues.length === 0 ? (
        <div className="py-12 text-center text-xs text-fg-subtle">
          {queueQuery.isLoading ? t.common.loading : "No active repository merge queues."}
        </div>
      ) : (
        <div className="mt-5 space-y-10">
          {queues.map((repoQueue) => {
            const activeChains = repoQueue.speculative_chains.filter(
              (c) => c.phase !== "failed" && c.phase !== "cancelled",
            );
            const failedChains = repoQueue.speculative_chains.filter(
              (c) => c.phase === "failed" || c.phase === "cancelled",
            );

            return (
              <section key={repoQueue.repo_id} aria-label={`Merge queue for ${repoQueue.repo_id}`}>
                {/* Clean Repo Header Bar */}
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-chrome)] pb-2.5">
                  <div className="flex flex-wrap items-center gap-2 font-mono text-[12.5px]">
                    <span className="font-semibold text-fg">{repoQueue.repo_id}</span>
                    <span className="text-fg-subtle">·</span>
                    <span className="inline-flex items-center gap-1 text-fg-muted">
                      <GitBranchIcon className="size-3 text-fg-subtle" />
                      {repoQueue.default_branch} @ {shortSha(repoQueue.main_head_oid, 7)}
                    </span>
                    <span className="text-fg-subtle">·</span>
                    <span className="text-fg-subtle">CAS v{repoQueue.main_ref_version}</span>
                    <span className="text-fg-subtle">·</span>
                    <span className="text-warning">{repoQueue.queued_changes.length} queued</span>
                  </div>
                  <span className="font-mono text-[11px] text-fg-subtle">
                    depth {repoQueue.max_speculative_depth}
                  </span>
                </div>

                {/* Visual Speculative Commit Train */}
                <div className="mt-5 overflow-x-auto pb-2">
                  <div className="flex min-w-max items-center">
                    {/* Origin main node */}
                    <div className="flex items-center gap-2 rounded-md border border-[var(--border-strong)] bg-bg-surface px-3 py-2 shadow-[var(--surface-sheen)]">
                      <span className="size-2 rounded-full bg-fg" />
                      <div>
                        <div className="font-mono text-[12px] font-medium text-fg">
                          {repoQueue.default_branch}
                        </div>
                        <div className="font-mono text-[11px] text-fg-subtle">
                          {shortSha(repoQueue.main_head_oid, 7)}
                        </div>
                      </div>
                    </div>

                    {/* Connected speculative train nodes */}
                    {activeChains.length === 0 ? (
                      <div className="ml-4 text-xs text-fg-subtle">
                        Idle — enqueue a ready MR to start speculative verification.
                      </div>
                    ) : (
                      activeChains.map((chain) => {
                        const tipId = chain.included_changes[chain.included_changes.length - 1];
                        const tipChange = tipId ? changeMap.get(tipId) : undefined;
                        const passed = chain.phase === "passed";
                        const running = chain.phase === "running";

                        return (
                          <div key={chain.speculation_id} className="flex items-center">
                            {/* Connector rail */}
                            <div className="flex items-center px-1" aria-hidden="true">
                              <div
                                className={cn(
                                  "h-px w-8",
                                  passed ? "bg-success/60" : "bg-[var(--border-strong)]",
                                )}
                              />
                              <div
                                className={cn(
                                  "size-1.5 rotate-45 border-t border-r -ml-1",
                                  passed ? "border-success/70" : "border-[var(--border-strong)]",
                                )}
                              />
                            </div>

                            {/* Train node */}
                            <Link
                              to={tipId ? `/changes/${encodeURIComponent(tipId)}` : "/changes"}
                              className={cn(
                                "group flex items-center gap-2.5 rounded-md border px-3 py-2 no-underline transition-colors shadow-[var(--surface-sheen)]",
                                passed
                                  ? "border-success/35 bg-bg-surface hover:border-success/60"
                                  : "border-warning/35 bg-bg-surface hover:border-warning/60",
                              )}
                            >
                              {passed ? (
                                <CheckCircle2Icon className="size-3.5 shrink-0 text-success" />
                              ) : running ? (
                                <Loader2Icon className="size-3.5 shrink-0 animate-spin text-warning" />
                              ) : (
                                <span className="size-2 rounded-full bg-fg-subtle" />
                              )}

                              <div>
                                <div className="flex items-center gap-2">
                                  <span className="font-mono text-[12px] font-medium text-fg">
                                    {tipChange?.pr_number
                                      ? `MR #${tipChange.pr_number}`
                                      : shortId(tipId, 10)}
                                  </span>
                                  <span className="font-mono text-[11px] text-fg-subtle">
                                    {chain.label}
                                  </span>
                                  <span
                                    className={cn(
                                      "font-mono text-[11px] tabular-nums",
                                      passed ? "text-success" : "text-warning",
                                    )}
                                  >
                                    {passed
                                      ? formatDuration(chain.duration_ms ?? 11_400)
                                      : "verifying"}
                                  </span>
                                </div>
                                <div className="mt-0.5 max-w-[240px] truncate text-[11.5px] text-fg-muted">
                                  {tipChange
                                    ? resolveChangeTitle(tipChange)
                                    : chain.candidate_merged_oid
                                      ? `candidate ${shortSha(chain.candidate_merged_oid, 7)}`
                                      : `spec #${chain.speculation_id}`}
                                </div>
                              </div>
                            </Link>
                          </div>
                        );
                      })
                    )}
                  </div>

                  {/* Muted Red Evicted Side-Track */}
                  {(failedChains.length > 0 || repoQueue.evicted_changes.length > 0) && (
                    <div className="mt-3 ml-6 flex items-start gap-2.5 border-l border-danger/35 pl-4">
                      <div className="space-y-1.5 pt-0.5">
                        {failedChains.map((chain) => (
                          <div
                            key={chain.speculation_id}
                            className="flex flex-wrap items-center gap-2 text-[12px]"
                          >
                            <AlertOctagonIcon className="size-3.5 shrink-0 text-danger" />
                            <span className="font-mono text-danger">
                              #{chain.speculation_id} evicted
                            </span>
                            <span className="font-mono text-[11.5px] text-fg-muted">
                              {chain.included_changes.join(", ")}
                            </span>
                            {chain.failure_reason && (
                              <>
                                <span className="text-fg-subtle">—</span>
                                <span className="font-mono text-[11.5px] text-danger/90">
                                  {chain.failure_reason}
                                </span>
                              </>
                            )}
                          </div>
                        ))}

                        {failedChains.length === 0 &&
                          repoQueue.evicted_changes.map((cid) => (
                            <div
                              key={cid}
                              className="flex items-center gap-2 text-[12px] text-danger"
                            >
                              <AlertOctagonIcon className="size-3.5 shrink-0" />
                              <span className="font-mono">{cid} evicted</span>
                            </div>
                          ))}
                      </div>
                    </div>
                  )}
                </div>

                {/* Compact Queued Order Hairline List */}
                {repoQueue.queued_changes.length > 0 && (
                  <div className="mt-5">
                    <div className="forge-section-label pb-2 border-b border-[var(--border-chrome)]">
                      Queue Order
                    </div>
                    <div className="forge-hairline-list">
                      {repoQueue.queued_changes.map((node, idx) => {
                        const meta = changeMap.get(node.change_id);
                        return (
                          <Link
                            key={node.change_id}
                            to={`/changes/${encodeURIComponent(node.change_id)}`}
                            className="forge-hairline-row flex items-center justify-between gap-4 px-1.5 py-2.5 no-underline"
                          >
                            <div className="flex min-w-0 items-center gap-3">
                              <span className="w-5 font-mono text-[11.5px] text-fg-subtle tabular-nums">
                                {idx + 1}.
                              </span>
                              <span className="truncate text-[12.5px] font-medium text-fg">
                                {meta ? resolveChangeTitle(meta) : node.change_id}
                              </span>
                              {meta?.pr_number && (
                                <span className="shrink-0 font-mono text-[11.5px] text-fg-subtle">
                                  #{meta.pr_number}
                                </span>
                              )}
                            </div>
                            <div className="flex shrink-0 items-center gap-3 font-mono text-[11.5px] text-fg-subtle tabular-nums">
                              <span>rev {node.revision}</span>
                              <span>{shortSha(node.head_commit_sha, 7)}</span>
                            </div>
                          </Link>
                        );
                      })}
                    </div>
                  </div>
                )}
              </section>
            );
          })}
        </div>
      )}
    </div>
  );
}
