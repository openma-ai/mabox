import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertOctagonIcon,
  ArrowRightIcon,
  GitBranchIcon,
  GitMergeIcon,
  LayersIcon,
  RefreshCwIcon,
} from "lucide-react";
import { Link } from "react-router";

import { OfflineDemoBanner } from "@/components/OfflineDemoBanner";
import { StatusPill, TagPill } from "@/components/StatusPill";
import { Button } from "@/components/ui/button";
import { maboxGitApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { shortId, shortSha } from "@/lib/format";
import { useI18n } from "@/lib/i18n";

export function MergeQueuePage() {
  const { t } = useI18n();
  const { settings } = useConnection();
  const queryClient = useQueryClient();

  const poll = !settings.demoMode && settings.pollIntervalMs > 0 ? settings.pollIntervalMs : false;

  const queueQuery = useQuery({
    queryKey: ["merge-queue", settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.getMergeQueue(undefined, signal),
    refetchInterval: poll,
  });

  const queues = queueQuery.data?.queues ?? [];

  return (
    <div className="console-dashboard-layout">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="console-dashboard-intro">
          <h1>{t.queue.title}</h1>
          <p>{t.queue.subtitle}</p>
        </div>
        <Button
          size="sm"
          variant="outline"
          loading={queueQuery.isFetching}
          onClick={() => void queryClient.invalidateQueries({ queryKey: ["merge-queue"] })}
        >
          <RefreshCwIcon className="size-3.5" />
          {t.common.refresh}
        </Button>
      </div>

      {queueQuery.isError && <OfflineDemoBanner error={queueQuery.error} />}

      {queues.length === 0 ? (
        <section className="console-panel p-8 text-center text-xs text-fg-subtle">
          {queueQuery.isLoading ? t.common.loading : "No active repository merge queues yet."}
        </section>
      ) : (
        queues.map((repoQueue) => (
          <section key={repoQueue.repo_id} className="console-panel">
            <div className="console-panel-header flex-wrap">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <GitMergeIcon className="size-4 text-fg-muted" />
                  <span className="font-mono text-sm font-semibold text-fg">
                    {repoQueue.repo_id}
                  </span>
                  <TagPill mono>
                    <GitBranchIcon className="size-3" />
                    refs/heads/{repoQueue.default_branch} @ {shortSha(repoQueue.main_head_oid, 10)}
                  </TagPill>
                  <TagPill mono>CAS v{repoQueue.main_ref_version}</TagPill>
                </div>
                <div className="console-panel-description font-mono">
                  Golden Snapshot: {repoQueue.golden_template_id || "—"} · max speculative depth:{" "}
                  {repoQueue.max_speculative_depth}
                </div>
              </div>
              <StatusPill
                status={repoQueue.queued_changes.length > 0 ? "queued" : "ready"}
                label={`${repoQueue.queued_changes.length} queued`}
              />
            </div>

            <div className="console-panel-content p-4 space-y-5">
              {/* Visual Speculative Chain Pipeline */}
              <div className="space-y-2">
                <div className="text-xs font-medium text-fg">
                  Speculative CoW Verification Chains
                </div>
                {repoQueue.speculative_chains.length === 0 ? (
                  <div className="rounded-md border border-[var(--border-chrome)] bg-bg-sidebar px-3 py-4 text-xs text-fg-subtle">
                    No active speculative forks running. Enqueue a Ready MR to spin up parallel CoW
                    verification chains (main+MR1, main+MR1+MR2…).
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    {repoQueue.speculative_chains.map((chain) => (
                      <div
                        key={chain.speculation_id}
                        className="rounded-lg border border-[var(--border-chrome)] bg-bg-sidebar p-3 space-y-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono text-xs font-semibold text-fg">
                              {chain.label}
                            </span>
                            <TagPill mono>spec #{chain.speculation_id}</TagPill>
                            <StatusPill status={chain.phase} />
                          </div>
                          {chain.candidate_merged_oid && (
                            <span className="font-mono text-[11px] text-success">
                              candidate {shortSha(chain.candidate_merged_oid, 12)}
                            </span>
                          )}
                        </div>

                        <div className="flex flex-wrap items-center gap-1.5 text-xs">
                          <TagPill mono>
                            {repoQueue.default_branch}@{shortSha(chain.base_main_oid, 8)}
                          </TagPill>
                          {chain.included_changes.map((cid) => (
                            <span key={cid} className="inline-flex items-center gap-1.5">
                              <ArrowRightIcon className="size-3 text-fg-subtle" />
                              <Link
                                to={`/changes/${encodeURIComponent(cid)}`}
                                className="no-underline"
                              >
                                <TagPill mono className="text-fg hover:border-border-strong">
                                  {shortId(cid, 14)}
                                </TagPill>
                              </Link>
                            </span>
                          ))}
                        </div>

                        {chain.failure_reason && (
                          <div className="rounded border border-danger/25 bg-danger-subtle px-2.5 py-1.5 font-mono text-[11px] text-danger">
                            {chain.failure_reason}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Queued MRs Table */}
              {repoQueue.queued_changes.length > 0 && (
                <div className="space-y-2">
                  <div className="text-xs font-medium text-fg">Queued Merge Requests</div>
                  <div className="divide-y divide-[var(--border-chrome)] rounded-md border border-[var(--border-chrome)] bg-bg-sidebar">
                    {repoQueue.queued_changes.map((node, idx) => (
                      <div
                        key={node.change_id}
                        className="flex flex-wrap items-center justify-between gap-3 px-3 py-2.5 text-xs"
                      >
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-fg-subtle">#{idx + 1}</span>
                          <Link
                            to={`/changes/${encodeURIComponent(node.change_id)}`}
                            className="font-mono font-medium text-fg hover:underline"
                          >
                            {node.change_id}
                          </Link>
                          <StatusPill status={node.conflict_state} />
                          {node.parent_change_id && (
                            <TagPill mono>
                              <LayersIcon className="size-3 text-info" />
                              parent {shortId(node.parent_change_id, 12)}
                            </TagPill>
                          )}
                        </div>
                        <div className="flex items-center gap-2 font-mono text-[11px] text-fg-muted">
                          <span>rev {node.revision}</span>
                          <span>{shortSha(node.head_commit_sha, 10)}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Evicted Failing MRs */}
              {repoQueue.evicted_changes.length > 0 && (
                <div className="rounded-lg border border-danger/25 bg-danger-subtle/60 p-3 space-y-1.5">
                  <div className="flex items-center gap-1.5 text-xs font-semibold text-danger">
                    <AlertOctagonIcon className="size-3.5" />
                    Evicted Failing MRs (downstream MRs preserved & re-speculated)
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {repoQueue.evicted_changes.map((cid) => (
                      <TagPill key={cid} mono className="border-danger/30 text-danger">
                        {cid}
                      </TagPill>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </section>
        ))
      )}
    </div>
  );
}
