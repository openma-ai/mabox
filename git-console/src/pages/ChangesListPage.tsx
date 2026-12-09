import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  AlertTriangleIcon,
  ExternalLinkIcon,
  GitPullRequestIcon,
  LayersIcon,
  ShieldCheckIcon,
} from "lucide-react";
import { Link } from "react-router";

import { OfflineDemoBanner } from "@/components/OfflineDemoBanner";
import { StatusPill, TagPill } from "@/components/StatusPill";
import { Input } from "@/components/ui/input";
import { maboxGitApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { formatRelativeTime, shortId, shortSha } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import type { ChangeStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

const STATUS_FILTERS: Array<"all" | ChangeStatus> = [
  "all",
  "draft",
  "verifying",
  "ready",
  "queued",
  "merged",
  "abandoned",
];

export function ChangesListPage() {
  const { t } = useI18n();
  const { settings } = useConnection();
  const [statusFilter, setStatusFilter] = useState<"all" | ChangeStatus>("all");
  const [search, setSearch] = useState("");

  const poll = !settings.demoMode && settings.pollIntervalMs > 0 ? settings.pollIntervalMs : false;

  const changesQuery = useQuery({
    queryKey: ["changes", settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.listChanges(undefined, signal),
    refetchInterval: poll,
  });

  const changes = useMemo(() => {
    const items = changesQuery.data?.changes ?? [];
    return items.filter((item) => {
      if (statusFilter !== "all" && item.status !== statusFilter) return false;
      if (search.trim()) {
        const q = search.trim().toLowerCase();
        const hay = `${item.change_id} ${item.repo_id} ${item.pr_number ?? ""} ${item.head_commit_sha}`.toLowerCase();
        return hay.includes(q);
      }
      return true;
    });
  }, [changesQuery.data?.changes, search, statusFilter]);

  return (
    <div className="console-dashboard-layout">
      <div className="console-dashboard-intro">
        <h1>{t.changes.title}</h1>
        <p>{t.changes.subtitle}</p>
      </div>

      {changesQuery.isError && <OfflineDemoBanner error={changesQuery.error} />}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Status filter">
          {STATUS_FILTERS.map((st) => (
            <button
              key={st}
              type="button"
              onClick={() => setStatusFilter(st)}
              className={cn(
                "h-7 rounded-md border px-2.5 text-xs capitalize transition-colors cursor-pointer",
                statusFilter === st
                  ? "border-[var(--pill-active-border)] bg-[var(--pill-active-bg)] font-medium text-fg"
                  : "border-[var(--pill-border)] bg-[var(--pill-bg)] text-fg-muted hover:text-fg",
              )}
            >
              {st}
            </button>
          ))}
        </div>

        <div className="w-full sm:w-64">
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by Change-ID, repo, PR #…"
            className="text-xs"
          />
        </div>
      </div>

      <section className="console-panel">
        <div className="console-panel-content divide-y divide-[var(--border-chrome)]">
          {changes.length === 0 ? (
            <div className="px-4 py-10 text-center text-xs text-fg-subtle">
              {changesQuery.isLoading ? t.common.loading : t.common.empty}
            </div>
          ) : (
            changes.map((item) => {
              const att = item.attestation ?? item.binding?.attestation;
              const previewUrl = item.preview_url ?? item.binding?.preview_url;
              const attestedOk = Boolean(att && att.exit_code === 0 && att.signature_hex);

              return (
                <Link
                  key={item.change_id}
                  to={`/changes/${encodeURIComponent(item.change_id)}`}
                  className="flex flex-wrap items-center justify-between gap-4 px-4 py-3.5 text-left no-underline transition-colors hover:bg-[var(--surface-row-hover)]"
                >
                  <div className="min-w-0 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <GitPullRequestIcon className="size-3.5 text-fg-subtle" />
                      <span className="font-mono text-sm font-semibold text-fg">
                        {item.pr_number ? `MR #${item.pr_number}` : shortId(item.change_id, 14)}
                      </span>
                      <TagPill mono>{shortId(item.change_id, 16)}</TagPill>
                      <StatusPill status={item.status} />
                      <StatusPill status={item.conflict_state} />
                      {item.parent_change_id && (
                        <TagPill mono>
                          <LayersIcon className="size-3 text-info" />
                          stacked on {shortId(item.parent_change_id, 12)}
                        </TagPill>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-fg-muted">
                      <span className="font-mono text-fg">{item.repo_id}</span>
                      <span>
                        head <code className="font-mono">{shortSha(item.head_commit_sha, 10)}</code>
                      </span>
                      {item.harness_ref && (
                        <span>
                          harness <code className="font-mono">{item.harness_ref}</code>
                        </span>
                      )}
                      <span className="text-fg-subtle">
                        updated {formatRelativeTime(item.updated_at_ms)}
                      </span>
                    </div>
                  </div>

                  <div className="flex shrink-0 flex-wrap items-center gap-2">
                    {attestedOk ? (
                      <TagPill className="border-success/25 bg-success-subtle text-success">
                        <ShieldCheckIcon className="size-3" />
                        Ed25519 Verified
                      </TagPill>
                    ) : item.conflict_state === "conflicted" ? (
                      <TagPill className="border-danger/25 bg-danger-subtle text-danger">
                        <AlertTriangleIcon className="size-3" />
                        Merge Blocked
                      </TagPill>
                    ) : (
                      <TagPill>Unverified</TagPill>
                    )}

                    {previewUrl && (
                      <TagPill className="border-info/25 bg-info-subtle text-info">
                        <ExternalLinkIcon className="size-3" />
                        Live Preview
                      </TagPill>
                    )}
                  </div>
                </Link>
              );
            })
          )}
        </div>
      </section>
    </div>
  );
}
