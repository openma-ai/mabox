import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  AlertTriangleIcon,
  CheckCircle2Icon,
  CircleDashedIcon,
  ClockIcon,
  ExternalLinkIcon,
  GitMergeIcon,
  SearchIcon,
  ShieldCheckIcon,
} from "lucide-react";
import { Link } from "react-router";

import { OfflineDemoBanner } from "@/components/OfflineDemoBanner";
import { maboxGitApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { formatRelativeTime, resolveChangeTitle, shortSha } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import { useRepoScope } from "@/lib/repo-scope";
import type { ChangeListItem, ChangeStatus } from "@/lib/types";

const FILTER_TABS: Array<{ key: "all" | ChangeStatus; label: string }> = [
  { key: "all", label: "All" },
  { key: "ready", label: "Ready" },
  { key: "queued", label: "Queued" },
  { key: "draft", label: "Draft" },
  { key: "merged", label: "Merged" },
];

interface StackedRow {
  item: ChangeListItem;
  depth: number;
  parentPrNumber?: number | null;
}

/**
 * Group stacked MRs directly beneath their parent so Graphite-style connector rails
 * visualize stack hierarchy cleanly.
 */
function buildStackedRows(items: ChangeListItem[]): StackedRow[] {
  const byId = new Map(items.map((item) => [item.change_id, item]));
  const childrenByParent = new Map<string, ChangeListItem[]>();
  const roots: ChangeListItem[] = [];

  for (const item of items) {
    if (item.parent_change_id && byId.has(item.parent_change_id)) {
      const list = childrenByParent.get(item.parent_change_id) ?? [];
      list.push(item);
      childrenByParent.set(item.parent_change_id, list);
    } else {
      roots.push(item);
    }
  }

  const ordered: StackedRow[] = [];
  const visited = new Set<string>();

  const visit = (item: ChangeListItem, depth: number, parentPr?: number | null) => {
    if (visited.has(item.change_id)) return;
    visited.add(item.change_id);
    ordered.push({ item, depth, parentPrNumber: parentPr });
    for (const child of childrenByParent.get(item.change_id) ?? []) {
      visit(child, depth + 1, item.pr_number);
    }
  };

  for (const root of roots) {
    visit(root, 0, null);
  }
  for (const item of items) {
    if (!visited.has(item.change_id)) {
      visit(item, item.parent_change_id ? 1 : 0, null);
    }
  }
  return ordered;
}

function StatusIcon({ item }: { item: ChangeListItem }) {
  if (item.conflict_state === "conflicted") {
    return (
      <span title="Conflicted — merge blocked">
        <AlertTriangleIcon className="size-3.5 text-danger" />
      </span>
    );
  }
  switch (item.status) {
    case "ready":
      return (
        <span title="Ready to merge">
          <CheckCircle2Icon className="size-3.5 text-success" />
        </span>
      );
    case "queued":
    case "verifying":
      return (
        <span title={item.status === "queued" ? "In speculative merge queue" : "Verifying"}>
          <ClockIcon className="size-3.5 text-warning" />
        </span>
      );
    case "merged":
      return (
        <span title="Merged">
          <GitMergeIcon className="size-3.5 text-purple" />
        </span>
      );
    default:
      return (
        <span title="Draft">
          <CircleDashedIcon className="size-3.5 text-fg-subtle" />
        </span>
      );
  }
}

export function ChangesListPage() {
  const { t } = useI18n();
  const { settings } = useConnection();
  const { activeRepo } = useRepoScope();
  const [statusFilter, setStatusFilter] = useState<"all" | ChangeStatus>("all");
  const [search, setSearch] = useState("");

  const poll = !settings.demoMode && settings.pollIntervalMs > 0 ? settings.pollIntervalMs : false;

  const changesQuery = useQuery({
    queryKey: ["changes", settings.endpoint, settings.demoMode, activeRepo],
    queryFn: ({ signal }) => maboxGitApi.listChanges(activeRepo || undefined, signal),
    refetchInterval: poll,
  });

  const allItems = changesQuery.data?.changes ?? [];

  const counts = useMemo(() => {
    const map: Record<string, number> = { all: allItems.length };
    for (const item of allItems) {
      map[item.status] = (map[item.status] ?? 0) + 1;
    }
    return map;
  }, [allItems]);

  const rows = useMemo(() => {
    const filtered = allItems.filter((item) => {
      if (statusFilter !== "all" && item.status !== statusFilter) return false;
      if (search.trim()) {
        const q = search.trim().toLowerCase();
        const title = resolveChangeTitle(item);
        const hay = `${title} ${item.change_id} ${item.repo_id} ${item.pr_number ?? ""} ${item.head_commit_sha} ${item.harness_ref ?? ""}`.toLowerCase();
        return hay.includes(q);
      }
      return true;
    });
    return buildStackedRows(filtered);
  }, [allItems, search, statusFilter]);

  return (
    <div className="forge-page">
      {/* Compact Header */}
      <div className="forge-page-header">
        <div className="flex items-baseline gap-3">
          <h1 className="forge-page-title">{t.changes.title}</h1>
          <span className="font-mono text-[12px] text-fg-subtle tabular-nums">
            {allItems.length}
          </span>
        </div>

        <div className="relative w-full sm:w-60">
          <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-fg-subtle" />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter title, #PR, repo…"
            aria-label="Filter merge requests"
            className="h-7 w-full rounded-md border border-[var(--border)] bg-bg-surface pl-8 pr-2.5 text-[12px] text-fg placeholder:text-fg-subtle focus:border-[var(--border-strong)] focus:outline-none"
          />
        </div>
      </div>

      {changesQuery.isError && <OfflineDemoBanner error={changesQuery.error} />}

      {/* Clean Segmented Filter Bar */}
      <div
        className="flex items-center gap-5 border-b border-[var(--border-chrome)] pt-1"
        role="tablist"
        aria-label="Filter merge requests by status"
      >
        {FILTER_TABS.map((tab) => {
          const active = statusFilter === tab.key;
          const count = counts[tab.key] ?? 0;
          return (
            <button
              key={tab.key}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setStatusFilter(tab.key)}
              className="forge-tab"
            >
              <span>{tab.label}</span>
              <span className="font-mono text-[11px] text-fg-subtle tabular-nums">{count}</span>
            </button>
          );
        })}
      </div>

      {/* Graphite-Style Hairline Inbox Rows */}
      <section aria-label="Merge requests inbox">
        {rows.length === 0 ? (
          <div className="py-12 text-center text-xs text-fg-subtle">
            {changesQuery.isLoading ? t.common.loading : t.common.empty}
          </div>
        ) : (
          <div className="forge-hairline-list">
            {rows.map(({ item, depth, parentPrNumber }) => {
              const att = item.attestation ?? item.binding?.attestation;
              const previewUrl = item.preview_url ?? item.binding?.preview_url;
              const attestedOk = Boolean(att && att.exit_code === 0 && att.signature_hex);
              const title = resolveChangeTitle(item);
              const isConflicted = item.conflict_state === "conflicted";
              const additions = item.additions ?? null;
              const deletions = item.deletions ?? null;

              return (
                <div
                  key={item.change_id}
                  data-stacked-depth={depth}
                  className="forge-hairline-row flex items-center justify-between gap-4 px-2 py-3"
                >
                  {/* Left: Optional stack connector + status icon + title & metadata */}
                  <Link
                    to={`/changes/${encodeURIComponent(item.change_id)}`}
                    className="flex min-w-0 flex-1 items-start gap-2.5 no-underline"
                  >
                    {depth > 0 && (
                      <span
                        aria-label={
                          parentPrNumber
                            ? `Stacked on #${parentPrNumber}`
                            : "Stacked change"
                        }
                        className="mt-0.5 flex shrink-0 items-center pl-2 font-mono text-[12px] text-fg-subtle select-none"
                      >
                        └─
                      </span>
                    )}

                    <span className="mt-0.5 shrink-0">
                      <StatusIcon item={item} />
                    </span>

                    <div className="min-w-0 flex-1">
                      <div className="flex items-baseline gap-2 min-w-0">
                        <span className="truncate text-[13.5px] font-medium text-fg">
                          {title}
                        </span>
                        {item.pr_number && (
                          <span className="shrink-0 font-mono text-[12px] text-fg-subtle">
                            #{item.pr_number}
                          </span>
                        )}
                      </div>

                      <div className="mt-0.5 flex flex-wrap items-center gap-x-1.5 text-[11.5px] text-fg-subtle">
                        <span className="font-mono text-fg-muted">{item.repo_id}</span>
                        {item.harness_ref && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="font-mono">{item.harness_ref}</span>
                          </>
                        )}
                        <span aria-hidden="true">·</span>
                        <span className="font-mono">{shortSha(item.head_commit_sha, 7)}</span>
                        <span aria-hidden="true">·</span>
                        <span>{formatRelativeTime(item.updated_at_ms)}</span>
                      </div>
                    </div>
                  </Link>

                  {/* Right: Tabular diffstat + crisp micro-indicators */}
                  <div className="flex shrink-0 items-center gap-3.5 whitespace-nowrap">
                    {isConflicted && (
                      <span className="inline-flex items-center gap-1 text-[11.5px] font-medium text-danger">
                        <AlertTriangleIcon className="size-3" />
                        Conflict
                      </span>
                    )}

                    {additions !== null && deletions !== null && (
                      <span className="min-w-[68px] text-right font-mono text-[12px] tabular-nums">
                        <span className="text-success">+{additions}</span>{" "}
                        <span className="text-danger">-{deletions}</span>
                      </span>
                    )}

                    <span className="inline-flex w-4 justify-center">
                      {attestedOk ? (
                        <span
                          title={`Ed25519 Verified (${att?.key_id ?? "mabox"})`}
                          aria-label="Ed25519 Verified"
                        >
                          <ShieldCheckIcon className="size-3.5 text-success" />
                        </span>
                      ) : (
                        <span className="size-3.5" aria-hidden="true" />
                      )}
                    </span>

                    <span className="inline-flex w-4 justify-center">
                      {previewUrl ? (
                        <a
                          href={previewUrl}
                          target="_blank"
                          rel="noreferrer"
                          title={`Live preview: ${previewUrl}`}
                          aria-label={`Open live preview for ${title}`}
                          className="text-fg-subtle hover:text-fg"
                        >
                          <ExternalLinkIcon className="size-3.5" />
                        </a>
                      ) : (
                        <span className="size-3.5" aria-hidden="true" />
                      )}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
