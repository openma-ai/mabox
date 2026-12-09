import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  DatabaseIcon,
  GitBranchIcon,
  HardDriveIcon,
  LayersIcon,
  ScrollTextIcon,
} from "lucide-react";
import { useSearchParams } from "react-router";

import { OfflineDemoBanner } from "@/components/OfflineDemoBanner";
import { StatusPill, TagPill } from "@/components/StatusPill";
import { SelectInput } from "@/components/ui/input";
import { maboxGitApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { formatBytes, formatRelativeTime, parseRepoParts, shortSha } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import { cn } from "@/lib/utils";

type TabKind = "refs" | "wal";
type RefCategory = "all" | "heads" | "changes" | "live" | "notes";

export function RefsWalPage() {
  const { t } = useI18n();
  const { settings } = useConnection();
  const [searchParams, setSearchParams] = useSearchParams();
  const [tab, setTab] = useState<TabKind>("refs");
  const [category, setCategory] = useState<RefCategory>("all");

  const mirrorsQuery = useQuery({
    queryKey: ["mirrors", settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.listMirrors(signal),
  });

  const mirrors = mirrorsQuery.data?.mirrors ?? [];
  const paramRepo = searchParams.get("repo") || "";
  const selectedRepo = paramRepo || mirrors[0]?.repo_id || "acme/shop";

  useEffect(() => {
    if (!paramRepo && mirrors[0]?.repo_id) {
      setSearchParams({ repo: mirrors[0].repo_id }, { replace: true });
    }
  }, [mirrors, paramRepo, setSearchParams]);

  const { owner, repo } = parseRepoParts(selectedRepo);

  const refsQuery = useQuery({
    queryKey: ["repo-refs", owner, repo, settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.getRepoRefs(owner, repo, signal),
    enabled: Boolean(owner && repo),
  });

  const walQuery = useQuery({
    queryKey: ["repo-wal", owner, repo, settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.getRepoWal(owner, repo, signal),
    enabled: Boolean(owner && repo),
  });

  const allRefs = refsQuery.data?.refs ?? [];
  const filteredRefs =
    category === "all" ? allRefs : allRefs.filter((r) => r.category === category);
  const walEntries = walQuery.data?.wal ?? [];
  const cache = walQuery.data?.pack_cache;

  const cachePct =
    cache && cache.max_bytes > 0
      ? Math.min(100, Math.round((cache.used_bytes / cache.max_bytes) * 100))
      : 0;
  const hitRatio =
    cache && cache.hits + cache.misses > 0
      ? Math.round((cache.hits / (cache.hits + cache.misses)) * 100)
      : 100;

  return (
    <div className="console-dashboard-layout">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="console-dashboard-intro">
          <h1>{t.refs.title}</h1>
          <p>{t.refs.subtitle}</p>
        </div>

        <div className="w-64">
          <SelectInput
            aria-label="Repository selector"
            value={selectedRepo}
            onChange={(e) => setSearchParams({ repo: e.target.value })}
          >
            {mirrors.length === 0 ? (
              <option value="acme/shop">acme/shop</option>
            ) : (
              mirrors.map((m) => (
                <option key={m.repo_id} value={m.repo_id}>
                  {m.repo_id}
                </option>
              ))
            )}
          </SelectInput>
        </div>
      </div>

      {(refsQuery.isError || walQuery.isError) && (
        <OfflineDemoBanner error={refsQuery.error ?? walQuery.error} />
      )}

      {/* CHBL Hot Pack Cache Telemetry */}
      {cache && (
        <section className="console-panel">
          <div className="console-panel-header flex-wrap">
            <div>
              <div className="console-panel-title flex items-center gap-2">
                <HardDriveIcon className="size-4 text-info" />
                CHBL NVMe Hot Pack Cache Telemetry
              </div>
              <div className="console-panel-description">
                Cold repositories occupy strictly 0 B local disk; immutable packs hydrate from object CAS on miss.
              </div>
            </div>
            <TagPill mono>
              {formatBytes(cache.used_bytes)} / {formatBytes(cache.max_bytes)} ({cachePct}%)
            </TagPill>
          </div>

          <div className="console-panel-content p-4 space-y-3">
            <div className="console-meter-track">
              <div
                className="console-meter-fill bg-info"
                style={{ width: `${cachePct}%` }}
              />
            </div>
            <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-5 font-mono text-xs">
              <div className="rounded-md border border-[var(--border-chrome)] bg-bg-sidebar px-3 py-2">
                <div className="text-[10px] text-fg-subtle">CACHED PACKS</div>
                <div className="text-fg">{cache.cached_entries}</div>
              </div>
              <div className="rounded-md border border-[var(--border-chrome)] bg-bg-sidebar px-3 py-2">
                <div className="text-[10px] text-fg-subtle">CACHE HITS</div>
                <div className="text-success">{cache.hits}</div>
              </div>
              <div className="rounded-md border border-[var(--border-chrome)] bg-bg-sidebar px-3 py-2">
                <div className="text-[10px] text-fg-subtle">CACHE MISSES</div>
                <div className="text-warning">{cache.misses}</div>
              </div>
              <div className="rounded-md border border-[var(--border-chrome)] bg-bg-sidebar px-3 py-2">
                <div className="text-[10px] text-fg-subtle">HIT RATIO</div>
                <div className="text-fg">{hitRatio}%</div>
              </div>
              <div className="rounded-md border border-[var(--border-chrome)] bg-bg-sidebar px-3 py-2">
                <div className="text-[10px] text-fg-subtle">LRU EVICTIONS</div>
                <div className="text-fg-muted">{cache.evictions}</div>
              </div>
            </div>
          </div>
        </section>
      )}

      {/* Tabs: Per-Ref CAS Refs vs Immutable git_wal */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-1.5" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={tab === "refs"}
            onClick={() => setTab("refs")}
            className={cn(
              "inline-flex h-8 items-center gap-1.5 rounded-md border px-3 text-xs font-medium cursor-pointer",
              tab === "refs"
                ? "border-[var(--pill-active-border)] bg-[var(--pill-active-bg)] text-fg"
                : "border-[var(--pill-border)] bg-[var(--pill-bg)] text-fg-muted hover:text-fg",
            )}
          >
            <GitBranchIcon className="size-3.5" />
            Per-Ref CAS Refs ({allRefs.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "wal"}
            onClick={() => setTab("wal")}
            className={cn(
              "inline-flex h-8 items-center gap-1.5 rounded-md border px-3 text-xs font-medium cursor-pointer",
              tab === "wal"
                ? "border-[var(--pill-active-border)] bg-[var(--pill-active-bg)] text-fg"
                : "border-[var(--pill-border)] bg-[var(--pill-bg)] text-fg-muted hover:text-fg",
            )}
          >
            <ScrollTextIcon className="size-3.5" />
            Immutable git_wal ({walEntries.length})
          </button>
        </div>

        {tab === "refs" && (
          <div className="flex flex-wrap items-center gap-1.5">
            {(["all", "heads", "changes", "live", "notes"] as RefCategory[]).map((cat) => (
              <button
                key={cat}
                type="button"
                onClick={() => setCategory(cat)}
                className={cn(
                  "h-6 rounded border px-2 font-mono text-[11px] cursor-pointer",
                  category === cat
                    ? "border-fg/40 bg-[var(--pill-active-bg)] text-fg"
                    : "border-[var(--pill-border)] bg-[var(--pill-bg)] text-fg-muted hover:text-fg",
                )}
              >
                {cat === "all" ? "all" : `refs/${cat}/*`}
              </button>
            ))}
          </div>
        )}
      </div>

      {tab === "refs" ? (
        <section className="console-panel">
          <div className="console-panel-content divide-y divide-[var(--border-chrome)]">
            {filteredRefs.length === 0 ? (
              <div className="px-4 py-8 text-center text-xs text-fg-subtle">
                {refsQuery.isLoading ? t.common.loading : "No refs found for this category."}
              </div>
            ) : (
              filteredRefs.map((refItem) => (
                <div
                  key={refItem.ref_name}
                  className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs hover:bg-[var(--surface-row-hover)]"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <LayersIcon className="size-3.5 text-fg-subtle" />
                    <code className="font-mono font-medium text-fg">{refItem.ref_name}</code>
                    {refItem.is_virtual ? (
                      <StatusPill status="virtual" label="0-VM Virtual Live Ref" tone="info" />
                    ) : (
                      <TagPill mono>CAS v{refItem.version}</TagPill>
                    )}
                  </div>
                  <code className="font-mono text-fg-muted">{shortSha(refItem.oid, 16)}</code>
                </div>
              ))
            )}
          </div>
        </section>
      ) : (
        <section className="console-panel">
          <div className="console-panel-content divide-y divide-[var(--border-chrome)]">
            {walEntries.length === 0 ? (
              <div className="px-4 py-8 text-center text-xs text-fg-subtle">
                {walQuery.isLoading ? t.common.loading : "No git_wal entries recorded yet."}
              </div>
            ) : (
              walEntries.map((entry) => (
                <div key={entry.seq} className="px-4 py-3 space-y-1.5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <DatabaseIcon className="size-3.5 text-fg-subtle" />
                      <span className="font-mono font-semibold text-fg">WAL #{entry.seq}</span>
                      <TagPill mono>{entry.pack_cas_ref}</TagPill>
                    </div>
                    <span className="text-[11px] text-fg-subtle">
                      {formatRelativeTime(entry.created_at_ms)}
                    </span>
                  </div>
                  <pre className="rounded border border-[var(--border-chrome)] bg-bg-sidebar px-2.5 py-1.5 font-mono text-[11px] text-fg-muted overflow-x-auto">
                    {entry.ref_ops_json}
                  </pre>
                </div>
              ))
            )}
          </div>
        </section>
      )}
    </div>
  );
}
