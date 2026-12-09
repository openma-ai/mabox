import { useEffect, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  CheckIcon,
  Code2Icon,
  CopyIcon,
  FileCode2Icon,
  GitBranchIcon,
  HardDriveIcon,
  RadioIcon,
  ScrollTextIcon,
} from "lucide-react";
import { useSearchParams } from "react-router";
import { toast } from "sonner";

import { OfflineDemoBanner } from "@/components/OfflineDemoBanner";
import { maboxGitApi } from "@/lib/api";
import { getRepoCodeTree } from "@/lib/code-tree";
import { useConnection } from "@/lib/connection";
import { formatBytes, formatRelativeTime, parseRepoParts, shortSha } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import { useRepoScope } from "@/lib/repo-scope";
import { cn } from "@/lib/utils";

type TabKind = "code" | "refs" | "wal";
type RefCategory = "all" | "heads" | "changes" | "live" | "notes";

function highlightLine(line: string, lang: string): React.ReactNode {
  const trimmed = line.trimStart();
  if (
    trimmed.startsWith("//") ||
    trimmed.startsWith("/*") ||
    trimmed.startsWith("*") ||
    trimmed.startsWith("#")
  ) {
    return <span className="text-fg-subtle italic">{line}</span>;
  }

  if (lang === "json" || lang === "toml") {
    const kv = line.match(/^(\s*"[^"]+"\s*:)(.*)$/);
    if (kv) {
      return (
        <>
          <span className="text-info">{kv[1]}</span>
          <span className="text-fg-muted">{kv[2]}</span>
        </>
      );
    }
    if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
      return <span className="text-purple font-medium">{line}</span>;
    }
  }

  const kwRegex =
    /\b(export|import|from|interface|type|function|async|await|const|let|return|if|for|of|new|throw|pub|fn|struct|enum|use|let|match|impl)\b/g;
  const parts: React.ReactNode[] = [];
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = kwRegex.exec(line)) !== null) {
    if (match.index > lastIndex) {
      parts.push(line.slice(lastIndex, match.index));
    }
    parts.push(
      <span key={match.index} className="text-purple">
        {match[0]}
      </span>,
    );
    lastIndex = match.index + match[0].length;
  }
  if (lastIndex < line.length) {
    parts.push(line.slice(lastIndex));
  }
  return parts.length > 0 ? parts : line || " ";
}

export function RefsWalPage() {
  const { t } = useI18n();
  const { settings } = useConnection();
  const { activeRepo } = useRepoScope();
  const [searchParams, setSearchParams] = useSearchParams();
  const [tab, setTab] = useState<TabKind>("code");
  const [category, setCategory] = useState<RefCategory>("all");
  const [selectedFilePath, setSelectedFilePath] = useState<string>("");
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const mirrorsQuery = useQuery({
    queryKey: ["mirrors", settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.listMirrors(signal),
  });

  const mirrors = mirrorsQuery.data?.mirrors ?? [];
  const paramRepo = searchParams.get("repo") || "";
  const paramRef = searchParams.get("ref") || "";
  const selectedRepo = paramRepo || activeRepo || mirrors[0]?.repo_id || "acme/shop";

  useEffect(() => {
    if (!paramRepo && mirrors[0]?.repo_id) {
      setSearchParams({ repo: activeRepo || mirrors[0].repo_id }, { replace: true });
    }
  }, [activeRepo, mirrors, paramRepo, setSearchParams]);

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
  const browsableRefs = allRefs.filter((r) => r.category === "heads" || r.category === "live");
  const activeRef =
    paramRef ||
    browsableRefs[0]?.ref_name ||
    allRefs[0]?.ref_name ||
    "refs/heads/main";

  const codeFiles = useMemo(
    () => getRepoCodeTree(selectedRepo, activeRef),
    [selectedRepo, activeRef],
  );

  useEffect(() => {
    if (!codeFiles.some((f) => f.path === selectedFilePath) && codeFiles.length > 0) {
      setSelectedFilePath(codeFiles[0].path);
    }
  }, [codeFiles, selectedFilePath]);

  const activeFile = codeFiles.find((f) => f.path === selectedFilePath) ?? codeFiles[0];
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

  const copyValue = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
    } catch {
      // ignore
    }
    setCopiedId(key);
    toast.success("Copied to clipboard");
    window.setTimeout(() => setCopiedId(null), 1200);
  };

  return (
    <div className="forge-page forge-page--wide">
      {/* Compact Header */}
      <div className="forge-page-header">
        <div className="flex items-baseline gap-3">
          <h1 className="forge-page-title">{t.refs.title}</h1>
          <span className="font-mono text-[12px] text-fg-subtle">{selectedRepo}</span>
        </div>

        <select
          aria-label="Repository selector"
          value={selectedRepo}
          onChange={(e) => setSearchParams({ repo: e.target.value })}
          className="h-7 rounded-md border border-[var(--border)] bg-bg-surface px-2.5 font-mono text-[12px] text-fg focus:border-[var(--border-strong)] focus:outline-none cursor-pointer"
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
        </select>
      </div>

      {(refsQuery.isError || walQuery.isError) && (
        <OfflineDemoBanner error={refsQuery.error ?? walQuery.error} />
      )}

      {/* Compact 1-Line CHBL Hot Cache Telemetry Bar */}
      {cache && (
        <div
          aria-label="CHBL Hot Cache Telemetry"
          className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-chrome)] py-2.5 text-[12px]"
        >
          <div className="flex flex-wrap items-center gap-2 font-mono text-[11.5px] text-fg-muted tabular-nums">
            <HardDriveIcon className="size-3.5 text-info" />
            <span className="text-fg font-medium">CHBL Hot Cache:</span>
            <span>
              {formatBytes(cache.used_bytes)} / {formatBytes(cache.max_bytes)}
            </span>
            <span className="text-fg-subtle">·</span>
            <span className="text-success">{hitRatio}% hit ratio</span>
            <span className="text-fg-subtle">·</span>
            <span>{cache.hits} hits</span>
            <span className="text-fg-subtle">·</span>
            <span>{cache.evictions} evictions</span>
          </div>

          <div className="w-36 shrink-0">
            <div className="console-meter-track">
              <div className="console-meter-fill bg-info" style={{ width: `${cachePct}%` }} />
            </div>
          </div>
        </div>
      )}

      {/* Clean Underline Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-chrome)] pt-1">
        <div className="flex items-center gap-5" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={tab === "code"}
            onClick={() => setTab("code")}
            className="forge-tab"
          >
            <Code2Icon className="size-3.5" />
            <span>Code &amp; Live Tree</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "refs"}
            onClick={() => setTab("refs")}
            className="forge-tab"
          >
            <GitBranchIcon className="size-3.5" />
            <span>Per-Ref CAS ({allRefs.length})</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "wal"}
            onClick={() => setTab("wal")}
            className="forge-tab"
          >
            <ScrollTextIcon className="size-3.5" />
            <span>Immutable WAL ({walEntries.length})</span>
          </button>
        </div>

        {tab === "code" && (
          <div className="flex items-center gap-2 py-1">
            <select
              aria-label="Branch or live ref selector"
              value={activeRef}
              onChange={(e) => setSearchParams({ repo: selectedRepo, ref: e.target.value })}
              className="h-6 rounded border border-[var(--border)] bg-bg-surface px-2 font-mono text-[11.5px] text-fg focus:outline-none cursor-pointer"
            >
              {(browsableRefs.length > 0
                ? browsableRefs
                : [{ ref_name: "refs/heads/main", is_virtual: false }]
              ).map((r) => (
                <option key={r.ref_name} value={r.ref_name}>
                  {r.ref_name}
                </option>
              ))}
            </select>
          </div>
        )}

        {tab === "refs" && (
          <div className="flex items-center gap-1 py-1">
            {(["all", "heads", "changes", "live", "notes"] as RefCategory[]).map((cat) => (
              <button
                key={cat}
                type="button"
                onClick={() => setCategory(cat)}
                className={cn(
                  "h-6 rounded px-2 font-mono text-[11px] cursor-pointer transition-colors",
                  category === cat
                    ? "bg-[var(--surface-row-selected)] text-fg font-medium"
                    : "text-fg-subtle hover:text-fg",
                )}
              >
                {cat === "all" ? "all" : `refs/${cat}/*`}
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Tab 1: Code & Live Tree Explorer */}
      {tab === "code" && (
        <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-[240px_minmax(0,1fr)]">
          {/* File Tree List */}
          <div className="border-r border-[var(--border-chrome)] pr-3">
            <div className="forge-section-label mb-2 px-2">Files</div>
            <div className="space-y-0.5">
              {codeFiles.map((file) => {
                const active = activeFile?.path === file.path;
                return (
                  <button
                    key={file.path}
                    type="button"
                    onClick={() => setSelectedFilePath(file.path)}
                    className={cn(
                      "flex w-full items-center justify-between gap-2 rounded-md px-2 py-1.5 text-left font-mono text-[12px] cursor-pointer transition-colors",
                      active
                        ? "bg-[var(--surface-row-selected)] text-fg font-medium"
                        : "text-fg-muted hover:bg-[var(--surface-row-hover)] hover:text-fg",
                    )}
                  >
                    <span className="flex min-w-0 items-center gap-1.5">
                      <FileCode2Icon className="size-3.5 shrink-0 text-fg-subtle" />
                      <span className="truncate">{file.path}</span>
                    </span>
                    {file.modifiedInLive && (
                      <span
                        className="size-1.5 shrink-0 rounded-full bg-info"
                        title="Modified in live sandbox"
                      />
                    )}
                  </button>
                );
              })}
            </div>
          </div>

          {/* Code Viewer */}
          {activeFile && (
            <div className="overflow-hidden rounded-lg border border-[var(--border)] bg-bg-code shadow-[var(--surface-sheen)]">
              <div className="flex items-center justify-between gap-2 border-b border-[var(--border-chrome)] bg-bg-surface px-3.5 py-2">
                <div className="flex items-center gap-2 min-w-0">
                  <span className="truncate font-mono text-[12px] font-medium text-fg">
                    {activeFile.path}
                  </span>
                  <span className="font-mono text-[11px] text-fg-subtle">
                    {formatBytes(activeFile.sizeBytes)}
                  </span>
                  {activeRef.startsWith("refs/live/") && (
                    <span className="inline-flex items-center gap-1 font-mono text-[11px] text-info">
                      <RadioIcon className="size-3" />
                      0-VM live
                    </span>
                  )}
                </div>

                <button
                  type="button"
                  onClick={() => void copyValue("code-content", activeFile.content)}
                  className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] text-fg-muted hover:bg-[var(--surface-row-hover)] hover:text-fg cursor-pointer"
                >
                  {copiedId === "code-content" ? (
                    <CheckIcon className="size-3 text-success" />
                  ) : (
                    <CopyIcon className="size-3" />
                  )}
                  Copy
                </button>
              </div>

              <div className="overflow-x-auto py-2 font-mono text-[12px] leading-[20px]">
                {activeFile.content.split("\n").map((line, idx) => (
                  <div key={idx} className="flex whitespace-pre hover:bg-[var(--surface-row-hover)]">
                    <span className="inline-block w-11 shrink-0 select-none pr-3 text-right text-[11px] text-fg-subtle/70 tabular-nums">
                      {idx + 1}
                    </span>
                    <span className="pr-4 text-fg">{highlightLine(line, activeFile.language)}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Tab 2: Per-Ref CAS Table */}
      {tab === "refs" && (
        <section className="mt-2" aria-label="Per-Ref CAS table">
          {filteredRefs.length === 0 ? (
            <div className="py-10 text-center text-xs text-fg-subtle">
              {refsQuery.isLoading ? t.common.loading : "No refs in this category."}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-[12px]">
                <thead>
                  <tr className="border-b border-[var(--border-chrome)] text-[11px] font-medium uppercase tracking-wider text-fg-subtle">
                    <th className="py-2 pr-4 font-medium">Ref</th>
                    <th className="py-2 pr-4 font-medium">State</th>
                    <th className="py-2 pr-4 font-medium">Commit OID</th>
                    <th className="py-2 text-right font-medium">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredRefs.map((refItem) => (
                    <tr
                      key={refItem.ref_name}
                      className="border-b border-[var(--border-chrome)] hover:bg-[var(--surface-row-hover)]"
                    >
                      <td className="py-2.5 pr-4 font-mono font-medium text-fg">
                        {refItem.ref_name}
                      </td>
                      <td className="py-2.5 pr-4 font-mono text-[11.5px]">
                        {refItem.is_virtual ? (
                          <span className="inline-flex items-center gap-1 text-info">
                            <RadioIcon className="size-3" />
                            0-VM Virtual Live Ref
                          </span>
                        ) : (
                          <span className="text-fg-subtle">CAS v{refItem.version}</span>
                        )}
                      </td>
                      <td className="py-2.5 pr-4 font-mono text-fg-muted tabular-nums">
                        {shortSha(refItem.oid, 12)}
                      </td>
                      <td className="py-2.5 text-right">
                        <button
                          type="button"
                          onClick={() => void copyValue(refItem.ref_name, refItem.oid)}
                          className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[11px] text-fg-subtle hover:text-fg cursor-pointer"
                        >
                          {copiedId === refItem.ref_name ? (
                            <CheckIcon className="size-3 text-success" />
                          ) : (
                            <CopyIcon className="size-3" />
                          )}
                          OID
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* Tab 3: Immutable WAL Table */}
      {tab === "wal" && (
        <section className="mt-2" aria-label="Immutable WAL table">
          {walEntries.length === 0 ? (
            <div className="py-10 text-center text-xs text-fg-subtle">
              {walQuery.isLoading ? t.common.loading : "No WAL entries recorded yet."}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-[12px]">
                <thead>
                  <tr className="border-b border-[var(--border-chrome)] text-[11px] font-medium uppercase tracking-wider text-fg-subtle">
                    <th className="py-2 pr-4 font-medium">Seq</th>
                    <th className="py-2 pr-4 font-medium">Pack CAS</th>
                    <th className="py-2 pr-4 font-medium">Ref Ops</th>
                    <th className="py-2 text-right font-medium">Age</th>
                  </tr>
                </thead>
                <tbody>
                  {walEntries.map((entry) => {
                    let opsSummary = entry.ref_ops_json;
                    try {
                      const ops = JSON.parse(entry.ref_ops_json) as Array<{
                        ref_name: string;
                        new_oid: string;
                        version: number;
                      }>;
                      if (Array.isArray(ops) && ops.length > 0) {
                        opsSummary = ops
                          .map((op) => `${op.ref_name} → ${shortSha(op.new_oid, 7)} (v${op.version})`)
                          .join(", ");
                      }
                    } catch {
                      // fallback to raw string
                    }
                    return (
                      <tr
                        key={entry.seq}
                        className="border-b border-[var(--border-chrome)] hover:bg-[var(--surface-row-hover)]"
                      >
                        <td className="py-2.5 pr-4 font-mono font-medium text-fg whitespace-nowrap">
                          WAL #{entry.seq}
                        </td>
                        <td className="py-2.5 pr-4 font-mono text-[11.5px] text-fg-muted max-w-[260px] truncate">
                          {entry.pack_cas_ref}
                        </td>
                        <td className="py-2.5 pr-4 font-mono text-[11.5px] text-fg-muted">
                          {opsSummary}
                        </td>
                        <td className="py-2.5 text-right font-mono text-[11.5px] text-fg-subtle whitespace-nowrap">
                          {formatRelativeTime(entry.created_at_ms)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
