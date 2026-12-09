import { useMemo, useState } from "react";
import { CheckIcon, ChevronDownIcon, ChevronRightIcon, CopyIcon, FileCode2Icon } from "lucide-react";
import { toast } from "sonner";

import { cn } from "@/lib/utils";

interface DiffLine {
  kind: "hunk" | "add" | "del" | "ctx";
  oldLine: number | null;
  newLine: number | null;
  text: string;
}

interface ParsedFileDiff {
  path: string;
  additions: number;
  deletions: number;
  lines: DiffLine[];
}

export function parseUnifiedDiff(diff: string): ParsedFileDiff[] {
  const rawLines = diff.split("\n");
  const files: ParsedFileDiff[] = [];
  let current: ParsedFileDiff | null = null;
  let oldNum = 0;
  let newNum = 0;

  const ensureFile = (fallbackPath = "patch.diff") => {
    if (!current) {
      current = { path: fallbackPath, additions: 0, deletions: 0, lines: [] };
      files.push(current);
    }
    return current;
  };

  for (const line of rawLines) {
    if (line.startsWith("diff --git ")) {
      const match = line.match(/^diff --git a\/(.+?) b\/(.+)$/);
      const path = match ? match[2] : line.replace(/^diff --git /, "");
      current = { path, additions: 0, deletions: 0, lines: [] };
      files.push(current);
      oldNum = 0;
      newNum = 0;
      continue;
    }

    if (
      line.startsWith("index ") ||
      line.startsWith("--- ") ||
      line.startsWith("+++ ") ||
      line.startsWith("new file mode") ||
      line.startsWith("deleted file mode")
    ) {
      if (line.startsWith("+++ b/") && !current) {
        ensureFile(line.slice(6));
      }
      continue;
    }

    if (line.startsWith("@@")) {
      const file = ensureFile();
      const hunkMatch = line.match(/^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
      if (hunkMatch) {
        oldNum = Number(hunkMatch[1]);
        newNum = Number(hunkMatch[2]);
      }
      file.lines.push({ kind: "hunk", oldLine: null, newLine: null, text: line });
      continue;
    }

    if (line === "" && !current) continue;

    const file = ensureFile();
    if (line.startsWith("+")) {
      file.additions += 1;
      file.lines.push({ kind: "add", oldLine: null, newLine: newNum || null, text: line });
      if (newNum > 0) newNum += 1;
    } else if (line.startsWith("-")) {
      file.deletions += 1;
      file.lines.push({ kind: "del", oldLine: oldNum || null, newLine: null, text: line });
      if (oldNum > 0) oldNum += 1;
    } else {
      file.lines.push({
        kind: "ctx",
        oldLine: oldNum || null,
        newLine: newNum || null,
        text: line,
      });
      if (oldNum > 0) oldNum += 1;
      if (newNum > 0) newNum += 1;
    }
  }

  return files;
}

export function UnifiedDiffViewer({
  diff,
  className,
}: {
  diff: string;
  className?: string;
}) {
  const files = useMemo(() => parseUnifiedDiff(diff), [diff]);
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
  const [copiedPath, setCopiedPath] = useState<string | null>(null);

  const toggleFile = (path: string) => {
    setCollapsed((prev) => ({ ...prev, [path]: !prev[path] }));
  };

  const copyPath = async (path: string) => {
    try {
      await navigator.clipboard.writeText(path);
    } catch {
      // ignore in restricted contexts
    }
    setCopiedPath(path);
    toast.success(`Copied ${path}`);
    window.setTimeout(() => setCopiedPath(null), 1200);
  };

  return (
    <div className={cn("space-y-3", className)}>
      {files.map((file, fileIdx) => {
        const isCollapsed = Boolean(collapsed[file.path]);
        return (
          <div
            key={`${file.path}-${fileIdx}`}
            className="overflow-hidden rounded-lg border border-[var(--border)] bg-bg-code shadow-[var(--surface-sheen)]"
          >
            <div className="flex items-center justify-between gap-2 border-b border-[var(--border-chrome)] bg-bg-surface px-3 py-1.5">
              <button
                type="button"
                onClick={() => toggleFile(file.path)}
                className="flex min-w-0 items-center gap-1.5 text-left cursor-pointer hover:text-fg"
                aria-expanded={!isCollapsed}
              >
                {isCollapsed ? (
                  <ChevronRightIcon className="size-3.5 shrink-0 text-fg-subtle" />
                ) : (
                  <ChevronDownIcon className="size-3.5 shrink-0 text-fg-subtle" />
                )}
                <FileCode2Icon className="size-3.5 shrink-0 text-fg-subtle" />
                <span className="truncate font-mono text-[12px] font-medium text-fg">
                  {file.path}
                </span>
              </button>

              <div className="flex shrink-0 items-center gap-2.5">
                <span className="font-mono text-[11.5px] tabular-nums">
                  {file.additions > 0 && (
                    <span className="text-success">+{file.additions}</span>
                  )}
                  {file.additions > 0 && file.deletions > 0 && " "}
                  {file.deletions > 0 && (
                    <span className="text-danger">-{file.deletions}</span>
                  )}
                </span>
                <button
                  type="button"
                  onClick={() => void copyPath(file.path)}
                  className="inline-flex size-5 items-center justify-center rounded text-fg-subtle hover:bg-[var(--surface-row-hover)] hover:text-fg cursor-pointer"
                  aria-label={`Copy path ${file.path}`}
                  title="Copy path"
                >
                  {copiedPath === file.path ? (
                    <CheckIcon className="size-3 text-success" />
                  ) : (
                    <CopyIcon className="size-3" />
                  )}
                </button>
              </div>
            </div>

            {!isCollapsed && (
              <div className="overflow-x-auto font-mono text-[12px] leading-[19px]">
                <div className="min-w-max py-1">
                  {file.lines.map((line, idx) => (
                    <div
                      key={`${file.path}-${idx}`}
                      data-diff-kind={line.kind}
                      className={cn(
                        "flex whitespace-pre",
                        line.kind === "hunk" &&
                          "bg-[var(--diff-hunk-bg)] text-[var(--diff-hunk-fg)] py-0.5",
                        line.kind === "add" &&
                          "bg-[var(--diff-add-bg)] text-[var(--diff-add-fg)] border-l-2 border-l-[var(--diff-add-bar)]",
                        line.kind === "del" &&
                          "bg-[var(--diff-del-bg)] text-[var(--diff-del-fg)] border-l-2 border-l-[var(--diff-del-bar)]",
                        line.kind === "ctx" &&
                          "text-fg-muted border-l-2 border-l-transparent",
                      )}
                    >
                      <span className="inline-block w-10 shrink-0 select-none pr-2 text-right text-[11px] text-fg-subtle/70 tabular-nums">
                        {line.oldLine ?? ""}
                      </span>
                      <span className="inline-block w-10 shrink-0 select-none border-r border-[var(--border-chrome)] pr-2.5 text-right text-[11px] text-fg-subtle/70 tabular-nums">
                        {line.newLine ?? ""}
                      </span>
                      <span className="pl-3 pr-4">{line.text || " "}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
