import { cn } from "@/lib/utils";

export function UnifiedDiffViewer({
  diff,
  className,
}: {
  diff: string;
  className?: string;
}) {
  const lines = diff.split("\n");

  return (
    <div
      className={cn(
        "overflow-x-auto rounded-md border border-[var(--border-chrome)] bg-bg-sidebar font-mono text-[12px] leading-5",
        className,
      )}
    >
      <div className="min-w-max py-1.5">
        {lines.map((line, idx) => {
          const isFileHeader =
            line.startsWith("diff --git") ||
            line.startsWith("index ") ||
            line.startsWith("--- ") ||
            line.startsWith("+++ ");
          const isHunk = line.startsWith("@@");
          const isAdd = !isFileHeader && line.startsWith("+");
          const isDel = !isFileHeader && line.startsWith("-");

          return (
            <div
              key={`${idx}-${line.slice(0, 16)}`}
              data-diff-kind={
                isAdd ? "add" : isDel ? "del" : isHunk ? "hunk" : isFileHeader ? "header" : "ctx"
              }
              className={cn(
                "flex px-3 whitespace-pre",
                isFileHeader && "bg-bg-surface/60 font-semibold text-fg",
                isHunk && "bg-info-subtle text-info",
                isAdd && "bg-success-subtle text-success",
                isDel && "bg-danger-subtle text-danger",
                !isFileHeader && !isHunk && !isAdd && !isDel && "text-fg-muted",
              )}
            >
              <span className="mr-3 inline-block w-7 shrink-0 select-none text-right text-[11px] text-fg-subtle">
                {idx + 1}
              </span>
              <span>{line || " "}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
