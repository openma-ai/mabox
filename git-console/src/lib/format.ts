import type { ChangeRecord } from "./types";

export function shortSha(sha?: string | null, len = 7): string {
  if (!sha) return "—";
  return sha.length <= len ? sha : sha.slice(0, len);
}

export function shortId(id?: string | null, len = 10): string {
  if (!id) return "—";
  return id.length <= len ? id : id.slice(0, len);
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let value = bytes;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return `${value >= 10 || idx === 0 ? Math.round(value) : value.toFixed(1)} ${units[idx]}`;
}

export function formatRelativeTime(unixMs?: number | null): string {
  if (!unixMs || unixMs <= 0) return "—";
  const diffSec = Math.max(0, Math.floor((Date.now() - unixMs) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.floor(diffHr / 24);
  return `${diffDay}d ago`;
}

export function formatDuration(ms?: number | null): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return "—";
  if (ms < 1000) return `${Math.round(ms)}ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

export function formatDateTime(unixMs?: number | null): string {
  if (!unixMs || unixMs <= 0) return "—";
  try {
    return new Date(unixMs).toLocaleString();
  } catch {
    return String(unixMs);
  }
}

export function parseRepoParts(repoId: string): { owner: string; repo: string } {
  const [owner = "", repo = ""] = repoId.split("/");
  return { owner, repo };
}

export function computeDiffStat(diff?: string | null): {
  additions: number;
  deletions: number;
  files: number;
} {
  if (!diff) return { additions: 0, deletions: 0, files: 0 };
  let additions = 0;
  let deletions = 0;
  let files = 0;
  for (const line of diff.split("\n")) {
    if (line.startsWith("diff --git ")) {
      files += 1;
      continue;
    }
    if (
      line.startsWith("+++ ") ||
      line.startsWith("--- ") ||
      line.startsWith("index ") ||
      line.startsWith("@@")
    ) {
      continue;
    }
    if (line.startsWith("+")) additions += 1;
    else if (line.startsWith("-")) deletions += 1;
  }
  if (files === 0 && (additions > 0 || deletions > 0)) files = 1;
  return { additions, deletions, files };
}

/**
 * Derive a clean, human-readable title for a ChangeRecord, gracefully falling back
 * when live API records omit `title`.
 */
export function resolveChangeTitle(change: ChangeRecord): string {
  if (change.title && change.title.trim()) return change.title.trim();
  const patchEffect = (change.staged_effects ?? []).find((e) => e.kind === "git_patch");
  if (patchEffect && patchEffect.kind === "git_patch" && patchEffect.files_changed?.length) {
    const first = patchEffect.files_changed[0];
    const extra = patchEffect.files_changed.length - 1;
    return extra > 0 ? `Update ${first} (+${extra} files)` : `Update ${first}`;
  }
  if (change.intent_id) return `Resolve ${change.intent_id.replace(/^intent-/, "")}`;
  return change.pr_number ? `Merge Request #${change.pr_number}` : `Change ${shortId(change.change_id, 10)}`;
}

export function resolveChangeBranch(change: ChangeRecord): string {
  if (change.branch_name && change.branch_name.trim()) return change.branch_name.trim();
  if (change.pr_number) return `mr/${change.pr_number}`;
  return `change/${shortId(change.change_id, 10)}`;
}
