export function shortSha(sha?: string | null, len = 10): string {
  if (!sha) return "—";
  return sha.length <= len ? sha : sha.slice(0, len);
}

export function shortId(id?: string | null, len = 12): string {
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
