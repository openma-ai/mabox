export function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null || !Number.isFinite(bytes)) return "–";
  if (bytes === 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  const idx = Math.min(Math.floor(Math.log(Math.abs(bytes)) / Math.log(1024)), units.length - 1);
  const val = bytes / 1024 ** idx;
  return `${val >= 100 || idx === 0 ? Math.round(val) : val.toFixed(1)} ${units[idx]}`;
}

export function formatMiB(mib: number | null | undefined): string {
  if (mib == null || !Number.isFinite(mib)) return "–";
  if (mib >= 1024) {
    const gib = mib / 1024;
    return `${gib % 1 === 0 ? gib.toFixed(0) : gib.toFixed(1)} GiB`;
  }
  return `${Math.round(mib)} MiB`;
}

export function formatDurationMs(ms: number | null | undefined): string {
  if (ms == null || !Number.isFinite(ms)) return "–";
  if (ms < 1_000) return `${Math.round(ms)}ms`;
  const secs = Math.floor(ms / 1_000);
  if (secs < 60) return `${secs}s`;
  const mins = Math.floor(secs / 60);
  if (mins < 60) {
    const remS = secs % 60;
    return remS > 0 ? `${mins}m ${remS}s` : `${mins}m`;
  }
  const hrs = Math.floor(mins / 60);
  if (hrs < 48) {
    const remM = mins % 60;
    return remM > 0 ? `${hrs}h ${remM}m` : `${hrs}h`;
  }
  const days = Math.floor(hrs / 24);
  return `${days}d`;
}

export function formatRelativeTime(unixMs: number | null | undefined, nowMs = Date.now()): string {
  if (!unixMs || !Number.isFinite(unixMs)) return "–";
  const diff = nowMs - unixMs;
  if (Math.abs(diff) < 5_000) return "just now";
  const abs = Math.abs(diff);
  const secs = Math.floor(abs / 1_000);
  if (secs < 60) return diff >= 0 ? `${secs}s ago` : `in ${secs}s`;
  const mins = Math.floor(secs / 60);
  if (mins < 60) return diff >= 0 ? `${mins}m ago` : `in ${mins}m`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 48) return diff >= 0 ? `${hrs}h ago` : `in ${hrs}h`;
  const days = Math.floor(hrs / 24);
  return diff >= 0 ? `${days}d ago` : `in ${days}d`;
}

export function formatTimestamp(unixMs: number | null | undefined): string {
  if (!unixMs || !Number.isFinite(unixMs)) return "–";
  const d = new Date(unixMs);
  return d.toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

export function formatNumber(n: number | null | undefined, decimals = 0): string {
  if (n == null || !Number.isFinite(n)) return "–";
  return n.toLocaleString(undefined, {
    maximumFractionDigits: decimals,
    minimumFractionDigits: decimals,
  });
}

export function truncateMiddle(str: string, maxLen = 28): string {
  if (str.length <= maxLen) return str;
  const side = Math.floor((maxLen - 1) / 2);
  return `${str.slice(0, side)}…${str.slice(str.length - side)}`;
}

export function randomId(prefix: string): string {
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${prefix}-${hex}`;
}

export function decodeUtf8Bytes(data: number[] | Uint8Array | null | undefined): string {
  if (!data || data.length === 0) return "";
  const arr = data instanceof Uint8Array ? data : new Uint8Array(data);
  return new TextDecoder().decode(arr);
}
