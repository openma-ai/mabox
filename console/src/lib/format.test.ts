import { describe, expect, it } from "vitest";
import { formatBytes, formatDurationMs, formatMiB, truncateMiddle } from "./format";

describe("format helpers", () => {
  it("formats byte sizes cleanly", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1024 * 1024 * 2.5)).toBe("2.5 MiB");
    expect(formatBytes(null)).toBe("–");
  });

  it("formats MiB into GiB when >= 1024", () => {
    expect(formatMiB(256)).toBe("256 MiB");
    expect(formatMiB(2048)).toBe("2 GiB");
    expect(formatMiB(1536)).toBe("1.5 GiB");
  });

  it("formats durations cleanly", () => {
    expect(formatDurationMs(450)).toBe("450ms");
    expect(formatDurationMs(90_000)).toBe("1m 30s");
    expect(formatDurationMs(3_600_000)).toBe("1h");
  });

  it("truncates long strings in the middle", () => {
    expect(truncateMiddle("short", 12)).toBe("short");
    const out = truncateMiddle("sha256:0123456789abcdef0123456789abcdef", 20);
    expect(out).toContain("…");
    expect(out.length).toBeLessThanOrEqual(20);
  });
});
