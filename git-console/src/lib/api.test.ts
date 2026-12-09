import { afterEach, describe, expect, it, vi } from "vitest";

import { MaboxGitApiError, maboxGitApi } from "./api";
import { setActiveGitConnectionSettingsForTest } from "./connection";
import { resetDemoState } from "./demo-data";

describe("maboxGitApi client", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    resetDemoState();
    setActiveGitConnectionSettingsForTest({
      endpoint: "",
      token: "",
      demoMode: false,
      pollIntervalMs: 5000,
    });
  });

  it("sends typed requests with endpoint prefix and Authorization header", async () => {
    setActiveGitConnectionSettingsForTest({
      endpoint: "http://127.0.0.1:8090/",
      token: "mbx_test_token",
      demoMode: false,
    });

    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(JSON.stringify({ mirrors: [] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
    );

    const res = await maboxGitApi.listMirrors();
    expect(res.mirrors).toEqual([]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("http://127.0.0.1:8090/v1/mirrors");
    expect((init?.headers as Record<string, string>).Authorization).toBe("Bearer mbx_test_token");
  });

  it("throws MaboxGitApiError with status and server message on failure", async () => {
    setActiveGitConnectionSettingsForTest({ endpoint: "", token: "", demoMode: false });

    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(JSON.stringify({ error: "fail-closed merge gate: conflicted" }), {
        status: 409,
        headers: { "content-type": "application/json" },
      }),
    );

    await expect(maboxGitApi.mergeChange("chg-bad")).rejects.toMatchObject({
      name: "MaboxGitApiError",
      status: 409,
      message: "fail-closed merge gate: conflicted",
    });
    expect(new MaboxGitApiError(409, "conflict")).toBeInstanceOf(Error);
  });

  it("supports interactive Live Demo mode end-to-end without network", async () => {
    setActiveGitConnectionSettingsForTest({ demoMode: true });
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    const mirrors = await maboxGitApi.listMirrors();
    expect(mirrors.mirrors.length).toBeGreaterThanOrEqual(2);

    const bake = await maboxGitApi.bakeMirror("acme", "shop");
    expect(bake.bake.template.template_id).toContain("tmpl-acme-shop-main-");

    const exported = await maboxGitApi.exportDatasets({
      tenant_id: "acme",
      formats: ["rlvr", "dpo"],
    });
    expect(exported.skipped_opt_out).toBeGreaterThanOrEqual(1);
    expect(exported.exported_trajectories).toBeGreaterThanOrEqual(1);
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});
