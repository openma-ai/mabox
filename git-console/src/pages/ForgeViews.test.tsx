import { beforeEach, describe, expect, it } from "vitest";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { AppRoutes } from "@/App";
import { resetDemoState } from "@/lib/demo-data";
import { renderWithProviders } from "@/test/render";

describe("mabox git-console views", () => {
  beforeEach(() => {
    resetDemoState();
  });

  it("renders Living Repos & triggers 1-click Bake Snapshot", async () => {
    const user = userEvent.setup();
    renderWithProviders(<AppRoutes />, { route: "/" });

    expect(await screen.findByText("acme/shop")).toBeInTheDocument();
    expect(screen.getAllByText(/ADR-011/i).length).toBeGreaterThanOrEqual(1);

    const bakeButtons = screen.getAllByRole("button", { name: /Bake Snapshot/i });
    await user.click(bakeButtons[0]);
    expect(await screen.findByText("acme/shop")).toBeInTheDocument();
  });

  it("launches Multi-Harness Parallel Issue Runner and renders Winner + attempts grid", async () => {
    const user = userEvent.setup();
    renderWithProviders(<AppRoutes />, { route: "/issues" });

    expect(await screen.findByText(/Best-of-N Parallel Exploration Launcher/i)).toBeInTheDocument();

    const issueInput = screen.getByLabelText("Issue ID");
    await user.clear(issueInput);
    await user.type(issueInput, "issue/314");

    const launchBtn = screen.getByRole("button", { name: /Launch Parallel Run/i });
    await user.click(launchBtn);

    expect(await screen.findByText(/Open Resulting MR/i)).toBeInTheDocument();
    expect(screen.getByText("Winner")).toBeInTheDocument();
    expect(screen.getAllByText(/PASS \(exit 0\)/i).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/FAIL \(exit 1\)/i)).toBeInTheDocument();
  });

  it("renders Speculative CoW Merge Queue chains (main+MR1, main+MR1+MR2) and evicted MR", async () => {
    renderWithProviders(<AppRoutes />, { route: "/queue" });

    expect(await screen.findByText("main+MR1")).toBeInTheDocument();
    expect(screen.getByText("main+MR1+MR2")).toBeInTheDocument();
    expect(screen.getByText("CAS v14")).toBeInTheDocument();
    expect(screen.getByText("chg-0000-flaky-cache")).toBeInTheDocument();
  });

  it("replays exploration tree, shows human DPO feedback & refs/notes/mabox, and exports datasets", async () => {
    const user = userEvent.setup();
    renderWithProviders(<AppRoutes />, { route: "/trajectories" });

    expect(await screen.findByText(/Interactive Exploration Tree Replay/i)).toBeInTheDocument();
    const dpoRow = await screen.findByText(/Fail-Closed Opt-Out/i);
    await user.click(dpoRow);

    expect(await screen.findByText(/Human Takeover DPO Preference Pair/i)).toBeInTheDocument();
    expect(screen.getByText(/agent_trace/i)).toBeInTheDocument();

    const exportBtn = screen.getByRole("button", { name: /Export Dataset/i });
    await user.click(exportBtn);

    expect(
      await screen.findByText(/Export Manifest — Secret Audit Passed/i),
    ).toBeInTheDocument();
    expect(screen.getByText("RLVR: 1 records")).toBeInTheDocument();
    expect(screen.getByText("DPO: 1 records")).toBeInTheDocument();
  });

  it("explores Per-Ref CAS refs, virtual refs/live/*, git_wal, and CHBL pack cache stats", async () => {
    const user = userEvent.setup();
    renderWithProviders(<AppRoutes />, { route: "/refs?repo=acme%2Fshop" });

    expect(await screen.findByText("refs/heads/main")).toBeInTheDocument();
    expect(screen.getByText("refs/live/issue-108-codex")).toBeInTheDocument();
    expect(screen.getByText("0-VM Virtual Live Ref")).toBeInTheDocument();
    expect(screen.getByText("refs/notes/mabox")).toBeInTheDocument();
    expect(screen.getByText(/CHBL NVMe Hot Pack Cache Telemetry/i)).toBeInTheDocument();

    const walTab = screen.getByRole("tab", { name: /Immutable git_wal/i });
    await user.click(walTab);
    expect(await screen.findByText("WAL #13")).toBeInTheDocument();
  });
});
