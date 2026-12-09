import { beforeEach, describe, expect, it } from "vitest";
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { AppRoutes } from "@/App";
import { resetDemoState } from "@/lib/demo-data";
import { renderWithProviders } from "@/test/render";

describe("mabox git-console views", () => {
  beforeEach(() => {
    resetDemoState();
  });

  it("renders Living Repos with inline telemetry strip, aligned rows, activity feed, and 1-click Bake", async () => {
    const user = userEvent.setup();
    renderWithProviders(<AppRoutes />, { route: "/" });

    expect(await screen.findByRole("heading", { name: "Living Repos" })).toBeInTheDocument();
    expect((await screen.findAllByText("acme/shop")).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByLabelText("Workspace telemetry")).toHaveTextContent(/2 repos/i);
    expect(screen.getByLabelText("Workspace telemetry")).toHaveTextContent(/2 warm snapshots/i);
    expect(screen.getAllByText("openma/agent-runtime").length).toBeGreaterThanOrEqual(1);

    // Active Changes & Live refs/live/* activity feed
    expect(
      screen.getByText(/Fix checkout rounding drift & enforce integer cents pricing/i),
    ).toBeInTheDocument();
    expect(screen.getByText("refs/live/issue-108-codex")).toBeInTheDocument();

    // 1-click Bake
    const bakeBtn = screen.getByRole("button", { name: /Bake acme\/shop/i });
    await user.click(bakeBtn);
    expect(await screen.findByRole("heading", { name: "Living Repos" })).toBeInTheDocument();
  });

  it("renders Merge Requests Graphite inbox with PR titles, diffstats, and stacked connector rail", async () => {
    const user = userEvent.setup();
    renderWithProviders(<AppRoutes />, { route: "/changes" });

    expect(
      await screen.findByText(/Fix checkout rounding drift & enforce integer cents pricing/i),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Add L0 workerd edge canary router for checkout API/i),
    ).toBeInTheDocument();

    // Tabular diffstat
    expect(screen.getByText("+148")).toBeInTheDocument();
    expect(screen.getByText("-23")).toBeInTheDocument();

    // Stacked connector rail for #43 nested under #42
    expect(screen.getByLabelText(/Stacked on #42/i)).toBeInTheDocument();

    // Filter tabs work
    await user.click(screen.getByRole("tab", { name: /Queued/i }));
    expect(
      screen.getByText(/Add L0 workerd edge canary router for checkout API/i),
    ).toBeInTheDocument();
    expect(
      screen.queryByText(/Fix checkout rounding drift & enforce integer cents pricing/i),
    ).not.toBeInTheDocument();
  });

  it("launches Multi-Harness Issue Runner without raw API paths and renders 3-column Agent Arena", async () => {
    const user = userEvent.setup();
    renderWithProviders(<AppRoutes />, { route: "/issues" });

    expect(await screen.findByRole("heading", { name: "Issue Runner" })).toBeInTheDocument();
    expect(screen.queryByText(/POST \/v1\/issues/i)).not.toBeInTheDocument();

    const issueInput = screen.getByLabelText("Issue ID");
    await user.clear(issueInput);
    await user.type(issueInput, "issue/314");

    await user.click(screen.getByRole("button", { name: /Launch Run/i }));

    expect(await screen.findAllByText(/Open MR/i)).not.toHaveLength(0);
    expect(screen.getByText("Winner")).toBeInTheDocument();
    expect(screen.getAllByText(/12\/12 passed/i).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/FAIL src\/solution\.test\.ts/i)).toBeInTheDocument();
  });

  it("renders Speculative Merge Queue visual commit train and evicted side-track", async () => {
    renderWithProviders(<AppRoutes />, { route: "/queue" });

    expect(await screen.findByText("main+MR1")).toBeInTheDocument();
    expect(screen.getByText("main+MR1+MR2")).toBeInTheDocument();
    expect(screen.getByText("CAS v14")).toBeInTheDocument();
    expect(screen.getByText("chg-0000-flaky-cache")).toBeInTheDocument();
    expect(screen.getByText(/cargo test pricing_overflow failed/i)).toBeInTheDocument();
  });

  it("renders Master-Detail Trajectories replay with collapsed refs/notes/mabox disclosure and Export Dataset modal", async () => {
    const user = userEvent.setup();
    renderWithProviders(<AppRoutes />, { route: "/trajectories" });

    // Human-readable trajectory task title
    expect(
      await screen.findAllByText(/Fix checkout rounding drift & enforce integer cents pricing/i),
    ).not.toHaveLength(0);

    // Select the trace with DPO delta
    const sidebarList = screen.getByLabelText("Recorded trajectories");
    const dpoItem = within(sidebarList).getByText(/Fix checkout rounding drift/i);
    await user.click(dpoItem);

    expect(await screen.findByText(/DPO Preference Delta/i)).toBeInTheDocument();

    // refs/notes/mabox raw JSON is collapsed by default
    expect(screen.queryByText(/"agent_trace"/)).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /View refs\/notes\/mabox pointer/i }));
    expect(await screen.findByText(/"agent_trace"/)).toBeInTheDocument();

    // Export Dataset opens clean modal and executes fail-closed export
    await user.click(screen.getByRole("button", { name: /Export Dataset/i }));
    await user.click(await screen.findByRole("button", { name: /Run Export/i }));

    expect(
      await screen.findByText(/Export Manifest — Secret Audit Passed/i),
    ).toBeInTheDocument();
    expect(screen.getByText("RLVR: 1 records")).toBeInTheDocument();
    expect(screen.getByText("DPO: 1 records")).toBeInTheDocument();
  });

  it("renders Code & Live Tree explorer, compact CHBL bar, Per-Ref CAS table, and Immutable WAL table", async () => {
    const user = userEvent.setup();
    renderWithProviders(<AppRoutes />, { route: "/refs?repo=acme%2Fshop" });

    // Compact 1-line CHBL telemetry bar
    expect(await screen.findByLabelText("CHBL Hot Cache Telemetry")).toHaveTextContent(
      /CHBL Hot Cache:/i,
    );
    expect(screen.getByLabelText("CHBL Hot Cache Telemetry")).toHaveTextContent(/418 hits/i);

    // Default tab: Code & Live Tree shows files and code preview
    expect(screen.getByRole("tab", { name: /Code & Live Tree/i })).toHaveAttribute(
      "aria-selected",
      "true",
    );
    expect(screen.getAllByText("src/cart/pricing.ts").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/assertSafeCents/).length).toBeGreaterThanOrEqual(1);

    // Switch to Per-Ref CAS tab
    await user.click(screen.getByRole("tab", { name: /Per-Ref CAS/i }));
    expect(await screen.findByText("refs/heads/main")).toBeInTheDocument();
    expect(screen.getByText("refs/live/issue-108-codex")).toBeInTheDocument();
    expect(screen.getByText("0-VM Virtual Live Ref")).toBeInTheDocument();
    expect(screen.getByText("refs/notes/mabox")).toBeInTheDocument();

    // Switch to Immutable WAL tab
    await user.click(screen.getByRole("tab", { name: /Immutable WAL/i }));
    expect(await screen.findByText("WAL #13")).toBeInTheDocument();
  });
});
