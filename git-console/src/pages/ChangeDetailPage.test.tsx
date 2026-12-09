import { beforeEach, describe, expect, it } from "vitest";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { AppRoutes } from "@/App";
import { resetDemoState } from "@/lib/demo-data";
import { renderWithProviders } from "@/test/render";

describe("Evidence-First MR Detail Page", () => {
  beforeEach(() => {
    resetDemoState();
  });

  it("shows code diff above the fold, evidence strip, inspector rail (Stack, Checkout modes, Attestation), and live preview deploy", async () => {
    const user = userEvent.setup();
    renderWithProviders(<AppRoutes />, {
      route: "/changes/chg-7c92a4f1-4201-5e19-9a04-a81f02b9c301",
    });

    // Human-readable PR title & branch flow
    expect(
      await screen.findByRole("heading", {
        name: /Fix checkout rounding drift & enforce integer cents pricing/i,
      }),
    ).toBeInTheDocument();
    expect(screen.getByText("feat/checkout-pricing")).toBeInTheDocument();

    // Evidence bar summary (Verified, Ed25519 signed, air-gapped, workerd smoke)
    expect(screen.getByText(/Ed25519 signed/i)).toBeInTheDocument();
    expect(screen.getByText(/Air-gapped \(0 egress\)/i)).toBeInTheDocument();
    expect(screen.getByText(/92ms workerd smoke/i)).toBeInTheDocument();

    // Diff tab is active by default and renders multi-file diff immediately
    expect(screen.getByRole("tab", { name: /Diff/i })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByText("src/cart/pricing.ts")).toBeInTheDocument();
    expect(screen.getByText("src/cart/tax.ts")).toBeInTheDocument();
    expect(screen.getAllByText(/computeTotalCents/).length).toBeGreaterThanOrEqual(1);

    // Inspector rail: Attestation key ID & forkable checkpoint
    expect(screen.getByText("mabox-node-ed25519-prod-01")).toBeInTheDocument();
    expect(screen.getByText(/0 hosts \(air-gapped\)/i)).toBeInTheDocument();
    expect(
      screen.getByText("mabox fork --checkpoint cp-mr-42-verified-9e8d7c6b"),
    ).toBeInTheDocument();

    // Inspector rail: 3-way Local Checkout segmented toggle (ACP | git | live)
    expect(screen.getByText("mabox git attach mr/42")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "git" }));
    expect(
      screen.getByText("git fetch origin refs/changes/chg-7c92a4f1-4201-5e19-9a04-a81f02b9c301/head"),
    ).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "live" }));
    expect(screen.getByText("git fetch origin refs/live/issue-108-codex")).toBeInTheDocument();

    // Switch to Live Preview tab and trigger 1-click deploy
    await user.click(screen.getByRole("tab", { name: /Live Preview/i }));
    expect(screen.getByText("https://pr-42-shop.preview.mabox.local")).toBeInTheDocument();

    const deployBtn = screen.getByRole("button", { name: /Deploy revision/i });
    expect(deployBtn).toBeEnabled();
    await user.click(deployBtn);
    expect(await screen.findAllByText(/Promoted shop @/i)).not.toHaveLength(0);
  });

  it("strictly disables merge and deploy with fail-closed diagnostic when conflict_state is conflicted", async () => {
    renderWithProviders(<AppRoutes />, {
      route: "/changes/chg-9f31c6a8-4403-5a77-9c88-e12d44a3f901",
    });

    expect(await screen.findByRole("alert")).toHaveTextContent(/Fail-Closed Conflict Gate/i);
    expect(screen.getByRole("button", { name: /^Merge$/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Deploy revision/i })).toBeDisabled();
  });
});
