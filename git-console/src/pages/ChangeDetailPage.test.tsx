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

  it("renders Ed25519 attestation, live preview, deploy panel, ACP commands, and unified diff", async () => {
    const user = userEvent.setup();
    renderWithProviders(<AppRoutes />, {
      route: "/changes/chg-7c92a4f1-4201-5e19-9a04-a81f02b9c301",
    });

    // Attestation card
    expect(await screen.findByText("mabox-node-ed25519-prod-01")).toBeInTheDocument();
    expect(screen.getByText(/0 hosts \(air-gapped\)/i)).toBeInTheDocument();

    // ACP takeover & Git Link commands
    expect(screen.getByText("mabox git attach mr/42")).toBeInTheDocument();
    expect(
      screen.getByText("git fetch origin refs/changes/chg-7c92a4f1-4201-5e19-9a04-a81f02b9c301/head"),
    ).toBeInTheDocument();
    expect(screen.getByText("git fetch origin refs/live/issue-108-codex")).toBeInTheDocument();

    // Unified diff viewer renders additions/deletions
    expect(screen.getAllByText(/computeTotalCents/).length).toBeGreaterThanOrEqual(1);

    // Deploy button invokes promotion and shows receipt
    const deployBtn = screen.getByRole("button", { name: /Deploy Revision/i });
    expect(deployBtn).toBeEnabled();
    await user.click(deployBtn);
    expect(await screen.findByText(/Promoted shop @/i)).toBeInTheDocument();
  });

  it("strictly disables merge and deploy with fail-closed diagnostic when conflict_state is conflicted", async () => {
    renderWithProviders(<AppRoutes />, {
      route: "/changes/chg-9f31c6a8-4403-5a77-9c88-e12d44a3f901",
    });

    expect(await screen.findByRole("alert")).toHaveTextContent(/Fail-Closed Conflict Gate Active/i);
    expect(screen.getByRole("button", { name: /Speculative CoW Merge/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Deploy Revision/i })).toBeDisabled();
  });
});
