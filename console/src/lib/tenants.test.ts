import { describe, expect, it } from "vitest";
import { collectObservedTenants, isMultiTenantVisible } from "./tenants";
import type { ControlState } from "./types";

describe("optional multi-tenant visibility", () => {
  it("hides tenant chrome in auto mode for empty or default-only clusters", () => {
    expect(isMultiTenantVisible("auto", "", [])).toBe(false);
    expect(isMultiTenantVisible("auto", "", ["default"])).toBe(false);
    expect(isMultiTenantVisible("auto", "default", ["default"])).toBe(false);
  });

  it("reveals tenant chrome automatically when a non-default tenant appears", () => {
    expect(isMultiTenantVisible("auto", "", ["default", "acme-ai"])).toBe(true);
    expect(isMultiTenantVisible("auto", "", ["acme-ai"])).toBe(true);
    expect(isMultiTenantVisible("auto", "acme-ai", ["default"])).toBe(true);
  });

  it("respects explicit on/off overrides", () => {
    expect(isMultiTenantVisible("on", "", [])).toBe(true);
    expect(isMultiTenantVisible("off", "acme-ai", ["default", "acme-ai"])).toBe(false);
  });

  it("collects distinct sorted tenants across sandboxes, templates, volumes, checkpoints, and audits", () => {
    const state = {
      version: 1,
      revision: 1,
      sandboxes: [{ tenant: "default" }, { tenant: "team-b" }],
      operations: [],
      nodes: [],
      audit_events: [{ tenant: "team-a" }],
      templates: [{ tenant: "team-b" }],
      volumes: [{ tenant: "default" }],
      checkpoints: [{ tenant: "team-c" }],
    } as unknown as ControlState;

    expect(collectObservedTenants(state)).toEqual(["default", "team-a", "team-b", "team-c"]);
  });
});
