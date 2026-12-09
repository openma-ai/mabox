import type {
  AttachTarget,
  BakeMirrorResponse,
  ChangeDetail,
  ChangeListItem,
  DatasetExportRequest,
  DatasetExportResponse,
  DeployChangeRequest,
  DeployChangeResponse,
  HealthzResponse,
  MergeChangeResponse,
  MergeQueueSnapshot,
  MirrorView,
  RegisterMirrorRequest,
  RegisterMirrorResponse,
  RepoRefsResponse,
  RepoWalResponse,
  RunIssueRequest,
  RunIssueResponse,
  TrajectoryDetail,
  TrajectorySummary,
} from "./types";

const NOW = Date.now();

interface DemoState {
  mirrors: MirrorView[];
  changes: ChangeListItem[];
  changeDiffs: Record<string, string>;
  trajectories: Record<string, TrajectoryDetail>;
  mergeQueue: MergeQueueSnapshot;
  refsByRepo: Record<string, RepoRefsResponse>;
  walByRepo: Record<string, RepoWalResponse>;
}

function createInitialDemoState(): DemoState {
  const chg42 = "chg-7c92a4f1-4201-5e19-9a04-a81f02b9c301";
  const chg43 = "chg-8b14e0d2-4302-5c44-8b12-c49e10f7d512";
  const chg44 = "chg-9f31c6a8-4403-5a77-9c88-e12d44a3f901";

  const att42 = {
    attestation_id: "att-sb-issue-108-codex-7c92a4f1",
    key_id: "mabox-node-ed25519-prod-01",
    algorithm: "ed25519",
    template_digest: "sha256:9f4a82e1c7d0b341a8e41f5c2d9b8e7a",
    harness_digest: "sha256:41c8d7b2e0a1f639b5d2c8e1a4f7b0d2",
    input_checkpoint: "cp-main-golden-a1b2c3d4",
    output_checkpoint: "cp-mr-42-verified-9e8d7c6b",
    egress_hosts: [],
    exit_code: 0,
    signature_hex:
      "8f3a19d4e72b0c51a6d8f2e41b9c3a7d5e0f4b8c2a6d1e9f3b7c5a8d2e4f6a1b9c0d3e7f1a4b8c2d",
    issued_at_ms: NOW - 180_000,
  };

  const att43 = {
    attestation_id: "att-sb-issue-112-claude-8b14e0d2",
    key_id: "mabox-node-ed25519-prod-01",
    algorithm: "ed25519",
    template_digest: "sha256:9f4a82e1c7d0b341a8e41f5c2d9b8e7a",
    harness_digest: "sha256:77b2f9e1c4a3d805f1e9c2b4a7d6e3f0",
    input_checkpoint: "cp-mr-42-verified-9e8d7c6b",
    output_checkpoint: "cp-mr-43-verified-4a5b6c7d",
    egress_hosts: ["registry.npmjs.org"],
    exit_code: 0,
    signature_hex:
      "4d7e2b91c0f8a3e5d1b6c9a2f4e8d0b3c7a1f5e9d2b4c8a0f6e3d7b1c5a9f2e4d8b0c3a7f1e5d9b2",
    issued_at_ms: NOW - 95_000,
  };

  const binding42 = {
    change_id: chg42,
    commit_sha: "e7a9c12f48b0d3156a9e2b4c7f1d8e3a0b5c6d7e",
    base_template_id: "tmpl-acme-shop-main-a1b2c3d4",
    sandbox_id: "sb-issue-108-codex-7c92a4f1",
    harness_ref: "codex",
    verified_checkpoint_id: "cp-mr-42-verified-9e8d7c6b",
    preview_service_id: "pr-42-shop",
    preview_revision_id: "rev-e7a9c12f48",
    preview_url: "https://pr-42-shop.preview.mabox.local",
    attestation_sig: att42.signature_hex,
    attestation: att42,
    updated_at_ms: NOW - 180_000,
  };

  const binding43 = {
    change_id: chg43,
    commit_sha: "b4c8d19e72a3f5061c8e4d2a9b7f3c1e5d8a2b4c",
    base_template_id: "tmpl-acme-shop-main-a1b2c3d4",
    sandbox_id: "sb-issue-112-claude-8b14e0d2",
    harness_ref: "claude-code",
    verified_checkpoint_id: "cp-mr-43-verified-4a5b6c7d",
    preview_service_id: "pr-43-shop",
    preview_revision_id: "rev-b4c8d19e72",
    preview_url: "https://pr-43-shop.preview.mabox.local",
    attestation_sig: att43.signature_hex,
    attestation: att43,
    updated_at_ms: NOW - 95_000,
  };

  const binding44 = {
    change_id: chg44,
    commit_sha: "9d1e4f7a2c5b8e013d6a9c2f5b8e1a4d7c0f3b6e",
    base_template_id: "tmpl-openma-agent-runtime-main-f1e2d3c4",
    sandbox_id: "sb-issue-204-openma-9f31c6a8",
    harness_ref: "openma",
    verified_checkpoint_id: null,
    preview_service_id: null,
    preview_revision_id: null,
    preview_url: null,
    attestation_sig: null,
    attestation: null,
    updated_at_ms: NOW - 45_000,
  };

  const attempts42 = [
    {
      attempt_id: "att-108-codex-win",
      intent_id: "intent-issue-108",
      grant_id: "grant-108-codex",
      harness_ref: "codex",
      base_template_id: "tmpl-acme-shop-main-a1b2c3d4",
      sandbox_id: "sb-issue-108-codex-7c92a4f1",
      head_commit_sha: binding42.commit_sha,
      checkpoint_id: "cp-mr-42-verified-9e8d7c6b",
      preview_url: binding42.preview_url,
      verifier_exit_code: 0,
      attestation: att42,
      projected_git_ref: "refs/live/issue-108-codex",
      status: "selected" as const,
      created_at_ms: NOW - 210_000,
      duration_ms: 14_200,
      additions: 148,
      deletions: 23,
      verifier_summary: "24/24 passed · pnpm test && typecheck",
    },
    {
      attempt_id: "att-108-claude-pass",
      intent_id: "intent-issue-108",
      grant_id: "grant-108-claude",
      harness_ref: "claude-code",
      base_template_id: "tmpl-acme-shop-main-a1b2c3d4",
      sandbox_id: "sb-issue-108-claude-1a2b3c4d",
      head_commit_sha: "c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2",
      checkpoint_id: "cp-mr-42-claude-alt",
      preview_url: null,
      verifier_exit_code: 0,
      attestation: att42,
      projected_git_ref: "refs/live/issue-108-claude-code",
      status: "verified" as const,
      created_at_ms: NOW - 205_000,
      duration_ms: 18_600,
      additions: 162,
      deletions: 29,
      verifier_summary: "24/24 passed · pnpm test && typecheck",
    },
    {
      attempt_id: "att-108-gemini-fail",
      intent_id: "intent-issue-108",
      grant_id: "grant-108-gemini",
      harness_ref: "gemini",
      base_template_id: "tmpl-acme-shop-main-a1b2c3d4",
      sandbox_id: "sb-issue-108-gemini-5e6f7a8b",
      head_commit_sha: "11223344556677889900aabbccddeeff00112233",
      checkpoint_id: null,
      preview_url: null,
      verifier_exit_code: 1,
      attestation: { ...att42, exit_code: 1, attestation_id: "att-sb-issue-108-gemini" },
      projected_git_ref: "refs/live/issue-108-gemini",
      status: "failed" as const,
      created_at_ms: NOW - 200_000,
      duration_ms: 9_800,
      additions: 41,
      deletions: 12,
      verifier_summary: "FAIL src/cart/pricing.test.ts: expected 30, got '30.00'",
    },
  ];

  const traceId1 = "trc-a92c4e18-1080-5d22-b401-9f8e7d6c5b4a";
  const traceId2 = "trc-b73d5f29-1120-5e33-c512-8e7d6c5b4a3f";

  const trace1Record = {
    trace_id: traceId1,
    change_id: chg42,
    base_template_cas: "tmpl-acme-shop-main-a1b2c3d4",
    harness_ref: "codex",
    blob_cas_ref: "traces/8f4c12a9e7b30d5162f48a9c1e3b7d204f6a8c1e.ndjson.zst",
    attempts_summary_json: JSON.stringify([
      { attempt_id: "att-108-codex-win", harness: "codex", status: "selected", exit_code: 0 },
      { attempt_id: "att-108-claude-pass", harness: "claude-code", status: "verified", exit_code: 0 },
      { attempt_id: "att-108-gemini-fail", harness: "gemini", status: "failed", exit_code: 1 },
    ]),
    human_diff_cas_ref: "diffs/2a7e9b4c1d6f8035a2e4c7b9d1f3a5c8.diff.zst",
    training_opt_in: false,
    created_at_ms: NOW - 175_000,
  };

  const trace2Record = {
    trace_id: traceId2,
    change_id: chg43,
    base_template_cas: "tmpl-acme-shop-main-a1b2c3d4",
    harness_ref: "claude-code",
    blob_cas_ref: "traces/3c9e5a1b7d4f2086e1c3a5b7d9f2e4a6c8b0d1e2.ndjson.zst",
    attempts_summary_json: JSON.stringify([
      { attempt_id: "att-112-claude-win", harness: "claude-code", status: "selected", exit_code: 0 },
      { attempt_id: "att-112-openma-fail", harness: "openma", status: "failed", exit_code: 1 },
    ]),
    human_diff_cas_ref: null,
    training_opt_in: true,
    created_at_ms: NOW - 90_000,
  };

  return {
    mirrors: [
      {
        repo_id: "acme/shop",
        owner: "acme",
        repo: "shop",
        default_branch: "main",
        sync_mode: "bidirectional",
        github_repo: "github.com/acme/shop",
        current_main_sha: "a1b2c3d4e5f67890123456789abcdef012345678",
        current_main_template_id: "tmpl-acme-shop-main-a1b2c3d4",
        main_template_id: "tmpl-acme-shop-main-a1b2c3d4",
        last_main_commit: "a1b2c3d4e5f67890123456789abcdef012345678",
        last_synced_at_ms: NOW - 120_000,
        updated_at_unix_ms: NOW - 120_000,
        created_at_ms: NOW - 86_400_000 * 4,
      },
      {
        repo_id: "openma/agent-runtime",
        owner: "openma",
        repo: "agent-runtime",
        default_branch: "main",
        sync_mode: "pull_only",
        github_repo: "github.com/openma/agent-runtime",
        current_main_sha: "f1e2d3c4b5a697880123456789abcdef09876543",
        current_main_template_id: "tmpl-openma-agent-runtime-main-f1e2d3c4",
        main_template_id: "tmpl-openma-agent-runtime-main-f1e2d3c4",
        last_main_commit: "f1e2d3c4b5a697880123456789abcdef09876543",
        last_synced_at_ms: NOW - 420_000,
        updated_at_unix_ms: NOW - 420_000,
        created_at_ms: NOW - 86_400_000 * 11,
      },
    ],
    changes: [
      {
        change_id: chg42,
        repo_id: "acme/shop",
        parent_change_id: null,
        intent_id: "intent-issue-108",
        pr_number: 42,
        title: "Fix checkout rounding drift & enforce integer cents pricing",
        branch_name: "feat/checkout-pricing",
        additions: 148,
        deletions: 23,
        files_changed_count: 4,
        smoke_ms: 92,
        verify_summary: "24/24 passed",
        head_commit_sha: binding42.commit_sha,
        base_commit_sha: "a1b2c3d4e5f67890123456789abcdef012345678",
        conflict_state: "clean",
        status: "ready",
        staged_effects: [
          {
            kind: "git_patch",
            repo_id: "acme/shop",
            base_commit_sha: "a1b2c3d4e5f67890123456789abcdef012345678",
            head_commit_sha: binding42.commit_sha,
            patch_cas_ref: "patches/4e9a1c7f2d8b6031a4c8e2f5b7d9a1c3.patch",
            files_changed: [
              "src/cart/pricing.ts",
              "src/cart/tax.ts",
              "src/checkout/summary.ts",
              "src/cart/pricing.test.ts",
            ],
          },
        ],
        updated_at_ms: NOW - 180_000,
        binding: binding42,
        bindings: [binding42],
        preview_url: binding42.preview_url,
        attestation: att42,
        harness_ref: "codex",
        attempts: attempts42,
      },
      {
        change_id: chg43,
        repo_id: "acme/shop",
        parent_change_id: chg42,
        intent_id: "intent-issue-112",
        pr_number: 43,
        title: "Add L0 workerd edge canary router for checkout API",
        branch_name: "feat/checkout-edge-canary",
        additions: 86,
        deletions: 9,
        files_changed_count: 2,
        smoke_ms: 64,
        verify_summary: "18/18 passed",
        head_commit_sha: binding43.commit_sha,
        base_commit_sha: binding42.commit_sha,
        conflict_state: "clean",
        status: "queued",
        staged_effects: [
          {
            kind: "git_patch",
            repo_id: "acme/shop",
            base_commit_sha: binding42.commit_sha,
            head_commit_sha: binding43.commit_sha,
            patch_cas_ref: "patches/8b2d4f6a1c9e3075b2d4f6a8c0e2a4b6.patch",
            files_changed: ["src/checkout/canary-worker.ts", "src/checkout/canary-worker.test.ts"],
          },
        ],
        updated_at_ms: NOW - 95_000,
        binding: binding43,
        bindings: [binding43],
        preview_url: binding43.preview_url,
        attestation: att43,
        harness_ref: "claude-code",
        attempts: [],
      },
      {
        change_id: chg44,
        repo_id: "openma/agent-runtime",
        parent_change_id: null,
        intent_id: "intent-issue-204",
        pr_number: 204,
        title: "Harden scheduler lease renewal against generation wraparound",
        branch_name: "fix/lease-gen-overflow",
        additions: 52,
        deletions: 14,
        files_changed_count: 2,
        smoke_ms: null,
        verify_summary: "conflict in lease.rs",
        head_commit_sha: binding44.commit_sha,
        base_commit_sha: "f1e2d3c4b5a697880123456789abcdef09876543",
        conflict_state: "conflicted",
        status: "draft",
        staged_effects: [
          {
            kind: "git_patch",
            repo_id: "openma/agent-runtime",
            base_commit_sha: "f1e2d3c4b5a697880123456789abcdef09876543",
            head_commit_sha: binding44.commit_sha,
            patch_cas_ref: "patches/1f3e5d7c9b0a2468e1c3a5b7d9f0b2d4.patch",
            files_changed: ["crates/scheduler/src/lease.rs", "crates/scheduler/src/lease_test.rs"],
          },
        ],
        updated_at_ms: NOW - 45_000,
        binding: binding44,
        bindings: [binding44],
        preview_url: null,
        attestation: null,
        harness_ref: "openma",
        attempts: [],
      },
    ],
    changeDiffs: {
      [chg42]: [
        "diff --git a/src/cart/pricing.ts b/src/cart/pricing.ts",
        "index 94a21c0..e7a9c12 100644",
        "--- a/src/cart/pricing.ts",
        "+++ b/src/cart/pricing.ts",
        "@@ -1,18 +1,31 @@",
        " export interface CartLine {",
        "   sku: string;",
        "-  price: number;",
        "+  /** Exact integer minor units (e.g. USD cents) — never IEEE-754 float dollars. */",
        "+  unitCents: number;",
        "   qty: number;",
        "+  taxable?: boolean;",
        " }",
        " ",
        "+export function assertSafeCents(value: number, field: string): number {",
        "+  if (!Number.isSafeInteger(value) || value < 0) {",
        "+    throw new RangeError(`${field} must be a non-negative safe integer, got ${value}`);",
        "+  }",
        "+  return value;",
        "+}",
        "+",
        " export function computeTotalCents(items: CartLine[]): number {",
        "-  return Math.round(items.reduce((acc, item) => acc + item.price * item.qty, 0) * 100);",
        "+  let total = 0;",
        "+  for (const item of items) {",
        "+    const unit = assertSafeCents(item.unitCents, 'unitCents');",
        "+    const qty = Math.max(0, Math.trunc(item.qty));",
        "+    total = assertSafeCents(total + unit * qty, 'totalCents');",
        "+  }",
        "+  return total;",
        " }",
        "diff --git a/src/cart/tax.ts b/src/cart/tax.ts",
        "index 4c18e90..b20d1a4 100644",
        "--- a/src/cart/tax.ts",
        "+++ b/src/cart/tax.ts",
        "@@ -6,8 +6,13 @@ export interface TaxRule {",
        "   basisPoints: number;",
        " }",
        " ",
        "-export function computeTaxCents(subtotalDollars: number, rule: TaxRule): number {",
        "-  return Math.round(subtotalDollars * (rule.basisPoints / 10000) * 100);",
        "+/** Half-even banker's rounding over integer basis points (100 bps = 1%). */",
        "+export function computeTaxCents(subtotalCents: number, rule: TaxRule): number {",
        "+  const numerator = subtotalCents * rule.basisPoints;",
        "+  const quotient = Math.trunc(numerator / 10_000);",
        "+  const remainder = numerator % 10_000;",
        "+  if (remainder > 5_000) return quotient + 1;",
        "+  if (remainder === 5_000) return quotient % 2 === 0 ? quotient : quotient + 1;",
        "+  return quotient;",
        " }",
        "diff --git a/src/checkout/summary.ts b/src/checkout/summary.ts",
        "index 2f19a31..91d7c42 100644",
        "--- a/src/checkout/summary.ts",
        "+++ b/src/checkout/summary.ts",
        "@@ -12,7 +12,9 @@ export function buildCheckoutSummary(items: CartLine[], taxRule: TaxRule) {",
        "   const subtotalCents = computeTotalCents(items);",
        "-  const taxCents = computeTaxCents(subtotalCents / 100, taxRule);",
        "+  const taxableCents = computeTotalCents(items.filter((i) => i.taxable !== false));",
        "+  const taxCents = computeTaxCents(taxableCents, taxRule);",
        "   return {",
        "     subtotalCents,",
        "     taxCents,",
        "     grandTotalCents: subtotalCents + taxCents,",
        "   };",
        " }",
        "diff --git a/src/cart/pricing.test.ts b/src/cart/pricing.test.ts",
        "index 88c0f12..3e4a9b1 100644",
        "--- a/src/cart/pricing.test.ts",
        "+++ b/src/cart/pricing.test.ts",
        "@@ -8,5 +8,17 @@ describe('computeTotalCents', () => {",
        "   it('returns zero for empty carts', () => {",
        "     expect(computeTotalCents([])).toBe(0);",
        "   });",
        "+",
        "+  it('avoids floating-point drift on 0.1 + 0.2', () => {",
        "+    expect(",
        "+      computeTotalCents([",
        "+        { sku: 'A', unitCents: 10, qty: 1 },",
        "+        { sku: 'B', unitCents: 20, qty: 1 },",
        "+      ]),",
        "+    ).toBe(30);",
        "+  });",
        "+",
        "+  it('rejects non-integer minor units fail-closed', () => {",
        "+    expect(() => computeTotalCents([{ sku: 'X', unitCents: 12.5, qty: 1 }])).toThrow(RangeError);",
        "+  });",
        " });",
      ].join("\n"),
      [chg43]: [
        "diff --git a/src/checkout/canary-worker.ts b/src/checkout/canary-worker.ts",
        "index 0000000..b4c8d19 100644",
        "--- /dev/null",
        "+++ b/src/checkout/canary-worker.ts",
        "@@ -0,0 +1,22 @@",
        "+import { buildCheckoutSummary } from './summary';",
        "+",
        "+export interface Env {",
        "+  CANARY_WEIGHT_PCT: string;",
        "+}",
        "+",
        "+export default {",
        "+  async fetch(req: Request, env: Env): Promise<Response> {",
        "+    const url = new URL(req.url);",
        "+    if (url.pathname === '/healthz') {",
        "+      return Response.json({ ok: true, tier: 'L0-isolate', canary: Number(env.CANARY_WEIGHT_PCT) });",
        "+    }",
        "+    const payload = await req.json();",
        "+    const summary = buildCheckoutSummary(payload.items ?? [], { basisPoints: 825 });",
        "+    return Response.json(summary, {",
        "+      headers: { 'x-mabox-runtime': 'workerd-l0' },",
        "+    });",
        "+  },",
        "+};",
        "diff --git a/src/checkout/canary-worker.test.ts b/src/checkout/canary-worker.test.ts",
        "index 0000000..99a1e3c 100644",
        "--- /dev/null",
        "+++ b/src/checkout/canary-worker.test.ts",
        "@@ -0,0 +1,11 @@",
        "+import worker from './canary-worker';",
        "+",
        "+describe('checkout canary worker', () => {",
        "+  it('serves /healthz with L0 isolate metadata', async () => {",
        "+    const res = await worker.fetch(new Request('https://edge.local/healthz'), { CANARY_WEIGHT_PCT: '10' });",
        "+    expect(res.status).toBe(200);",
        "+    expect(await res.json()).toEqual({ ok: true, tier: 'L0-isolate', canary: 10 });",
        "+  });",
        "+});",
      ].join("\n"),
      [chg44]: [
        "diff --git a/crates/scheduler/src/lease.rs b/crates/scheduler/src/lease.rs",
        "index 51a9d02..9d1e4f7 100644",
        "--- a/crates/scheduler/src/lease.rs",
        "+++ b/crates/scheduler/src/lease.rs",
        "@@ -38,9 +38,15 @@ pub struct LeaseToken {",
        "     pub expires_at_ms: u64,",
        " }",
        " ",
        "-pub fn renew_lease(current_gen: u64) -> u64 {",
        "-    current_gen + 1",
        "+pub fn renew_lease(current_gen: u64) -> Result<u64, LeaseError> {",
        "+    <<<<<<< HEAD (conflict with main)",
        "+    current_gen.checked_add(1).ok_or(LeaseError::GenerationExhausted)",
        "+    =======",
        "+    Ok(current_gen.saturating_add(1))",
        "+    >>>>>>> chg-9f31c6a8",
        " }",
        "diff --git a/crates/scheduler/src/lease_test.rs b/crates/scheduler/src/lease_test.rs",
        "index 11c2d09..7a4e21b 100644",
        "--- a/crates/scheduler/src/lease_test.rs",
        "+++ b/crates/scheduler/src/lease_test.rs",
        "@@ -14,3 +14,9 @@ fn renews_monotonic_generation() {",
        "     assert_eq!(renew_lease(41).unwrap(), 42);",
        " }",
        "+",
        "+#[test]",
        "+fn rejects_u64_max_wraparound() {",
        "+    assert!(renew_lease(u64::MAX).is_err());",
        "+}",
      ].join("\n"),
    },
    trajectories: {
      [traceId1]: {
        record: trace1Record,
        trajectory: {
          schema_version: 1,
          trace_id: traceId1,
          change_id: chg42,
          intent_id: "intent-issue-108",
          tenant_id: "acme",
          env: {
            repo_commit: binding42.commit_sha,
            base_template_cas: "tmpl-acme-shop-main-a1b2c3d4",
            harness_id_version: "codex",
            isolation_class: "micro_vm",
          },
          tree: [
            {
              attempt_id: "att-108-codex-win",
              parent_step_sha: "a1b2c3d4e5f67890123456789abcdef012345678",
              harness_ref: "codex",
              turns: [
                {
                  seq: 1,
                  role: "user",
                  content: "Fix cart total rounding drift in src/cart/pricing.ts (Issue #108)",
                  timestamp_ms: NOW - 210_000,
                },
                {
                  seq: 2,
                  role: "assistant",
                  content: "Migrated computeTotalCents to integer unitCents arithmetic and added regression test.",
                  timestamp_ms: NOW - 195_000,
                },
              ],
              tool_io: [
                {
                  seq: 1,
                  tool: "harness.codex",
                  input_summary: "mabox-harness-run --harness codex --issue issue/108",
                  output_summary: "Patched src/cart/pricing.ts & src/cart/pricing.test.ts (DB=MABOX_SECRET_DATABASE_URL)",
                  exit_code: 0,
                },
                {
                  seq: 2,
                  tool: "mabox.verify",
                  input_summary: "pnpm test && pnpm typecheck",
                  output_summary: "✓ 24 tests passed in 412ms (0 egress hosts)",
                  exit_code: 0,
                },
              ],
              step_commits: ["c12a34b56d78e90f", binding42.commit_sha],
              verifier_exit_code: 0,
              verifier_passed: true,
              selected: true,
            },
            {
              attempt_id: "att-108-gemini-fail",
              parent_step_sha: "a1b2c3d4e5f67890123456789abcdef012345678",
              harness_ref: "gemini",
              turns: [
                {
                  seq: 1,
                  role: "user",
                  content: "Fix cart total rounding drift in src/cart/pricing.ts (Issue #108)",
                  timestamp_ms: NOW - 200_000,
                },
              ],
              tool_io: [
                {
                  seq: 1,
                  tool: "harness.gemini",
                  input_summary: "mabox-harness-run --harness gemini --issue issue/108",
                  output_summary: "Used Number.toFixed(2); redaction check: MABOX_SECRET_REDACTED_a1b2c3d4",
                  exit_code: 0,
                },
                {
                  seq: 2,
                  tool: "mabox.verify",
                  input_summary: "pnpm test && pnpm typecheck",
                  output_summary: "FAIL src/cart/pricing.test.ts: expected 30, received '30.00'",
                  exit_code: 1,
                },
              ],
              step_commits: ["11223344556677889900aabbccddeeff00112233"],
              verifier_exit_code: 1,
              verifier_passed: false,
              selected: false,
            },
          ],
          human_feedback: {
            review_comments: [
              "Nice fix — also guard against negative quantities via Math.max(0, item.qty) during ACP takeover.",
            ],
            takeover_acp_diff:
              "@@ -15,1 +15,1 @@\n-  return items.reduce((acc, item) => acc + item.unitCents * item.qty, 0);\n+  return items.reduce((acc, item) => acc + item.unitCents * Math.max(0, item.qty), 0);",
            final_merged_commit: null,
          },
          attestation: att42,
          training_opt_in: false,
          created_at_ms: NOW - 175_000,
        },
        git_note: {
          version: 1,
          change_id: chg42,
          template_ref: "tmpl-acme-shop-main-a1b2c3d4",
          checkpoint_ref: "cp-mr-42-verified-9e8d7c6b",
          preview_url: binding42.preview_url,
          attestation_sig: att42.signature_hex,
          trace_cas_ref: trace1Record.blob_cas_ref,
          training_opt_in: false,
          agent_trace: {
            version: "1.0",
            trace_uri: trace1Record.blob_cas_ref,
            tool: "codex",
          },
          entire: {
            session_id: traceId1,
            trace_uri: trace1Record.blob_cas_ref,
          },
        },
      },
      [traceId2]: {
        record: trace2Record,
        trajectory: {
          schema_version: 1,
          trace_id: traceId2,
          change_id: chg43,
          intent_id: "intent-issue-112",
          tenant_id: "acme",
          env: {
            repo_commit: binding43.commit_sha,
            base_template_cas: "tmpl-acme-shop-main-a1b2c3d4",
            harness_id_version: "claude-code",
            isolation_class: "micro_vm",
          },
          tree: [
            {
              attempt_id: "att-112-claude-win",
              parent_step_sha: binding42.commit_sha,
              harness_ref: "claude-code",
              turns: [
                {
                  seq: 1,
                  role: "user",
                  content: "Add L0 Isolate canary worker handler for checkout edge route",
                  timestamp_ms: NOW - 110_000,
                },
              ],
              tool_io: [
                {
                  seq: 1,
                  tool: "mabox.verify",
                  input_summary: "pnpm test && workerd smoke check",
                  output_summary: "✓ L0 workerd smoke verified in 92ms (200 OK)",
                  exit_code: 0,
                },
              ],
              step_commits: [binding43.commit_sha],
              verifier_exit_code: 0,
              verifier_passed: true,
              selected: true,
            },
          ],
          human_feedback: {
            review_comments: [],
            takeover_acp_diff: null,
            final_merged_commit: null,
          },
          attestation: att43,
          training_opt_in: true,
          created_at_ms: NOW - 90_000,
        },
        git_note: {
          version: 1,
          change_id: chg43,
          template_ref: "tmpl-acme-shop-main-a1b2c3d4",
          checkpoint_ref: "cp-mr-43-verified-4a5b6c7d",
          preview_url: binding43.preview_url,
          attestation_sig: att43.signature_hex,
          trace_cas_ref: trace2Record.blob_cas_ref,
          training_opt_in: true,
          agent_trace: {
            version: "1.0",
            trace_uri: trace2Record.blob_cas_ref,
            tool: "claude-code",
          },
          entire: {
            session_id: traceId2,
            trace_uri: trace2Record.blob_cas_ref,
          },
        },
      },
    },
    mergeQueue: {
      queues: [
        {
          repo_id: "acme/shop",
          default_branch: "main",
          main_head_oid: "a1b2c3d4e5f67890123456789abcdef012345678",
          main_ref_version: 14,
          golden_template_id: "tmpl-acme-shop-main-a1b2c3d4",
          max_speculative_depth: 4,
          queued_changes: [
            {
              change_id: chg42,
              repo_id: "acme/shop",
              parent_change_id: null,
              head_commit_sha: binding42.commit_sha,
              base_commit_sha: "a1b2c3d4e5f67890123456789abcdef012345678",
              conflict_state: "clean",
              status: "queued",
              freshness: "current",
              revision: 2,
              attestation_sig: att42.signature_hex,
            },
            {
              change_id: chg43,
              repo_id: "acme/shop",
              parent_change_id: chg42,
              head_commit_sha: binding43.commit_sha,
              base_commit_sha: binding42.commit_sha,
              conflict_state: "clean",
              status: "queued",
              freshness: "current",
              revision: 1,
              attestation_sig: att43.signature_hex,
            },
          ],
          speculative_chains: [
            {
              speculation_id: 101,
              label: "main+MR1",
              base_main_oid: "a1b2c3d4e5f67890123456789abcdef012345678",
              base_main_version: 14,
              base_template_id: "tmpl-acme-shop-main-a1b2c3d4",
              included_changes: [chg42],
              phase: "passed",
              candidate_merged_oid: "77a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d",
              failure_reason: null,
              duration_ms: 11_400,
            },
            {
              speculation_id: 102,
              label: "main+MR1+MR2",
              base_main_oid: "a1b2c3d4e5f67890123456789abcdef012345678",
              base_main_version: 14,
              base_template_id: "tmpl-acme-shop-main-a1b2c3d4",
              included_changes: [chg42, chg43],
              phase: "running",
              candidate_merged_oid: null,
              failure_reason: null,
              duration_ms: null,
            },
            {
              speculation_id: 100,
              label: "main+MR0 (evicted)",
              base_main_oid: "a1b2c3d4e5f67890123456789abcdef012345678",
              base_main_version: 14,
              base_template_id: "tmpl-acme-shop-main-a1b2c3d4",
              included_changes: ["chg-0000-flaky-cache"],
              phase: "failed",
              candidate_merged_oid: null,
              failure_reason: "cargo test pricing_overflow failed",
              duration_ms: 6_200,
            },
          ],
          evicted_changes: ["chg-0000-flaky-cache"],
        },
      ],
    },
    refsByRepo: {
      "acme/shop": {
        repo_id: "acme/shop",
        refs: [
          {
            ref_name: "refs/heads/main",
            oid: "a1b2c3d4e5f67890123456789abcdef012345678",
            version: 14,
            category: "heads",
            is_virtual: false,
          },
          {
            ref_name: `refs/changes/${chg42}/head`,
            oid: binding42.commit_sha,
            version: 2,
            category: "changes",
            is_virtual: false,
          },
          {
            ref_name: `refs/changes/${chg43}/head`,
            oid: binding43.commit_sha,
            version: 1,
            category: "changes",
            is_virtual: false,
          },
          {
            ref_name: "refs/live/issue-108-codex",
            oid: "55ab77cd99ef0123456789abcdef112233445566",
            version: 0,
            category: "live",
            is_virtual: true,
          },
          {
            ref_name: "refs/notes/mabox",
            oid: binding42.commit_sha,
            version: 6,
            category: "notes",
            is_virtual: false,
          },
        ],
      },
      "openma/agent-runtime": {
        repo_id: "openma/agent-runtime",
        refs: [
          {
            ref_name: "refs/heads/main",
            oid: "f1e2d3c4b5a697880123456789abcdef09876543",
            version: 9,
            category: "heads",
            is_virtual: false,
          },
          {
            ref_name: `refs/changes/${chg44}/head`,
            oid: binding44.commit_sha,
            version: 1,
            category: "changes",
            is_virtual: false,
          },
        ],
      },
    },
    walByRepo: {
      "acme/shop": {
        repo_id: "acme/shop",
        wal: [
          {
            seq: 13,
            repo_id: "acme/shop",
            pack_cas_ref: "git/packs/6a8c0e2b4d6f8a0c2e4a6c8e0b2d4f6a8c0e2b4d6f8a0c2e4a6c8e0b2d4f6a8c.pack",
            ref_ops_json: JSON.stringify([
              {
                ref_name: "refs/heads/main",
                old_oid: "99887766554433221100ffeeddccbbaa99887766",
                new_oid: "a1b2c3d4e5f67890123456789abcdef012345678",
                version: 14,
              },
            ]),
            created_at_ms: NOW - 300_000,
          },
          {
            seq: 14,
            repo_id: "acme/shop",
            pack_cas_ref: "git/packs/1b3d5f7a9c1e3b5d7f9a1c3e5b7d9f1a3c5e7b9d1f3a5c7e9b1d3f5a7c9e1b3d.pack",
            ref_ops_json: JSON.stringify([
              {
                ref_name: `refs/changes/${chg42}/head`,
                old_oid: null,
                new_oid: binding42.commit_sha,
                version: 2,
              },
            ]),
            created_at_ms: NOW - 180_000,
          },
        ],
        pack_cache: {
          max_bytes: 268_435_456,
          used_bytes: 18_874_368,
          cached_entries: 12,
          hits: 418,
          misses: 19,
          evictions: 2,
        },
      },
      "openma/agent-runtime": {
        repo_id: "openma/agent-runtime",
        wal: [
          {
            seq: 1,
            repo_id: "openma/agent-runtime",
            pack_cas_ref: "git/packs/9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b1a0f9e8d.pack",
            ref_ops_json: JSON.stringify([
              {
                ref_name: "refs/heads/main",
                old_oid: null,
                new_oid: "f1e2d3c4b5a697880123456789abcdef09876543",
                version: 9,
              },
            ]),
            created_at_ms: NOW - 600_000,
          },
        ],
        pack_cache: {
          max_bytes: 268_435_456,
          used_bytes: 0,
          cached_entries: 0,
          hits: 0,
          misses: 0,
          evictions: 0,
        },
      },
    },
  };
}

let demoState: DemoState = createInitialDemoState();

export function resetDemoState() {
  demoState = createInitialDemoState();
}

export const demoBackend = {
  getHealthz(): HealthzResponse {
    return {
      status: "ok",
      service: "mabox-git-server (live demo)",
      mabox_endpoint: "http://127.0.0.1:8080",
      ui_enabled: true,
    };
  },

  listMirrors(): { mirrors: MirrorView[] } {
    return { mirrors: [...demoState.mirrors] };
  },

  registerMirror(req: RegisterMirrorRequest): RegisterMirrorResponse {
    const clean = req.repo.replace(/^https?:\/\/github\.com\//, "").replace(/^github\.com\//, "").replace(/\.git$/, "");
    const [owner = "acme", repo = "app"] = clean.split("/");
    const repoId = `${owner}/${repo}`;
    const sha = `${Math.random().toString(16).slice(2).padEnd(40, "a").slice(0, 40)}`;
    const tmplId = `tmpl-${owner}-${repo}-main-${sha.slice(0, 8)}`;
    const now = Date.now();
    const mirror: MirrorView = {
      repo_id: repoId,
      owner,
      repo,
      default_branch: req.default_branch || "main",
      sync_mode: req.sync_mode,
      github_repo: `github.com/${repoId}`,
      current_main_sha: sha,
      current_main_template_id: req.bake_now ? tmplId : null,
      main_template_id: req.bake_now ? tmplId : null,
      last_main_commit: sha,
      last_synced_at_ms: now,
      updated_at_unix_ms: now,
      created_at_ms: now,
    };
    demoState.mirrors = [mirror, ...demoState.mirrors.filter((m) => m.repo_id !== repoId)];
    demoState.refsByRepo[repoId] = {
      repo_id: repoId,
      refs: [
        {
          ref_name: `refs/heads/${mirror.default_branch}`,
          oid: sha,
          version: 1,
          category: "heads",
          is_virtual: false,
        },
      ],
    };
    demoState.walByRepo[repoId] = {
      repo_id: repoId,
      wal: [],
      pack_cache: {
        max_bytes: 268_435_456,
        used_bytes: 0,
        cached_entries: 0,
        hits: 0,
        misses: 0,
        evictions: 0,
      },
    };
    return {
      mirror,
      initial_bake: req.bake_now
        ? {
            repo_id: repoId,
            commit_sha: sha,
            template: { template_id: tmplId, status: "ready" },
            incremental_from: null,
          }
        : null,
    };
  },

  bakeMirror(owner: string, repo: string): BakeMirrorResponse {
    const repoId = `${owner}/${repo}`;
    const existing = demoState.mirrors.find((m) => m.repo_id === repoId);
    const prevTmpl = existing?.main_template_id ?? null;
    const sha = `${Date.now().toString(16)}${"b".repeat(40)}`.slice(0, 40);
    const tmplId = `tmpl-${owner}-${repo}-main-${sha.slice(0, 8)}`;
    const now = Date.now();
    const updated: MirrorView = existing
      ? {
          ...existing,
          current_main_sha: sha,
          last_main_commit: sha,
          current_main_template_id: tmplId,
          main_template_id: tmplId,
          last_synced_at_ms: now,
          updated_at_unix_ms: now,
        }
      : {
          repo_id: repoId,
          owner,
          repo,
          default_branch: "main",
          sync_mode: "bidirectional",
          github_repo: `github.com/${repoId}`,
          current_main_sha: sha,
          last_main_commit: sha,
          current_main_template_id: tmplId,
          main_template_id: tmplId,
          last_synced_at_ms: now,
          updated_at_unix_ms: now,
          created_at_ms: now,
        };
    demoState.mirrors = demoState.mirrors.map((m) => (m.repo_id === repoId ? updated : m));
    return {
      mirror: updated,
      bake: {
        repo_id: repoId,
        commit_sha: sha,
        template: { template_id: tmplId, status: "ready", base_template_id: prevTmpl },
        incremental_from: prevTmpl,
      },
    };
  },

  listChanges(repoId?: string): { changes: ChangeListItem[] } {
    const items = repoId
      ? demoState.changes.filter((c) => c.repo_id === repoId)
      : demoState.changes;
    return { changes: [...items] };
  },

  getChangeDetail(changeId: string): ChangeDetail {
    const found = demoState.changes.find((c) => c.change_id === changeId);
    if (!found) {
      throw new Error(`Change ${changeId} not found`);
    }
    const trajDetail = Object.values(demoState.trajectories).find(
      (t) => t.record.change_id === found.change_id,
    );
    return {
      change: found,
      binding: found.binding ?? null,
      bindings: found.bindings ?? (found.binding ? [found.binding] : []),
      attempts: found.attempts ?? [],
      preview_url: found.preview_url ?? found.binding?.preview_url ?? null,
      attestation: found.attestation ?? found.binding?.attestation ?? null,
      patch_diff: demoState.changeDiffs[found.change_id] ?? null,
      trajectory: trajDetail?.record ?? null,
      git_note: trajDetail?.git_note ?? null,
    };
  },

  getAttachTarget(changeId: string): AttachTarget {
    const detail = this.getChangeDetail(changeId);
    const sb = detail.binding?.sandbox_id ?? `sb-${changeId.slice(0, 8)}`;
    return {
      change_id: detail.change.change_id,
      pr_number: detail.change.pr_number,
      sandbox_id: sb,
      harness: detail.binding?.harness_ref ?? "codex",
      checkpoint_id: detail.binding?.verified_checkpoint_id ?? null,
      mabox_endpoint: "http://127.0.0.1:8080",
      stdio_ws_url: `ws://127.0.0.1:8080/_mabox/agent/${sb}/stdio`,
      guest_cwd: "/workspace",
    };
  },

  deployChange(changeId: string, req: DeployChangeRequest): DeployChangeResponse {
    const detail = this.getChangeDetail(changeId);
    if (detail.change.conflict_state === "conflicted") {
      throw new Error(`change ${changeId} has unresolved conflicts (fail-closed)`);
    }
    const promoteMode = req.mode === "service" ? "service" : "isolate";
    const serviceId = req.prod ? detail.change.repo_id.split("/")[1] || "app" : `preview-${changeId.slice(0, 8)}`;
    return {
      change_id: changeId,
      promotion: {
        service_id: serviceId,
        revision_id: `rev-${Date.now().toString(36)}`,
        mode: promoteMode,
        url: `https://${req.domain || `${serviceId}.preview.mabox.local`}`,
        traffic_weight_pct: req.canary_pct ?? 100,
        artifact_cas_digest: promoteMode === "isolate" ? "cas://sha256/9a8b7c6d5e4f3a2b1c0d" : null,
        checkpoint_id: promoteMode === "service" ? detail.binding?.verified_checkpoint_id : null,
      },
      distill: promoteMode === "isolate" ? { tier: "tier2_wrangler", static_assets_only: false } : null,
    };
  },

  mergeChange(changeId: string): MergeChangeResponse {
    const found = demoState.changes.find((c) => c.change_id === changeId);
    if (!found) throw new Error(`Change ${changeId} not found`);
    if (found.conflict_state !== "clean") {
      throw new Error(`fail-closed merge gate: change ${changeId} has conflict_state != clean`);
    }
    const mergedSha = `99${Date.now().toString(16)}${"f".repeat(40)}`.slice(0, 40);
    found.status = "merged";
    found.head_commit_sha = mergedSha;
    found.updated_at_ms = Date.now();
    const q = demoState.mergeQueue.queues.find((x) => x.repo_id === found.repo_id);
    let nextVer = 15;
    if (q) {
      q.main_head_oid = mergedSha;
      q.main_ref_version += 1;
      nextVer = q.main_ref_version;
      q.queued_changes = q.queued_changes.filter((c) => c.change_id !== changeId);
    }
    return {
      change_id: changeId,
      repo_id: found.repo_id,
      status: "merged",
      merged_commit_sha: mergedSha,
      main_ref_version: nextVer,
      speculation_id: 105,
      cas_retries: 0,
      evicted_changes: [],
    };
  },

  runIssue(req: RunIssueRequest): RunIssueResponse {
    const now = Date.now();
    const mirror = demoState.mirrors.find((m) => m.repo_id === req.repo_id) ?? demoState.mirrors[0];
    const baseTemplate = mirror?.main_template_id ?? "tmpl-default-main";
    const baseSha = mirror?.last_main_commit ?? "a1b2c3d4e5f67890123456789abcdef012345678";
    const intentId = `intent-${now.toString(36)}`;
    const changeId = `chg-${now.toString(36)}-${req.issue_id.replace(/[^a-z0-9]/gi, "")}`;

    const attempts = req.harnesses.map((harness, idx) => {
      const passed = harness !== "gemini" || req.harnesses.length === 1;
      const isWinner = idx === 0 && passed;
      const sha = `${(now + idx).toString(16)}${"c".repeat(40)}`.slice(0, 40);
      const sbId = `sb-${req.issue_id.replace(/[^a-z0-9]/gi, "-")}-${harness}-${idx}`;
      return {
        attempt_id: `att-${now.toString(36)}-${harness}`,
        intent_id: intentId,
        grant_id: `grant-${now.toString(36)}-${harness}`,
        harness_ref: harness,
        base_template_id: baseTemplate,
        sandbox_id: sbId,
        head_commit_sha: sha,
        checkpoint_id: passed ? `cp-${sbId}-verified` : null,
        preview_url: isWinner ? `https://mr-${changeId.slice(0, 8)}.preview.mabox.local` : null,
        verifier_exit_code: passed ? 0 : 1,
        attestation: {
          attestation_id: `att-${sbId}`,
          key_id: "mabox-node-ed25519-prod-01",
          algorithm: "ed25519",
          template_digest: "sha256:9f4a82e1c7d0b341a8e41f5c2d9b8e7a",
          harness_digest: `sha256:${harness.padEnd(16, "0")}`,
          output_checkpoint: passed ? `cp-${sbId}-verified` : null,
          egress_hosts: [],
          exit_code: passed ? 0 : 1,
          signature_hex: "a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b7c",
          issued_at_ms: now,
        },
        projected_git_ref: `refs/live/${req.issue_id.replace(/[^a-z0-9]/gi, "-")}-${harness}`,
        status: isWinner ? ("selected" as const) : passed ? ("verified" as const) : ("failed" as const),
        created_at_ms: now + idx * 100,
        duration_ms: 9_400 + idx * 3_100,
        additions: passed ? 64 + idx * 12 : 28,
        deletions: passed ? 11 + idx * 3 : 6,
        verifier_summary: passed
          ? "12/12 passed · pnpm test && typecheck"
          : `FAIL src/solution.test.ts: assertion failed (${harness})`,
      };
    });

    const winner = attempts.find((a) => a.status === "selected") ?? attempts[0];
    const binding = {
      change_id: changeId,
      commit_sha: winner.head_commit_sha,
      base_template_id: baseTemplate,
      sandbox_id: winner.sandbox_id,
      harness_ref: winner.harness_ref,
      verified_checkpoint_id: winner.checkpoint_id,
      preview_service_id: `mr-${changeId.slice(0, 8)}`,
      preview_revision_id: `rev-${winner.head_commit_sha.slice(0, 8)}`,
      preview_url: `https://mr-${changeId.slice(0, 8)}.preview.mabox.local`,
      attestation_sig: winner.attestation?.signature_hex ?? null,
      attestation: winner.attestation ?? null,
      updated_at_ms: now,
    };

    const change: ChangeListItem = {
      change_id: changeId,
      repo_id: req.repo_id,
      parent_change_id: null,
      intent_id: intentId,
      pr_number: req.pr_number ?? null,
      title: req.prompt?.trim() || `Resolve ${req.issue_id}`,
      branch_name: `fix/${req.issue_id.replace(/[^a-z0-9]/gi, "-")}`,
      additions: winner.additions ?? 64,
      deletions: winner.deletions ?? 11,
      files_changed_count: 1,
      smoke_ms: 88,
      verify_summary: winner.verifier_summary ?? "12/12 passed",
      head_commit_sha: winner.head_commit_sha,
      base_commit_sha: baseSha,
      conflict_state: "clean",
      status: winner.verifier_exit_code === 0 ? "ready" : "draft",
      staged_effects: [
        {
          kind: "git_patch",
          repo_id: req.repo_id,
          base_commit_sha: baseSha,
          head_commit_sha: winner.head_commit_sha,
          patch_cas_ref: `patches/${changeId}.patch`,
          files_changed: ["src/solution.ts"],
        },
      ],
      updated_at_ms: now,
      binding,
      bindings: [binding],
      preview_url: binding.preview_url,
      attestation: binding.attestation,
      harness_ref: winner.harness_ref,
      attempts,
    };
    demoState.changes = [change, ...demoState.changes];
    demoState.changeDiffs[changeId] =
      `diff --git a/src/solution.ts b/src/solution.ts\n--- a/src/solution.ts\n+++ b/src/solution.ts\n@@ -1,2 +1,4 @@\n+// Resolved ${req.issue_id} via ${winner.harness_ref}\n+export const resolved = true;`;

    const traceId = `trc-${now.toString(36)}`;
    const trajRec = {
      trace_id: traceId,
      change_id: changeId,
      base_template_cas: baseTemplate,
      harness_ref: winner.harness_ref,
      blob_cas_ref: `traces/${traceId}.ndjson.zst`,
      attempts_summary_json: JSON.stringify(
        attempts.map((a) => ({
          attempt_id: a.attempt_id,
          harness: a.harness_ref,
          status: a.status,
          exit_code: a.verifier_exit_code,
        })),
      ),
      human_diff_cas_ref: null,
      training_opt_in: false,
      created_at_ms: now,
    };
    const gitNote = {
      version: 1,
      change_id: changeId,
      template_ref: baseTemplate,
      checkpoint_ref: winner.checkpoint_id,
      preview_url: binding.preview_url,
      attestation_sig: binding.attestation_sig,
      trace_cas_ref: trajRec.blob_cas_ref,
      training_opt_in: false,
      agent_trace: { version: "1.0", trace_uri: trajRec.blob_cas_ref, tool: winner.harness_ref },
      entire: { session_id: traceId, trace_uri: trajRec.blob_cas_ref },
    };

    demoState.trajectories[traceId] = {
      record: trajRec,
      trajectory: {
        schema_version: 1,
        trace_id: traceId,
        change_id: changeId,
        intent_id: intentId,
        tenant_id: "acme",
        env: {
          repo_commit: winner.head_commit_sha,
          base_template_cas: baseTemplate,
          harness_id_version: winner.harness_ref,
          isolation_class: "micro_vm",
        },
        tree: attempts.map((a) => ({
          attempt_id: a.attempt_id,
          parent_step_sha: baseSha,
          harness_ref: a.harness_ref,
          turns: [
            {
              seq: 1,
              role: "user",
              content: req.prompt || `Solve ${req.issue_id}`,
              timestamp_ms: now,
            },
          ],
          tool_io: [
            {
              seq: 1,
              tool: `harness.${a.harness_ref}`,
              input_summary: `mabox-harness-run --harness ${a.harness_ref} --issue ${req.issue_id}`,
              output_summary: a.verifier_exit_code === 0 ? "All verifier checks passed" : "Verifier exited 1",
              exit_code: a.verifier_exit_code,
            },
          ],
          step_commits: [a.head_commit_sha],
          verifier_exit_code: a.verifier_exit_code,
          verifier_passed: a.verifier_exit_code === 0,
          selected: a.status === "selected",
        })),
        human_feedback: {},
        attestation: winner.attestation,
        training_opt_in: false,
        created_at_ms: now,
      },
      git_note: gitNote,
    };

    return {
      intent: {
        intent_id: intentId,
        repo_id: req.repo_id,
        external_ref: req.issue_id,
        title: `Issue ${req.issue_id}`,
        description: req.prompt || "",
        verifiers: req.verify ? ["pnpm test && pnpm typecheck"] : [],
        owner: req.owner || "human",
        budget_max_attempts: req.harnesses.length,
        created_at_ms: now,
      },
      base_template_id: baseTemplate,
      attempts,
      selected_attempt_id: winner.attempt_id,
      change,
      binding,
      trajectory: trajRec,
      git_note: gitNote,
    };
  },

  getMergeQueue(): MergeQueueSnapshot {
    return { queues: demoState.mergeQueue.queues.map((q) => ({ ...q })) };
  },

  listTrajectories(): { trajectories: TrajectorySummary[] } {
    const list: TrajectorySummary[] = Object.values(demoState.trajectories)
      .map((detail) => {
        const change = demoState.changes.find((c) => c.change_id === detail.record.change_id);
        const passed = detail.trajectory.tree.filter((n) => n.verifier_passed).length;
        const selected = detail.trajectory.tree.find((n) => n.selected)?.harness_ref ?? detail.record.harness_ref;
        return {
          ...detail.record,
          repo_id: change?.repo_id ?? "acme/shop",
          title:
            change?.title ??
            detail.trajectory.tree[0]?.turns[0]?.content ??
            `Trajectory ${detail.record.trace_id.slice(0, 12)}`,
          attempts_count: detail.trajectory.tree.length,
          passed_count: passed,
          selected_harness: selected,
          has_human_feedback:
            Boolean(detail.record.human_diff_cas_ref) ||
            Boolean(detail.trajectory.human_feedback.review_comments?.length),
        };
      })
      .sort((a, b) => b.created_at_ms - a.created_at_ms);
    return { trajectories: list };
  },

  getTrajectoryDetail(traceId: string): TrajectoryDetail {
    const found = demoState.trajectories[traceId];
    if (!found) throw new Error(`Trajectory ${traceId} not found`);
    return found;
  },

  exportDatasets(req: DatasetExportRequest): DatasetExportResponse {
    const all = Object.values(demoState.trajectories);
    const optedIn = all.filter(
      (t) => t.record.training_opt_in && t.trajectory.tenant_id === req.tenant_id,
    );
    const skippedOptOut = all.filter((t) => !t.record.training_opt_in).length;
    const skippedOtherTenant = all.filter(
      (t) => t.record.training_opt_in && t.trajectory.tenant_id !== req.tenant_id,
    ).length;

    const recordCounts: Record<string, number> = {};
    const datasetsJsonl: Record<string, string> = {};
    for (const fmt of req.formats) {
      const lines = optedIn.map((t) =>
        JSON.stringify({
          format: fmt,
          trace_id: t.record.trace_id,
          change_id: t.record.change_id,
          tenant_id: req.tenant_id,
          base_template_cas: t.record.base_template_cas,
          secret_audit: "passed_zero_raw_secrets",
        }),
      );
      recordCounts[fmt] = lines.length;
      datasetsJsonl[fmt] = lines.join("\n");
    }

    return {
      tenant_id: req.tenant_id,
      total_scanned: all.length,
      exported_trajectories: optedIn.length,
      skipped_opt_out: skippedOptOut,
      skipped_other_tenant: skippedOtherTenant,
      record_counts: recordCounts,
      datasets_jsonl: datasetsJsonl,
      out_path: req.out_path ?? null,
    };
  },

  getRepoRefs(owner: string, repo: string): RepoRefsResponse {
    const repoId = `${owner}/${repo}`;
    return (
      demoState.refsByRepo[repoId] ?? {
        repo_id: repoId,
        refs: [],
      }
    );
  },

  getRepoWal(owner: string, repo: string): RepoWalResponse {
    const repoId = `${owner}/${repo}`;
    return (
      demoState.walByRepo[repoId] ?? {
        repo_id: repoId,
        wal: [],
        pack_cache: {
          max_bytes: 268_435_456,
          used_bytes: 0,
          cached_entries: 0,
          hits: 0,
          misses: 0,
          evictions: 0,
        },
      }
    );
  },
};
