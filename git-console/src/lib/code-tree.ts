export interface RepoCodeFile {
  path: string;
  language: "ts" | "rust" | "json" | "toml" | "md";
  sizeBytes: number;
  content: string;
  modifiedInLive?: boolean;
}

const ACME_SHOP_MAIN: RepoCodeFile[] = [
  {
    path: "src/cart/pricing.ts",
    language: "ts",
    sizeBytes: 642,
    content: `export interface CartLine {
  sku: string;
  unitCents: number;
  qty: number;
  taxable?: boolean;
}

export function assertSafeCents(value: number, field: string): number {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new RangeError(\`\${field} must be a non-negative safe integer, got \${value}\`);
  }
  return value;
}

export function computeTotalCents(items: CartLine[]): number {
  let total = 0;
  for (const item of items) {
    const unit = assertSafeCents(item.unitCents, "unitCents");
    const qty = Math.max(0, Math.trunc(item.qty));
    total = assertSafeCents(total + unit * qty, "totalCents");
  }
  return total;
}`,
  },
  {
    path: "src/cart/tax.ts",
    language: "ts",
    sizeBytes: 428,
    content: `export interface TaxRule {
  jurisdiction: string;
  basisPoints: number;
}

/** Half-even banker's rounding over integer basis points (100 bps = 1%). */
export function computeTaxCents(subtotalCents: number, rule: TaxRule): number {
  const numerator = subtotalCents * rule.basisPoints;
  const quotient = Math.trunc(numerator / 10_000);
  const remainder = numerator % 10_000;
  if (remainder > 5_000) return quotient + 1;
  if (remainder === 5_000) return quotient % 2 === 0 ? quotient : quotient + 1;
  return quotient;
}`,
  },
  {
    path: "src/checkout/canary-worker.ts",
    language: "ts",
    sizeBytes: 512,
    content: `import { buildCheckoutSummary } from "./summary";

export interface Env {
  CANARY_WEIGHT_PCT: string;
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    if (url.pathname === "/healthz") {
      return Response.json({
        ok: true,
        tier: "L0-isolate",
        canary: Number(env.CANARY_WEIGHT_PCT),
      });
    }
    const payload = await req.json();
    const summary = buildCheckoutSummary(payload.items ?? [], {
      jurisdiction: "US-CA",
      basisPoints: 825,
    });
    return Response.json(summary, {
      headers: { "x-mabox-runtime": "workerd-l0" },
    });
  },
};`,
  },
  {
    path: "src/checkout/summary.ts",
    language: "ts",
    sizeBytes: 384,
    content: `import { computeTotalCents, type CartLine } from "../cart/pricing";
import { computeTaxCents, type TaxRule } from "../cart/tax";

export function buildCheckoutSummary(items: CartLine[], taxRule: TaxRule) {
  const subtotalCents = computeTotalCents(items);
  const taxableCents = computeTotalCents(items.filter((i) => i.taxable !== false));
  const taxCents = computeTaxCents(taxableCents, taxRule);
  return {
    subtotalCents,
    taxCents,
    grandTotalCents: subtotalCents + taxCents,
  };
}`,
  },
  {
    path: "package.json",
    language: "json",
    sizeBytes: 318,
    content: `{
  "name": "@acme/shop",
  "private": true,
  "type": "module",
  "scripts": {
    "test": "vitest run",
    "typecheck": "tsc --noEmit",
    "smoke:l0": "workerd test ./wrangler.toml"
  }
}`,
  },
];

const OPENMA_RUNTIME_MAIN: RepoCodeFile[] = [
  {
    path: "crates/scheduler/src/lease.rs",
    language: "rust",
    sizeBytes: 615,
    content: `#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseToken {
    pub sandbox_id: String,
    pub generation: u64,
    pub expires_at_ms: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum LeaseError {
    #[error("lease generation exhausted (u64::MAX)")]
    GenerationExhausted,
}

pub fn renew_lease(current_gen: u64) -> Result<u64, LeaseError> {
    current_gen
        .checked_add(1)
        .ok_or(LeaseError::GenerationExhausted)
}`,
  },
  {
    path: "crates/scheduler/src/lease_test.rs",
    language: "rust",
    sizeBytes: 294,
    content: `use super::lease::{renew_lease, LeaseError};

#[test]
fn renews_monotonic_generation() {
    assert_eq!(renew_lease(41).unwrap(), 42);
}

#[test]
fn rejects_u64_max_wraparound() {
    assert!(matches!(renew_lease(u64::MAX), Err(LeaseError::GenerationExhausted)));
}`,
  },
  {
    path: "Cargo.toml",
    language: "toml",
    sizeBytes: 268,
    content: `[workspace]
resolver = "2"
members = [
    "crates/scheduler",
    "crates/harness-runner",
]

[workspace.lints.rust]
unsafe_code = "forbid"`,
  },
];

export function getRepoCodeTree(repoId: string, refName: string): RepoCodeFile[] {
  const isLive = refName.startsWith("refs/live/");
  if (repoId === "openma/agent-runtime") {
    return OPENMA_RUNTIME_MAIN.map((f, idx) => ({
      ...f,
      modifiedInLive: isLive && idx === 0,
    }));
  }
  if (repoId === "acme/shop") {
    return ACME_SHOP_MAIN.map((f) => {
      if (isLive && f.path === "src/cart/pricing.ts") {
        return {
          ...f,
          modifiedInLive: true,
          content: `// Projected live from dormant sandbox (0-VM refs/live/*)\n${f.content}`,
        };
      }
      return f;
    });
  }
  return [
    {
      path: "README.md",
      language: "md",
      sizeBytes: 180,
      content: `# ${repoId}\n\nMirrored living repository on \`${refName}\`.\nIncremental main Golden Snapshot ready for sub-50ms CoW forks.`,
    },
  ];
}
