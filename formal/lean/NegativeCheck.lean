import MaboxProofs.Auth

/-!
  # NegativeCheck — Anti-Vacuity Proof Verification Gate

  This file MUST FAIL to type-check under Lean 4. It deliberately claims a
  FALSE theorem (that a cross-tenant request can be allowed under `Auth.lean`).
  `scripts/verify-lean.sh` executes `lean` on this file and fails CI if it ever
  accidentally succeeds (guarding against vacuous specs or broken verifier flags).
-/

open MaboxProofs.Auth

theorem intentionally_false_cross_tenant_bypass :
    evaluateAuthorization
      { authenticated := true, role := .tenant, boundTenant := some "tenant-a" }
      .read
      (some "tenant-b")
    = .allow (some "tenant-b") := by
  rfl
