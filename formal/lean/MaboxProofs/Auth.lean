/-!
  # MaboxProofs.Auth — Unbounded RBAC & Multi-Tenant Non-Interference Proofs

  Isomorphic 1:1 executable specification of `mabox_core::fsm::policy::evaluate_authorization`
  (`INV-SEC1`, `INV-SEC2`). All theorems hold for unbounded tenant strings, roles, and actions.
-/

namespace MaboxProofs.Auth

inductive PolicyRole where
  | admin
  | tenant
  | builder
  | readOnly
  deriving DecidableEq, Repr

inductive PolicyAction where
  | read
  | buildTemplate
  | mutateSandbox
  | clusterAdmin
  deriving DecidableEq, Repr

structure PolicyPrincipal where
  authenticated : Bool
  role : PolicyRole
  boundTenant : Option String
  deriving DecidableEq, Repr

inductive AuthDenyReason where
  | unauthenticated
  | missingBoundTenant
  | crossTenantForbidden
  | insufficientRole
  deriving DecidableEq, Repr

inductive AuthDecision where
  | allow (effectiveTenant : Option String)
  | deny (reason : AuthDenyReason)
  deriving DecidableEq, Repr

def normalizeOpt (s : Option String) : Option String :=
  match s with
  | none => none
  | some raw =>
    let trimmed := raw.trim
    if trimmed.isEmpty then none else some trimmed

def rolePermitsAction (role : PolicyRole) (action : PolicyAction) : Bool :=
  match role, action with
  | .admin, _ => true
  | _, .read => true
  | .tenant, .mutateSandbox => true
  | .tenant, .buildTemplate => true
  | .builder, .buildTemplate => true
  | _, _ => false

def evaluateAuthorization
    (principal : PolicyPrincipal)
    (action : PolicyAction)
    (requestedTenant : Option String) : AuthDecision :=
  if !principal.authenticated then
    .deny .unauthenticated
  else
    let bound := normalizeOpt principal.boundTenant
    if principal.role != .admin && bound.isNone then
      .deny .missingBoundTenant
    else if !rolePermitsAction principal.role action then
      .deny .insufficientRole
    else
      let req := normalizeOpt requestedTenant
      match bound with
      | some boundT =>
        match req with
        | some reqT =>
          if reqT != boundT then
            .deny .crossTenantForbidden
          else
            .allow (some boundT)
        | none => .allow (some boundT)
      | none => .allow req

/-- INV-SEC1a: Unauthenticated callers are always denied on every action and tenant. -/
theorem unauthenticated_always_denied
    (p : PolicyPrincipal) (a : PolicyAction) (req : Option String)
    (h : p.authenticated = false) :
    evaluateAuthorization p a req = .deny .unauthenticated := by
  simp [evaluateAuthorization, h]

/-- INV-SEC1b: Non-admin principals without a non-empty bound tenant always fail closed. -/
theorem non_admin_without_tenant_denied
    (p : PolicyPrincipal) (a : PolicyAction) (req : Option String)
    (hAuth : p.authenticated = true)
    (hRole : p.role ≠ .admin)
    (hBound : normalizeOpt p.boundTenant = none) :
    evaluateAuthorization p a req = .deny .missingBoundTenant := by
  have hRoleB : (p.role != PolicyRole.admin) = true := by
    cases hr : p.role <;> simp_all
  simp [evaluateAuthorization, hAuth, hRoleB, hBound]

/-- INV-SEC1c (Goguen-Meseguer Non-Interference): For ANY two distinct non-empty
    tenants `t1 ≠ t2`, a principal bound to `t1` can NEVER be authorized on `t2`. -/
theorem tenant_non_interference
    (p : PolicyPrincipal) (a : PolicyAction) (t1 t2 : String)
    (hBound : normalizeOpt p.boundTenant = some t1)
    (hReq : normalizeOpt (some t2) = some t2)
    (hNeq : t2 ≠ t1) :
    ∀ eff, evaluateAuthorization p a (some t2) ≠ .allow eff := by
  intro eff
  unfold evaluateAuthorization
  cases hAuth : p.authenticated
  · simp
  · simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hBound, Option.isNone_some,
      Bool.and_false]
    cases hPerm : rolePermitsAction p.role a
    · simp
    · simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hReq]
      have hNeqB : (t2 != t1) = true := bne_iff_ne.mpr hNeq
      simp [hNeqB]

/-- INV-SEC1d: Whenever a bound principal IS authorized, the effective tenant
    returned is always identical to their bound tenant (never escalated). -/
theorem bound_principal_effective_tenant_pinned
    (p : PolicyPrincipal) (a : PolicyAction) (req : Option String) (t1 : String)
    (eff : Option String)
    (hBound : normalizeOpt p.boundTenant = some t1)
    (hAllow : evaluateAuthorization p a req = .allow eff) :
    eff = some t1 := by
  unfold evaluateAuthorization at hAllow
  cases hAuth : p.authenticated
  · simp [hAuth] at hAllow
  · simp only [hAuth, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hBound,
      Option.isNone_some, Bool.and_false] at hAllow
    cases hPerm : rolePermitsAction p.role a
    · simp [hPerm] at hAllow
    · simp only [hPerm, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hAllow
      cases hReq : normalizeOpt req with
      | none =>
        simp [hReq] at hAllow
        exact hAllow.symm
      | some reqT =>
        simp only [hReq] at hAllow
        by_cases hEq : (reqT != t1) = true
        · simp [hEq] at hAllow
        · simp [hEq] at hAllow
          exact hAllow.symm

/-- INV-SEC2a: ReadOnly principals can never mutate sandboxes, build templates,
    or perform cluster administration. -/
theorem readonly_never_mutates
    (p : PolicyPrincipal) (a : PolicyAction) (req : Option String)
    (hRole : p.role = .readOnly) (hNotRead : a ≠ .read) :
    ∀ eff, evaluateAuthorization p a req ≠ .allow eff := by
  intro eff
  have hPerm : rolePermitsAction p.role a = false := by
    rw [hRole]
    cases a <;> simp_all [rolePermitsAction]
  unfold evaluateAuthorization
  cases hAuth : p.authenticated
  · simp
  · simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    by_cases hMissing : (p.role != PolicyRole.admin && (normalizeOpt p.boundTenant).isNone) = true
    · simp [hMissing]
    · simp [hMissing, hPerm]

/-- INV-SEC2b: Builder principals can never mutate sandboxes or perform cluster admin. -/
theorem builder_cannot_mutate_sandbox_or_admin
    (p : PolicyPrincipal) (a : PolicyAction) (req : Option String)
    (hRole : p.role = .builder)
    (hAct : a = .mutateSandbox ∨ a = .clusterAdmin) :
    ∀ eff, evaluateAuthorization p a req ≠ .allow eff := by
  intro eff
  have hPerm : rolePermitsAction p.role a = false := by
    rw [hRole]
    rcases hAct with rfl | rfl <;> rfl
  unfold evaluateAuthorization
  cases hAuth : p.authenticated
  · simp
  · simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    by_cases hMissing : (p.role != PolicyRole.admin && (normalizeOpt p.boundTenant).isNone) = true
    · simp [hMissing]
    · simp [hMissing, hPerm]

/-- INV-SEC2c (Scope Attenuation Monotonicity): Adding a tenant restriction to a
    principal can never authorize a request that an unbound admin would deny. -/
theorem scope_attenuation_monotonic
    (p : PolicyPrincipal) (a : PolicyAction) (req : Option String) (eff : Option String)
    (hAllow : evaluateAuthorization p a req = .allow eff) :
    ∃ effAdmin, evaluateAuthorization { authenticated := p.authenticated, role := .admin, boundTenant := none } a req = .allow effAdmin := by
  cases hAuth : p.authenticated
  · simp [evaluateAuthorization, hAuth] at hAllow
  · exact ⟨normalizeOpt req, by simp [evaluateAuthorization, hAuth, rolePermitsAction, normalizeOpt]⟩

end MaboxProofs.Auth
