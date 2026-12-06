/-!
  # MaboxProofs.Isolation — Unbounded Isolation Tier Non-Downgrade Proofs

  Isomorphic 1:1 executable specification of `mabox_core::fsm::policy::evaluate_isolation_match`
  (`INV-SEC3`). Proven over arbitrary unbounded capability lists and candidate node class lists.
-/

namespace MaboxProofs.Isolation

inductive IsolationClass where
  | isolate
  | container
  | userKernel
  | microVm
  | dedicatedVm
  deriving DecidableEq, Repr

def IsolationClass.rank : IsolationClass → Nat
  | .isolate     => 10
  | .container   => 20
  | .userKernel  => 30
  | .microVm     => 40
  | .dedicatedVm => 50

theorem IsolationClass.rank_inj {a b : IsolationClass} (h : a.rank = b.rank) : a = b := by
  cases a <;> cases b <;> simp_all [IsolationClass.rank]

inductive UpgradePolicy where
  | autoUpgrade
  | pinExact
  deriving DecidableEq, Repr

def candidateAllowed
    (minClass : IsolationClass)
    (maxClass : Option IsolationClass)
    (policy : UpgradePolicy)
    (candidate : IsolationClass) : Bool :=
  match policy with
  | .pinExact => candidate == minClass
  | .autoUpgrade =>
    decide (minClass.rank ≤ candidate.rank) &&
    (match maxClass with | none => true | some mx => decide (candidate.rank ≤ mx.rank)) &&
    !(minClass == .isolate && candidate == .container)

def pickLowestAllowed
    (minClass : IsolationClass)
    (maxClass : Option IsolationClass)
    (policy : UpgradePolicy)
    (candidates : List IsolationClass)
    (acc : Option IsolationClass) : Option IsolationClass :=
  match candidates with
  | [] => acc
  | c :: cs =>
    let acc' :=
      if candidateAllowed minClass maxClass policy c then
        match acc with
        | none => some c
        | some cur => if c.rank < cur.rank then some c else some cur
      else
        acc
    pickLowestAllowed minClass maxClass policy cs acc'

def hasAllCaps (required : List Nat) (offered : List Nat) : Bool :=
  required.all (fun r => offered.contains r)

def boundsValid
    (minClass : IsolationClass)
    (maxClass : Option IsolationClass)
    (policy : UpgradePolicy) : Bool :=
  match maxClass with
  | none => true
  | some mx =>
    if mx.rank < minClass.rank then false
    else if policy == .pinExact && mx != minClass then false
    else true

def evaluateIsolationMatch
    (minClass : IsolationClass)
    (maxClass : Option IsolationClass)
    (policy : UpgradePolicy)
    (requiredCaps : List Nat)
    (nodeClasses : List IsolationClass)
    (nodeCaps : List Nat) : Option IsolationClass :=
  if !boundsValid minClass maxClass policy then
    none
  else if !hasAllCaps requiredCaps nodeCaps then
    none
  else
    pickLowestAllowed minClass maxClass policy nodeClasses none

private theorem pickLowestAllowed_satisfies
    (minClass : IsolationClass)
    (maxClass : Option IsolationClass)
    (policy : UpgradePolicy)
    (P : IsolationClass → Prop)
    (hAllowed : ∀ c, candidateAllowed minClass maxClass policy c = true → P c) :
    ∀ (cs : List IsolationClass) (acc : Option IsolationClass),
      (∀ a, acc = some a → P a) →
      ∀ m, pickLowestAllowed minClass maxClass policy cs acc = some m → P m := by
  intro cs
  induction cs with
  | nil =>
    intro acc hAcc m hEq
    exact hAcc m hEq
  | cons c rest ih =>
    intro acc hAcc m hEq
    simp only [pickLowestAllowed] at hEq
    apply ih _ _ m hEq
    intro a hA
    by_cases hC : candidateAllowed minClass maxClass policy c = true
    · simp only [hC, ↓reduceIte] at hA
      cases acc with
      | none =>
        simp at hA
        subst hA
        exact hAllowed c hC
      | some cur =>
        simp only at hA
        split at hA
        · injection hA with hEqC
          subst hEqC
          exact hAllowed c hC
        · injection hA with hEqCur
          subst hEqCur
          exact hAcc cur rfl
    · simp only [hC, Bool.false_eq_true, ↓reduceIte] at hA
      exact hAcc a hA

/-- INV-SEC3a: For arbitrary unbounded candidate and capability lists,
    `evaluateIsolationMatch` NEVER downgrades below `minClass`. -/
theorem isolation_match_never_downgrades
    (minClass : IsolationClass) (maxClass : Option IsolationClass)
    (policy : UpgradePolicy) (reqCaps : List Nat)
    (nodeClasses : List IsolationClass) (nodeCaps : List Nat)
    (matched : IsolationClass)
    (h : evaluateIsolationMatch minClass maxClass policy reqCaps nodeClasses nodeCaps = some matched) :
    minClass.rank ≤ matched.rank := by
  unfold evaluateIsolationMatch at h
  split at h
  · contradiction
  · split at h
    · contradiction
    · apply pickLowestAllowed_satisfies minClass maxClass policy (fun x => minClass.rank ≤ x.rank) _ nodeClasses none _ matched h
      · intro c hC
        cases policy <;> simp [candidateAllowed] at hC
        · exact hC.1.1
        · subst hC; exact Nat.le_refl _
      · intro _ hNone; contradiction

/-- INV-SEC3b: When `maxClass` is specified, matched class never exceeds `maxClass`. -/
theorem isolation_match_respects_max
    (minClass mx : IsolationClass) (policy : UpgradePolicy)
    (reqCaps : List Nat) (nodeClasses : List IsolationClass) (nodeCaps : List Nat)
    (matched : IsolationClass)
    (h : evaluateIsolationMatch minClass (some mx) policy reqCaps nodeClasses nodeCaps = some matched) :
    matched.rank ≤ mx.rank := by
  unfold evaluateIsolationMatch at h
  split at h
  · contradiction
  · rename_i hBoundsNotFalse
    split at h
    · contradiction
    · apply pickLowestAllowed_satisfies minClass (some mx) policy (fun x => x.rank ≤ mx.rank) _ nodeClasses none _ matched h
      · intro c hC
        cases policy with
        | autoUpgrade =>
          simp [candidateAllowed] at hC
          exact hC.1.2
        | pinExact =>
          simp [candidateAllowed] at hC
          subst hC
          have hBV : boundsValid c (some mx) .pinExact = true := by
            cases hb : boundsValid c (some mx) .pinExact
            · simp [hb] at hBoundsNotFalse
            · rfl
          unfold boundsValid at hBV
          by_cases hLt : mx.rank < c.rank
          · simp [hLt] at hBV
          · exact Nat.le_of_not_lt hLt
      · intro _ hNone; contradiction

/-- INV-SEC3c: An `Isolate` workload NEVER auto-upgrades onto shared-kernel `Container`. -/
theorem isolate_never_upgrades_to_container
    (maxClass : Option IsolationClass) (policy : UpgradePolicy)
    (reqCaps : List Nat) (nodeClasses : List IsolationClass) (nodeCaps : List Nat) :
    evaluateIsolationMatch .isolate maxClass policy reqCaps nodeClasses nodeCaps ≠ some .container := by
  intro h
  unfold evaluateIsolationMatch at h
  split at h
  · contradiction
  · split at h
    · contradiction
    · have hNe : IsolationClass.container ≠ IsolationClass.container := by
        apply pickLowestAllowed_satisfies .isolate maxClass policy (fun x => x ≠ .container) _ nodeClasses none _ .container h
        · intro c hC hEq
          subst hEq
          cases policy <;> simp [candidateAllowed] at hC
        · intro _ hNone; contradiction
      exact hNe rfl

/-- INV-SEC3d: Under `pinExact`, only `minClass` itself can ever match. -/
theorem pin_exact_matches_only_min
    (minClass : IsolationClass) (maxClass : Option IsolationClass)
    (reqCaps : List Nat) (nodeClasses : List IsolationClass) (nodeCaps : List Nat)
    (matched : IsolationClass)
    (h : evaluateIsolationMatch minClass maxClass .pinExact reqCaps nodeClasses nodeCaps = some matched) :
    matched = minClass := by
  unfold evaluateIsolationMatch at h
  split at h
  · contradiction
  · split at h
    · contradiction
    · apply pickLowestAllowed_satisfies minClass maxClass .pinExact (fun x => x = minClass) _ nodeClasses none _ matched h
      · intro c hC
        simp [candidateAllowed] at hC
        exact hC
      · intro _ hNone; contradiction

/-- INV-SEC3e: Missing any single required capability forces fail-closed `none`. -/
theorem missing_capability_fails_closed
    (minClass : IsolationClass) (maxClass : Option IsolationClass)
    (policy : UpgradePolicy) (reqCaps : List Nat)
    (nodeClasses : List IsolationClass) (nodeCaps : List Nat)
    (hMissing : hasAllCaps reqCaps nodeCaps = false) :
    evaluateIsolationMatch minClass maxClass policy reqCaps nodeClasses nodeCaps = none := by
  unfold evaluateIsolationMatch
  split
  · rfl
  · simp [hMissing]

end MaboxProofs.Isolation
