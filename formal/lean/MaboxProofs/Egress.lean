/-!
  # MaboxProofs.Egress — Unbounded Outbound Egress & SSRF Fail-Closed Proofs

  Isomorphic 1:1 executable specification of `mabox_core::fsm::policy::evaluate_egress_decision`
  (`INV-SEC4`). Proven over arbitrary unbounded allowlist/blocklist rule sets.
-/

namespace MaboxProofs.Egress

inductive EgressHostKind where
  | publicHost
  | privateOrLoopback
  | linkLocalOrMetadata
  | invalid
  deriving DecidableEq, Repr

structure EgressPolicyInput where
  egressFenced : Bool
  hostKind : EgressHostKind
  allowPrivateIps : Bool
  defaultAllow : Bool
  matchedBlocklist : Bool
  matchedAllowlist : Bool
  deriving DecidableEq, Repr

inductive EgressVerdict where
  | allow
  | denyFenced
  | denyInvalidHost
  | denySsrf
  | denyBlockedHost
  | denyDefault
  deriving DecidableEq, Repr

def evaluateEgressDecision (input : EgressPolicyInput) : EgressVerdict :=
  if input.egressFenced then
    .denyFenced
  else
    match input.hostKind with
    | .invalid => .denyInvalidHost
    | .linkLocalOrMetadata => .denySsrf
    | .privateOrLoopback =>
      if !input.allowPrivateIps then .denySsrf
      else if input.matchedBlocklist then .denyBlockedHost
      else if input.defaultAllow || input.matchedAllowlist then .allow
      else .denyDefault
    | .publicHost =>
      if input.matchedBlocklist then .denyBlockedHost
      else if input.defaultAllow || input.matchedAllowlist then .allow
      else .denyDefault

/-- Evaluate egress directly over arbitrary unbounded `blocked` and `allowed` rule lists. -/
def evaluateEgressWithRules
    (egressFenced : Bool)
    (hostKind : EgressHostKind)
    (allowPrivateIps : Bool)
    (defaultAllow : Bool)
    (blocked : List String)
    (allowed : List String)
    (host : String) : EgressVerdict :=
  evaluateEgressDecision {
    egressFenced := egressFenced
    hostKind := hostKind
    allowPrivateIps := allowPrivateIps
    defaultAllow := defaultAllow
    matchedBlocklist := blocked.contains host
    matchedAllowlist := allowed.contains host
  }

/-- INV-SEC4a: Fenced sandboxes ALWAYS reject egress regardless of rules. -/
theorem fenced_always_denied (input : EgressPolicyInput) (h : input.egressFenced = true) :
    evaluateEgressDecision input = .denyFenced := by
  simp [evaluateEgressDecision, h]

/-- INV-SEC4b: Cloud metadata / link-local destinations are ALWAYS denied,
    even if `allowPrivateIps = true`, `defaultAllow = true`, and allowlisted. -/
theorem metadata_ssrf_always_denied
    (egressFenced allowPriv defaultAllow : Bool)
    (blocked allowed : List String) (host : String) :
    evaluateEgressWithRules egressFenced .linkLocalOrMetadata allowPriv defaultAllow blocked allowed host ≠ .allow := by
  unfold evaluateEgressWithRules evaluateEgressDecision
  cases egressFenced <;> simp

/-- INV-SEC4c: Private/loopback destinations are ALWAYS denied when `allowPrivateIps = false`. -/
theorem private_ip_denied_when_disallowed
    (egressFenced defaultAllow : Bool)
    (blocked allowed : List String) (host : String) :
    evaluateEgressWithRules egressFenced .privateOrLoopback false defaultAllow blocked allowed host ≠ .allow := by
  unfold evaluateEgressWithRules evaluateEgressDecision
  cases egressFenced <;> simp

/-- INV-SEC4d: Explicit blocklist dominates ANY allowlist of arbitrary length. -/
theorem blocklist_dominates_allowlist
    (egressFenced allowPriv defaultAllow : Bool)
    (hostKind : EgressHostKind)
    (blocked allowed : List String) (host : String)
    (hBlocked : blocked.contains host = true) :
    evaluateEgressWithRules egressFenced hostKind allowPriv defaultAllow blocked allowed host ≠ .allow := by
  unfold evaluateEgressWithRules evaluateEgressDecision
  cases egressFenced
  · cases hostKind
    · simp only [Bool.false_eq_true, ↓reduceIte, hBlocked]; decide
    · cases allowPriv <;>
        (simp only [Bool.false_eq_true, Bool.not_false, Bool.not_true, ↓reduceIte, hBlocked]; decide)
    · simp
    · simp
  · simp

/-- INV-SEC4e: Fail-closed default: with `defaultAllow = false` and empty allowlist,
    no destination is ever allowed. -/
theorem default_deny_empty_allowlist
    (egressFenced allowPriv : Bool) (hostKind : EgressHostKind)
    (blocked : List String) (host : String) :
    evaluateEgressWithRules egressFenced hostKind allowPriv false blocked [] host ≠ .allow := by
  unfold evaluateEgressWithRules evaluateEgressDecision
  cases egressFenced
  · cases hostKind
    · cases blocked.contains host <;> simp
    · cases allowPriv
      · simp
      · cases blocked.contains host <;> simp
    · simp
    · simp
  · simp

end MaboxProofs.Egress
