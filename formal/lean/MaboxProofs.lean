import MaboxProofs.Auth
import MaboxProofs.Isolation
import MaboxProofs.Egress
import MaboxProofs.CheckpointDag

/-!
  # MaboxProofs — Root Formal Verification Module (Slot 4: Unbounded Proofs)

  Imports all four zero-tolerance security & GC unbounded proof modules and
  emits `#print axioms` audit lines so CI can mechanically confirm ZERO `sorryAx`
  and ZERO custom axioms.
-/

#print axioms MaboxProofs.Auth.unauthenticated_always_denied
#print axioms MaboxProofs.Auth.non_admin_without_tenant_denied
#print axioms MaboxProofs.Auth.tenant_non_interference
#print axioms MaboxProofs.Auth.bound_principal_effective_tenant_pinned
#print axioms MaboxProofs.Auth.readonly_never_mutates
#print axioms MaboxProofs.Auth.builder_cannot_mutate_sandbox_or_admin
#print axioms MaboxProofs.Auth.scope_attenuation_monotonic

#print axioms MaboxProofs.Isolation.isolation_match_never_downgrades
#print axioms MaboxProofs.Isolation.isolation_match_respects_max
#print axioms MaboxProofs.Isolation.isolate_never_upgrades_to_container
#print axioms MaboxProofs.Isolation.pin_exact_matches_only_min
#print axioms MaboxProofs.Isolation.missing_capability_fails_closed

#print axioms MaboxProofs.Egress.fenced_always_denied
#print axioms MaboxProofs.Egress.metadata_ssrf_always_denied
#print axioms MaboxProofs.Egress.private_ip_denied_when_disallowed
#print axioms MaboxProofs.Egress.blocklist_dominates_allowlist
#print axioms MaboxProofs.Egress.default_deny_empty_allowlist

#print axioms MaboxProofs.CheckpointDag.gc_eligible_never_reachable_from_live_pin
#print axioms MaboxProofs.CheckpointDag.gc_eligible_not_live_pin
#print axioms MaboxProofs.CheckpointDag.gc_eligible_has_no_parent_references
#print axioms MaboxProofs.CheckpointDag.gc_preserves_well_formed_dag
