import MaboxProofs.Auth
import MaboxProofs.Isolation
import MaboxProofs.Egress
import MaboxProofs.CheckpointDag

/-!
  # MaboxProofs.DrtRunner — Executable Lean 4 Oracle for Differential Random Testing

  Reads line-delimited test vectors on stdin from `crates/mabox-verify/tests/lean4_drt.rs`
  and prints the proven Lean 4 decisions on stdout for bit-exact DRT comparison against
  `mabox_core::fsm::policy::*`.

  Wire grammar (one vector per line, fields separated by `|`):
  - `AUTH|auth_bool|role|bound_opt|action|req_opt`
  - `ISO|min|max_opt|policy|req_caps_csv|node_classes_csv|node_caps_csv`
  - `EGRESS|fenced|host_kind|allow_priv|default_allow|matched_block|matched_allow`
  - `DAG|edges_csv|pins_csv|query_id`
    where `edges_csv` entries are `id:none` or `id:parent`.
-/

open MaboxProofs.Auth
open MaboxProofs.Isolation
open MaboxProofs.Egress
open MaboxProofs.CheckpointDag

private def parseBool (s : String) : Bool := s == "1" || s == "true"

private def parseOptStr (s : String) : Option String :=
  if s == "-" then none else some s

private def parseRole (s : String) : PolicyRole :=
  match s with
  | "admin" => .admin
  | "tenant" => .tenant
  | "builder" => .builder
  | _ => .readOnly

private def parseAction (s : String) : PolicyAction :=
  match s with
  | "read" => .read
  | "build_template" => .buildTemplate
  | "mutate_sandbox" => .mutateSandbox
  | _ => .clusterAdmin

private def fmtAuthDecision : AuthDecision → String
  | .allow none => "ALLOW:-"
  | .allow (some t) => s!"ALLOW:{t}"
  | .deny .unauthenticated => "DENY:unauthenticated"
  | .deny .missingBoundTenant => "DENY:missing_bound_tenant"
  | .deny .crossTenantForbidden => "DENY:cross_tenant_forbidden"
  | .deny .insufficientRole => "DENY:insufficient_role"

private def parseIsoClass (s : String) : IsolationClass :=
  match s with
  | "isolate" => .isolate
  | "container" => .container
  | "user_kernel" => .userKernel
  | "micro_vm" => .microVm
  | _ => .dedicatedVm

private def fmtIsoClass : IsolationClass → String
  | .isolate => "isolate"
  | .container => "container"
  | .userKernel => "user_kernel"
  | .microVm => "micro_vm"
  | .dedicatedVm => "dedicated_vm"

private def parseUpgradePolicy (s : String) : UpgradePolicy :=
  if s == "pin_exact" then .pinExact else .autoUpgrade

private def parseCsvNonEmpty (s : String) : List String :=
  if s.isEmpty || s == "-" then [] else s.splitOn ","

private def parseNatCsv (s : String) : List Nat :=
  (parseCsvNonEmpty s).filterMap String.toNat?

private def parseIsoList (s : String) : List IsolationClass :=
  (parseCsvNonEmpty s).map parseIsoClass

private def parseHostKind (s : String) : EgressHostKind :=
  match s with
  | "public" => .publicHost
  | "private_or_loopback" => .privateOrLoopback
  | "link_local_or_metadata" => .linkLocalOrMetadata
  | _ => .invalid

private def fmtEgressVerdict : EgressVerdict → String
  | .allow => "allow"
  | .denyFenced => "deny_fenced"
  | .denyInvalidHost => "deny_invalid_host"
  | .denySsrf => "deny_ssrf"
  | .denyBlockedHost => "deny_blocked_host"
  | .denyDefault => "deny_default"

private def parseEdges (s : String) : List (Nat × Option Nat) :=
  (parseCsvNonEmpty s).filterMap fun item =>
    match item.splitOn ":" with
    | [idStr, pStr] =>
      match idStr.toNat? with
      | some id =>
        if pStr == "none" then some (id, none)
        else pStr.toNat?.map (fun p => (id, some p))
      | none => none
    | _ => none

private def evalLine (line : String) : String :=
  let parts := line.trim.splitOn "|"
  match parts with
  | ["AUTH", authB, roleS, boundS, actS, reqS] =>
    let p : PolicyPrincipal := {
      authenticated := parseBool authB
      role := parseRole roleS
      boundTenant := parseOptStr boundS
    }
    fmtAuthDecision (evaluateAuthorization p (parseAction actS) (parseOptStr reqS))
  | ["ISO", minS, maxS, polS, reqCapsS, nodeClsS, nodeCapsS] =>
    let maxOpt := if maxS == "-" then none else some (parseIsoClass maxS)
    let res := evaluateIsolationMatch
      (parseIsoClass minS)
      maxOpt
      (parseUpgradePolicy polS)
      (parseNatCsv reqCapsS)
      (parseIsoList nodeClsS)
      (parseNatCsv nodeCapsS)
    match res with
    | none => "NONE"
    | some c => s!"SOME:{fmtIsoClass c}"
  | ["EGRESS", fencedS, kindS, allowPrivS, defAllowS, blkS, alwS] =>
    let verdict := evaluateEgressDecision {
      egressFenced := parseBool fencedS
      hostKind := parseHostKind kindS
      allowPrivateIps := parseBool allowPrivS
      defaultAllow := parseBool defAllowS
      matchedBlocklist := parseBool blkS
      matchedAllowlist := parseBool alwS
    }
    fmtEgressVerdict verdict
  | ["DAG", edgesS, pinsS, queryS] =>
    let dag : CheckpointDag := {
      edges := parseEdges edgesS
      livePins := parseNatCsv pinsS
    }
    let q := queryS.toNat?.getD 0
    let prot := if isProtected dag q then "1" else "0"
    let elig := if isGcEligible dag q then "1" else "0"
    s!"DAG:{prot}:{elig}"
  | _ => "ERR:unknown_command"

def main : IO Unit := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  repeat do
    let line ← stdin.getLine
    if line.isEmpty then break
    if !line.trim.isEmpty then
      stdout.putStrLn (evalLine line)
  stdout.flush
