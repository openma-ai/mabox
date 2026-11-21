# Contributing to mabox

## Before opening a change

1. Read the relevant ADR and RFC.
2. Open an issue for a user-visible feature or an architectural change.
3. Keep one pull request focused on one capability.
4. Add tests for behavior and failure paths.

Architectural changes use an RFC before implementation. An ADR records the decision after the discussion is settled.

## Local checks

```bash
scripts/ci.sh all
```

Before a release or dependency update, run `scripts/ci.sh full`. It adds
cargo-deny, LCOV coverage with the 60 percent line baseline, and benchmark
target compilation. The privileged Firecracker workflow is manual-only on a
trusted Linux/KVM runner. See [docs/ci.md](docs/ci.md) for its inputs.

Changes that touch the runtime also need an integration-test plan. Tests requiring KVM or Firecracker belong in the privileged CI lane.

## Pull requests

Pull requests should explain the user-visible behavior, the security boundary, the state and failure semantics, and the tests that cover them.

Use conventional commit subjects when possible, for example `feat(runtime): add pause protocol` or `fix(storage): preserve checkpoint references`.

Contributors agree to the Developer Certificate of Origin by adding a `Signed-off-by` line to each commit.
