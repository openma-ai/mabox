-- RFC-0003 §9.1 & RFC-0004 §7 Independent PostgreSQL Schema for `mabox-git-server`.
--
-- Strictly isolated from `mabox-control` tables (`mabox_sandboxes`, `mabox_templates`,
-- `mabox_services`, `mabox_checkpoints`). References `mabox` objects exclusively via
-- unidirectional opaque IDs (`base_template_id`, `sandbox_id`, `verified_checkpoint_id`,
-- `preview_revision_id`).

CREATE SCHEMA IF NOT EXISTS mabox_git;

-- 0. GitHub Shadow Companion repository mirrors
CREATE TABLE IF NOT EXISTS mabox_git.github_mirrors (
    repo_id                  TEXT PRIMARY KEY,
    owner                    TEXT NOT NULL,
    repo                     TEXT NOT NULL,
    default_branch           TEXT NOT NULL DEFAULT 'main',
    sync_mode                TEXT NOT NULL CHECK (sync_mode IN ('bidirectional', 'pull_only')),
    current_main_sha         TEXT,
    current_main_template_id TEXT,
    last_synced_at_ms        BIGINT NOT NULL,
    created_at_ms            BIGINT NOT NULL,
    UNIQUE (owner, repo)
);

-- 1. Cloud-native Per-Ref CAS & immutable Pack WAL (Continuity + Pando)
CREATE TABLE IF NOT EXISTS mabox_git.git_refs (
    repo_id   TEXT NOT NULL REFERENCES mabox_git.github_mirrors(repo_id) ON DELETE CASCADE,
    ref_name  TEXT NOT NULL,
    oid       TEXT NOT NULL,
    version   BIGINT NOT NULL DEFAULT 1,
    PRIMARY KEY (repo_id, ref_name)
);

CREATE TABLE IF NOT EXISTS mabox_git.git_wal (
    repo_id       TEXT NOT NULL REFERENCES mabox_git.github_mirrors(repo_id) ON DELETE CASCADE,
    seq           BIGINT NOT NULL,
    pack_cas_ref  TEXT NOT NULL,
    ref_ops_json  JSONB NOT NULL,
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY (repo_id, seq)
);

-- RFC-0004 §7 Slot 2: Independent `Grant` (`Principal ∩ Ceiling ∩ Capabilities ∩ TTL`)
CREATE TABLE IF NOT EXISTS mabox_git.grants (
    grant_id          TEXT PRIMARY KEY,
    principal_json    JSONB NOT NULL,
    ceiling           TEXT NOT NULL CHECK (ceiling IN ('deny', 'read', 'stage_write', 'direct_write')),
    capabilities_json JSONB NOT NULL,
    issued_at_ms      BIGINT NOT NULL,
    ttl_ms            BIGINT NOT NULL
);

-- RFC-0004 §7 Slot 3: `Intent` & `Attempt` modeled independently of Git branch names
CREATE TABLE IF NOT EXISTS mabox_git.intents (
    intent_id           TEXT PRIMARY KEY,
    repo_id             TEXT NOT NULL REFERENCES mabox_git.github_mirrors(repo_id) ON DELETE CASCADE,
    external_ref        TEXT NOT NULL,
    title               TEXT NOT NULL,
    description         TEXT NOT NULL,
    verifiers_json      JSONB NOT NULL DEFAULT '[]'::jsonb,
    repro_checkpoint_id TEXT,
    owner               TEXT NOT NULL,
    budget_max_attempts INTEGER NOT NULL,
    created_at_ms       BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS mabox_git.attempts (
    attempt_id          TEXT PRIMARY KEY,
    intent_id           TEXT NOT NULL REFERENCES mabox_git.intents(intent_id) ON DELETE CASCADE,
    parent_attempt_id   TEXT REFERENCES mabox_git.attempts(attempt_id) ON DELETE SET NULL,
    grant_id            TEXT NOT NULL REFERENCES mabox_git.grants(grant_id),
    harness_ref         TEXT NOT NULL,
    base_template_id    TEXT NOT NULL,
    sandbox_id          TEXT NOT NULL,
    head_commit_sha     TEXT NOT NULL,
    checkpoint_id       TEXT,
    preview_url         TEXT,
    verifier_exit_code  INTEGER,
    attestation_json    JSONB,
    staged_effects_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    projected_git_ref   TEXT,
    status              TEXT NOT NULL CHECK (status IN ('pending', 'running', 'verified', 'failed', 'selected', 'abandoned')),
    created_at_ms       BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mabox_git_attempts_intent ON mabox_git.attempts(intent_id);

-- 2. Immutable Change-ID & Stacked MR table (with RFC-0004 §7 Slot 1 `StagedEffect`)
CREATE TABLE IF NOT EXISTS mabox_git.changes (
    change_id           TEXT PRIMARY KEY,
    repo_id             TEXT NOT NULL REFERENCES mabox_git.github_mirrors(repo_id) ON DELETE CASCADE,
    parent_change_id    TEXT REFERENCES mabox_git.changes(change_id) ON DELETE SET NULL,
    intent_id           TEXT REFERENCES mabox_git.intents(intent_id) ON DELETE SET NULL,
    pr_number           BIGINT,
    head_commit_sha     TEXT NOT NULL,
    base_commit_sha     TEXT NOT NULL,
    conflict_state      TEXT NOT NULL DEFAULT 'clean' CHECK (conflict_state IN ('clean', 'conflicted')),
    status              TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'verifying', 'ready', 'queued', 'merged', 'abandoned')),
    staged_effects_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    updated_at_ms       BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mabox_git_changes_repo_pr ON mabox_git.changes(repo_id, pr_number);

-- 3. Orthogonal (change_id, commit_sha) -> mabox execution & preview bindings
CREATE TABLE IF NOT EXISTS mabox_git.change_bindings (
    change_id              TEXT NOT NULL REFERENCES mabox_git.changes(change_id) ON DELETE CASCADE,
    commit_sha             TEXT NOT NULL,
    base_template_id       TEXT NOT NULL,
    sandbox_id             TEXT,
    harness_ref            TEXT,
    verified_checkpoint_id TEXT,
    preview_service_id     TEXT,
    preview_revision_id    TEXT,
    preview_url            TEXT,
    attestation_sig        TEXT,
    attestation_json       JSONB,
    updated_at_ms          BIGINT NOT NULL,
    PRIMARY KEY (change_id, commit_sha)
);

-- 4. Domain-agnostic Executable Trajectories (RFC-0003 §8 & RFC-0004 §7 Slot 4)
CREATE TABLE IF NOT EXISTS mabox_git.trajectories (
    trace_id              TEXT PRIMARY KEY,
    change_id             TEXT NOT NULL REFERENCES mabox_git.changes(change_id) ON DELETE CASCADE,
    base_template_cas     TEXT NOT NULL,
    harness_ref           TEXT NOT NULL,
    blob_cas_ref          TEXT NOT NULL,
    attempts_summary_json JSONB NOT NULL,
    human_diff_cas_ref    TEXT,
    training_opt_in       BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_ms         BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mabox_git_trajectories_change ON mabox_git.trajectories(change_id);

-- 5. Per-repo tenant ownership & fail-closed training opt-in policy (Phase 3)
CREATE TABLE IF NOT EXISTS mabox_git.repo_policies (
    repo_id             TEXT PRIMARY KEY REFERENCES mabox_git.github_mirrors(repo_id) ON DELETE CASCADE,
    tenant_id           TEXT NOT NULL DEFAULT 'default',
    export_for_training BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at_ms       BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mabox_git_repo_policies_tenant ON mabox_git.repo_policies(tenant_id);
