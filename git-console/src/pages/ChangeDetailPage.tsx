import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangleIcon,
  ArrowLeftIcon,
  CheckCircle2Icon,
  ExternalLinkIcon,
  EyeIcon,
  GitMergeIcon,
  GlobeIcon,
  LayersIcon,
  RocketIcon,
  ShieldCheckIcon,
  TerminalIcon,
} from "lucide-react";
import { Link, useParams } from "react-router";
import { toast } from "sonner";

import { CopyCommandRow } from "@/components/CopyChip";
import { OfflineDemoBanner } from "@/components/OfflineDemoBanner";
import { StatusPill, TagPill } from "@/components/StatusPill";
import { UnifiedDiffViewer } from "@/components/UnifiedDiffViewer";
import { Button } from "@/components/ui/button";
import { Input, SelectInput } from "@/components/ui/input";
import { maboxGitApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { formatDateTime, shortId, shortSha } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import type { DeployChangeResponse, DeployMode, MergeChangeResponse } from "@/lib/types";

export function ChangeDetailPage() {
  const { id = "" } = useParams();
  const { t } = useI18n();
  const { settings } = useConnection();
  const queryClient = useQueryClient();

  const [showIframe, setShowIframe] = useState(false);
  const [deployMode, setDeployMode] = useState<DeployMode>("isolate");
  const [deployProd, setDeployProd] = useState(true);
  const [canaryPct, setCanaryPct] = useState(10);
  const [deployDomain, setDeployDomain] = useState("");
  const [lastDeploy, setLastDeploy] = useState<DeployChangeResponse | null>(null);
  const [lastMerge, setLastMerge] = useState<MergeChangeResponse | null>(null);

  const detailQuery = useQuery({
    queryKey: ["change-detail", id, settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.getChangeDetail(id, signal),
    enabled: Boolean(id),
  });

  const attachQuery = useQuery({
    queryKey: ["change-attach", id, settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.getAttachTarget(id, signal),
    enabled: Boolean(id) && Boolean(detailQuery.data?.binding?.sandbox_id),
    retry: false,
  });

  const deployMutation = useMutation({
    mutationFn: () =>
      maboxGitApi.deployChange(id, {
        prod: deployProd,
        canary_pct: canaryPct,
        mode: deployMode,
        domain: deployDomain.trim() || undefined,
      }),
    onSuccess: (res) => {
      setLastDeploy(res);
      toast.success(
        `Deployed ${res.promotion.service_id} (${res.promotion.mode}, ${res.promotion.traffic_weight_pct}% traffic)`,
      );
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : "Deploy failed");
    },
  });

  const mergeMutation = useMutation({
    mutationFn: () => maboxGitApi.mergeChange(id, {}),
    onSuccess: (res) => {
      setLastMerge(res);
      toast.success(`Speculative CoW Merge complete (${res.status})`);
      void queryClient.invalidateQueries({ queryKey: ["change-detail", id] });
      void queryClient.invalidateQueries({ queryKey: ["changes"] });
      void queryClient.invalidateQueries({ queryKey: ["merge-queue"] });
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : "Speculative merge rejected");
    },
  });

  if (detailQuery.isError) {
    return (
      <div className="console-dashboard-layout">
        <OfflineDemoBanner error={detailQuery.error} />
        <Link to="/changes" className="text-xs text-fg-muted hover:text-fg">
          ← Back to Merge Requests
        </Link>
      </div>
    );
  }

  const detail = detailQuery.data;
  if (!detail) {
    return (
      <div className="console-dashboard-layout text-xs text-fg-subtle">{t.common.loading}</div>
    );
  }

  const { change, binding, attempts = [], git_note } = detail;
  const attestation = detail.attestation ?? binding?.attestation ?? null;
  const previewUrl = detail.preview_url ?? binding?.preview_url ?? null;
  const isConflicted = change.conflict_state !== "clean";
  const mrRef = change.pr_number ? `mr/${change.pr_number}` : `mr/${change.change_id}`;
  const liveBranch =
    attempts.find((a) => a.projected_git_ref)?.projected_git_ref ??
    `refs/live/${shortId(change.change_id, 12)}`;

  const gitPatchEffect = (change.staged_effects ?? []).find((e) => e.kind === "git_patch");
  const isolationTierLabel =
    lastDeploy?.promotion.mode === "isolate"
      ? "L0 Isolate"
      : binding?.sandbox_id?.includes("gvisor")
        ? "L2 gVisor"
        : "L3 MicroVM";

  return (
    <div className="console-detail-layout console-detail-layout--single space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1.5">
          <Link
            to="/changes"
            className="inline-flex items-center gap-1 text-xs text-fg-muted hover:text-fg no-underline"
          >
            <ArrowLeftIcon className="size-3" />
            {t.nav.changes}
          </Link>
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="font-mono text-xl font-semibold tracking-tight text-fg">
              {change.pr_number ? `MR #${change.pr_number}` : change.change_id}
            </h1>
            <StatusPill status={change.status} />
            <StatusPill status={change.conflict_state} />
            <TagPill mono>{change.repo_id}</TagPill>
            <TagPill mono>Change-ID: {change.change_id}</TagPill>
          </div>
          <div className="flex flex-wrap items-center gap-3 text-xs text-fg-muted">
            <span>
              base <code className="font-mono text-fg">{shortSha(change.base_commit_sha, 12)}</code>
            </span>
            <span>→</span>
            <span>
              head <code className="font-mono text-fg">{shortSha(change.head_commit_sha, 12)}</code>
            </span>
            <span>updated {formatDateTime(change.updated_at_ms)}</span>
          </div>
        </div>
      </div>

      {/* Fail-closed conflict banner */}
      {isConflicted && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-lg border border-danger/35 bg-danger-subtle px-4 py-3 text-xs text-danger"
        >
          <AlertTriangleIcon className="mt-0.5 size-4 shrink-0" />
          <div>
            <div className="font-semibold">Fail-Closed Conflict Gate Active</div>
            <p className="mt-0.5 text-fg-muted">{t.changes.conflictBlocked}</p>
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        {/* 1. Cryptographic Attestation & Egress Audit Card */}
        <section className="console-panel">
          <div className="console-panel-header">
            <div>
              <div className="console-panel-title flex items-center gap-2">
                <ShieldCheckIcon className="size-4 text-success" />
                {t.changes.attestation}
              </div>
              <div className="console-panel-description">
                Hardware-isolated verification receipt signed by the executing mabox node.
              </div>
            </div>
            {attestation ? (
              <StatusPill
                status={attestation.exit_code === 0 ? "verified" : "failed"}
                label={attestation.exit_code === 0 ? "Ed25519 Verified" : `Exit ${attestation.exit_code}`}
              />
            ) : (
              <StatusPill status="draft" label="No Attestation" />
            )}
          </div>

          <div className="console-panel-content p-4 space-y-3">
            {attestation ? (
              <>
                <dl className="console-property-list">
                  <div className="console-property-row">
                    <dt>Signature ({attestation.algorithm})</dt>
                    <dd className="font-mono text-xs text-success">
                      {shortSha(attestation.signature_hex, 32)}…
                    </dd>
                  </div>
                  <div className="console-property-row">
                    <dt>Key ID</dt>
                    <dd className="font-mono text-xs">{attestation.key_id}</dd>
                  </div>
                  <div className="console-property-row">
                    <dt>Template Digest</dt>
                    <dd className="font-mono text-xs">{attestation.template_digest}</dd>
                  </div>
                  <div className="console-property-row">
                    <dt>Harness Digest</dt>
                    <dd className="font-mono text-xs">{attestation.harness_digest ?? "—"}</dd>
                  </div>
                  <div className="console-property-row">
                    <dt>Verifier Exit Code</dt>
                    <dd className="font-mono text-xs">{attestation.exit_code}</dd>
                  </div>
                  <div className="console-property-row">
                    <dt>Observed Egress</dt>
                    <dd className="flex flex-wrap gap-1">
                      {attestation.egress_hosts.length === 0 ? (
                        <TagPill className="border-success/25 bg-success-subtle text-success">
                          <GlobeIcon className="size-3" />0 hosts (air-gapped)
                        </TagPill>
                      ) : (
                        attestation.egress_hosts.map((host) => (
                          <TagPill key={host} mono>
                            {host}
                          </TagPill>
                        ))
                      )}
                    </dd>
                  </div>
                </dl>

                {binding?.verified_checkpoint_id && (
                  <CopyCommandRow
                    label="Forkable Verified Checkpoint"
                    command={`mabox fork --checkpoint ${binding.verified_checkpoint_id}`}
                  />
                )}
              </>
            ) : (
              <p className="text-xs text-fg-muted">
                No signed execution attestation attached to this change revision yet.
              </p>
            )}
          </div>
        </section>

        {/* 2. Scale-to-Zero Live Preview & 1-Click Deploy Panel */}
        <section className="console-panel">
          <div className="console-panel-header">
            <div>
              <div className="console-panel-title flex items-center gap-2">
                <RocketIcon className="size-4 text-info" />
                {t.changes.previewDeploy}
              </div>
              <div className="console-panel-description">
                Same-tier Scale-to-Zero preview (min_replicas=0) → explicit L3→L0 Distill or Service promotion.
              </div>
            </div>
            <StatusPill status={isolationTierLabel} label={isolationTierLabel} tone="info" />
          </div>

          <div className="console-panel-content p-4 space-y-3.5">
            {previewUrl ? (
              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-[var(--border-chrome)] bg-bg-sidebar px-3 py-2">
                  <a
                    href={previewUrl}
                    target="_blank"
                    rel="noreferrer"
                    className="flex min-w-0 items-center gap-1.5 truncate font-mono text-xs text-info hover:underline"
                  >
                    <ExternalLinkIcon className="size-3.5 shrink-0" />
                    {previewUrl}
                  </a>
                  <Button
                    size="xs"
                    variant="outline"
                    onClick={() => setShowIframe((v) => !v)}
                  >
                    <EyeIcon className="size-3" />
                    {showIframe ? "Hide Frame" : "Live Frame"}
                  </Button>
                </div>

                {showIframe && (
                  <iframe
                    title={`Live preview for ${change.change_id}`}
                    src={previewUrl}
                    sandbox="allow-scripts allow-forms"
                    className="h-56 w-full rounded-md border border-[var(--border-chrome)] bg-bg-sidebar"
                  />
                )}
              </div>
            ) : (
              <div className="rounded-md border border-[var(--border-chrome)] bg-bg-sidebar px-3 py-2 text-xs text-fg-subtle">
                No live preview provisioned for this change.
              </div>
            )}

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <label className="text-[11px] font-medium text-fg-subtle" htmlFor="deploy-mode">
                  Deploy Mode
                </label>
                <SelectInput
                  id="deploy-mode"
                  value={deployMode}
                  onChange={(e) => setDeployMode(e.target.value as DeployMode)}
                >
                  <option value="isolate">L3 → L0 Distill (workerd / wasmtime)</option>
                  <option value="service">Service (L2/L3 Scale-to-Zero)</option>
                  <option value="auto">Auto (Tier-1/2 manifest)</option>
                </SelectInput>
              </div>

              <div className="space-y-1">
                <label className="text-[11px] font-medium text-fg-subtle" htmlFor="deploy-domain">
                  Custom Domain (optional)
                </label>
                <Input
                  id="deploy-domain"
                  value={deployDomain}
                  onChange={(e) => setDeployDomain(e.target.value)}
                  placeholder="shop.mabox.dev"
                  className="font-mono text-xs"
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <label htmlFor="canary-slider" className="text-fg-muted">
                  Canary Traffic Weight (<code className="font-mono">--canary</code>)
                </label>
                <span className="font-mono font-semibold text-fg">{canaryPct}%</span>
              </div>
              <input
                id="canary-slider"
                type="range"
                min={1}
                max={100}
                value={canaryPct}
                onChange={(e) => setCanaryPct(Number(e.target.value))}
                className="w-full accent-[var(--brand)] cursor-pointer"
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <label className="flex items-center gap-2 text-xs text-fg-muted cursor-pointer">
                <input
                  type="checkbox"
                  checked={deployProd}
                  onChange={(e) => setDeployProd(e.target.checked)}
                  className="size-3.5 accent-[var(--brand)]"
                />
                Promote to production (<code className="font-mono">--prod</code>)
              </label>

              <Button
                size="sm"
                disabled={isConflicted || !binding?.sandbox_id}
                loading={deployMutation.isPending}
                onClick={() => deployMutation.mutate()}
              >
                <RocketIcon className="size-3.5" />
                {t.changes.deployBtn}
              </Button>
            </div>

            {lastDeploy && (
              <div className="rounded-md border border-success/25 bg-success-subtle px-3 py-2 font-mono text-xs text-success">
                <div className="flex items-center gap-1.5 font-semibold">
                  <CheckCircle2Icon className="size-3.5" />
                  Promoted {lastDeploy.promotion.service_id} @ {lastDeploy.promotion.revision_id} (
                  {lastDeploy.promotion.traffic_weight_pct}% traffic)
                </div>
                <div className="mt-1 text-fg">URL: {lastDeploy.promotion.url}</div>
                {lastDeploy.promotion.artifact_cas_digest && (
                  <div className="text-fg-muted">
                    CAS: {lastDeploy.promotion.artifact_cas_digest}
                  </div>
                )}
              </div>
            )}
          </div>
        </section>

        {/* 3. Human ACP Takeover & Git Link Card */}
        <section className="console-panel">
          <div className="console-panel-header">
            <div>
              <div className="console-panel-title flex items-center gap-2">
                <TerminalIcon className="size-4 text-fg-muted" />
                {t.changes.acpTakeover}
              </div>
              <div className="console-panel-description">
                Zero-SSH 3-pipe ACP sandbox takeover & 100% standard Git refs (including 0-VM refs/live/*).
              </div>
            </div>
          </div>

          <div className="console-panel-content p-4 space-y-2.5">
            <CopyCommandRow
              label="Human ACP Takeover (Zed / T3 Code / Antigravity)"
              command={`mabox git attach ${mrRef}`}
            />
            <CopyCommandRow
              label="Fetch Immutable Change Ref"
              command={`git fetch origin refs/changes/${change.change_id}/head`}
            />
            <CopyCommandRow
              label="0-VM Live Dormant Diff Ref"
              command={`git fetch origin ${liveBranch}`}
            />
            {attachQuery.data && (
              <div className="rounded-md border border-[var(--border-chrome)] bg-bg-sidebar px-3 py-2 font-mono text-[11px] text-fg-muted">
                <div>sandbox: {attachQuery.data.sandbox_id}</div>
                <div className="truncate">ws: {attachQuery.data.stdio_ws_url}</div>
              </div>
            )}
          </div>
        </section>

        {/* 4. Stacked MR Chain & Speculative Merge Card */}
        <section className="console-panel">
          <div className="console-panel-header">
            <div>
              <div className="console-panel-title flex items-center gap-2">
                <GitMergeIcon className="size-4 text-fg-muted" />
                {t.changes.stackedMerge}
              </div>
              <div className="console-panel-description">
                Immutable JJ-style Change-ID DAG + Per-Ref CAS speculative CoW verification queue.
              </div>
            </div>
          </div>

          <div className="console-panel-content p-4 space-y-3">
            <div className="space-y-2 text-xs">
              <div className="flex items-center justify-between rounded-md border border-[var(--border-chrome)] bg-bg-sidebar px-3 py-2">
                <span className="flex items-center gap-1.5 text-fg-muted">
                  <LayersIcon className="size-3.5" />
                  Stacked Parent
                </span>
                {change.parent_change_id ? (
                  <Link
                    to={`/changes/${encodeURIComponent(change.parent_change_id)}`}
                    className="font-mono text-info hover:underline"
                  >
                    {change.parent_change_id}
                  </Link>
                ) : (
                  <span className="font-mono text-fg-subtle">root (main)</span>
                )}
              </div>

              {git_note && (
                <div className="flex items-center justify-between rounded-md border border-[var(--border-chrome)] bg-bg-sidebar px-3 py-2">
                  <span className="text-fg-muted">refs/notes/mabox trace</span>
                  <span className="font-mono text-[11px] text-fg">
                    {shortId(git_note.trace_cas_ref, 28)}
                  </span>
                </div>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <span className="text-xs text-fg-subtle">
                {isConflicted
                  ? "Blocked: conflict_state != clean"
                  : change.status === "merged"
                    ? "Already merged into main"
                    : "Conflict-free and eligible for speculative CoW verification"}
              </span>
              <Button
                size="sm"
                variant="success"
                disabled={isConflicted || change.status === "merged"}
                loading={mergeMutation.isPending}
                onClick={() => mergeMutation.mutate()}
              >
                <GitMergeIcon className="size-3.5" />
                {t.changes.mergeBtn}
              </Button>
            </div>

            {lastMerge && (
              <div className="rounded-md border border-success/25 bg-success-subtle px-3 py-2 font-mono text-xs text-success">
                Status: {lastMerge.status} · main v{lastMerge.main_ref_version} · spec #
                {lastMerge.speculation_id}
                {lastMerge.merged_commit_sha && (
                  <div className="text-fg">merged SHA: {shortSha(lastMerge.merged_commit_sha, 16)}</div>
                )}
              </div>
            )}
          </div>
        </section>
      </div>

      {/* 5. Unified Diff / StagedEffect::GitPatch Viewer */}
      <section className="console-panel">
        <div className="console-panel-header">
          <div>
            <div className="console-panel-title">{t.changes.diffViewer}</div>
            <div className="console-panel-description">
              Fail-closed host-validated patch staged cleanly outside .git/hooks and .env*.
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            {gitPatchEffect?.kind === "git_patch" && gitPatchEffect.patch_cas_ref && (
              <TagPill mono>{shortId(gitPatchEffect.patch_cas_ref, 28)}</TagPill>
            )}
            {gitPatchEffect?.kind === "git_patch" &&
              (gitPatchEffect.files_changed ?? []).map((f) => (
                <TagPill key={f} mono>
                  {f}
                </TagPill>
              ))}
          </div>
        </div>
        <div className="console-panel-content p-4">
          {detail.patch_diff ? (
            <UnifiedDiffViewer diff={detail.patch_diff} />
          ) : (
            <div className="text-xs text-fg-subtle">
              No inline patch diff available for this staged effect.
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
