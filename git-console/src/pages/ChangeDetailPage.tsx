import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangleIcon,
  ArrowLeftIcon,
  CheckCircle2Icon,
  CheckIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  CopyIcon,
  ExternalLinkIcon,
  EyeIcon,
  FileDiffIcon,
  GitBranchIcon,
  GitMergeIcon,
  GlobeIcon,
  HistoryIcon,
  RocketIcon,
  ShieldCheckIcon,
  TerminalIcon,
  XCircleIcon,
} from "lucide-react";
import { Link, useParams } from "react-router";
import { toast } from "sonner";

import { OfflineDemoBanner } from "@/components/OfflineDemoBanner";
import { UnifiedDiffViewer } from "@/components/UnifiedDiffViewer";
import { Button } from "@/components/ui/button";
import { Input, SelectInput } from "@/components/ui/input";
import { maboxGitApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import {
  computeDiffStat,
  formatDuration,
  formatRelativeTime,
  resolveChangeBranch,
  resolveChangeTitle,
  shortId,
  shortSha,
} from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import type {
  ChangeListItem,
  DeployChangeResponse,
  DeployMode,
  MergeChangeResponse,
} from "@/lib/types";
import { cn } from "@/lib/utils";

type DetailTab = "diff" | "preview" | "timeline";
type CheckoutMode = "acp" | "git" | "live";

export function ChangeDetailPage() {
  const { id = "" } = useParams();
  const { t } = useI18n();
  const { settings } = useConnection();
  const queryClient = useQueryClient();

  const [activeTab, setActiveTab] = useState<DetailTab>("diff");
  const [checkoutMode, setCheckoutMode] = useState<CheckoutMode>("acp");
  const [evidenceExpanded, setEvidenceExpanded] = useState(false);
  const [showIframe, setShowIframe] = useState(false);
  const [deployMode, setDeployMode] = useState<DeployMode>("isolate");
  const [deployProd, setDeployProd] = useState(true);
  const [canaryPct, setCanaryPct] = useState(10);
  const [deployDomain, setDeployDomain] = useState("");
  const [lastDeploy, setLastDeploy] = useState<DeployChangeResponse | null>(null);
  const [lastMerge, setLastMerge] = useState<MergeChangeResponse | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const detailQuery = useQuery({
    queryKey: ["change-detail", id, settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.getChangeDetail(id, signal),
    enabled: Boolean(id),
  });

  const changesQuery = useQuery({
    queryKey: ["changes", settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.listChanges(undefined, signal),
  });

  const attachQuery = useQuery({
    queryKey: ["change-attach", id, settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.getAttachTarget(id, signal),
    enabled: Boolean(id) && Boolean(detailQuery.data?.binding?.sandbox_id),
    retry: false,
  });

  const trajectoryQuery = useQuery({
    queryKey: [
      "trajectory-detail",
      detailQuery.data?.trajectory?.trace_id,
      settings.endpoint,
      settings.demoMode,
    ],
    queryFn: ({ signal }) =>
      maboxGitApi.getTrajectoryDetail(detailQuery.data!.trajectory!.trace_id, signal),
    enabled: Boolean(detailQuery.data?.trajectory?.trace_id),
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
        `Deployed ${res.promotion.service_id} (${res.promotion.mode}, ${res.promotion.traffic_weight_pct}%)`,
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
      toast.success(`Merged into main (CAS v${res.main_ref_version})`);
      void queryClient.invalidateQueries({ queryKey: ["change-detail", id] });
      void queryClient.invalidateQueries({ queryKey: ["changes"] });
      void queryClient.invalidateQueries({ queryKey: ["merge-queue"] });
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : "Merge rejected");
    },
  });

  const copyText = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
    } catch {
      // ignore in jsdom / restricted contexts
    }
    setCopiedKey(key);
    toast.success("Copied to clipboard");
    window.setTimeout(() => setCopiedKey(null), 1300);
  };

  const stackChain = useMemo<ChangeListItem[]>(() => {
    const all = changesQuery.data?.changes ?? [];
    const current = detailQuery.data?.change;
    if (!current) return [];
    const byId = new Map(all.map((c) => [c.change_id, c]));

    // Walk up to root
    const ancestors: ChangeListItem[] = [];
    let cursor: ChangeListItem | undefined = byId.get(current.change_id) ?? {
      ...current,
    };
    const seen = new Set<string>();
    while (cursor && !seen.has(cursor.change_id)) {
      seen.add(cursor.change_id);
      ancestors.unshift(cursor);
      cursor = cursor.parent_change_id ? byId.get(cursor.parent_change_id) : undefined;
    }

    // Walk down children
    const chain = [...ancestors];
    let tail = chain[chain.length - 1];
    while (tail) {
      const nextChild = all.find(
        (c) => c.parent_change_id === tail.change_id && !seen.has(c.change_id),
      );
      if (!nextChild) break;
      seen.add(nextChild.change_id);
      chain.push(nextChild);
      tail = nextChild;
    }
    return chain;
  }, [changesQuery.data?.changes, detailQuery.data?.change]);

  if (detailQuery.isError) {
    return (
      <div className="forge-page">
        <OfflineDemoBanner error={detailQuery.error} />
        <Link to="/changes" className="text-xs text-fg-muted hover:text-fg no-underline">
          ← {t.nav.changes}
        </Link>
      </div>
    );
  }

  const detail = detailQuery.data;
  if (!detail) {
    return <div className="forge-page text-xs text-fg-subtle">{t.common.loading}</div>;
  }

  const { change, binding, attempts = [] } = detail;
  const attestation = detail.attestation ?? binding?.attestation ?? null;
  const previewUrl = detail.preview_url ?? binding?.preview_url ?? null;
  const isConflicted = change.conflict_state !== "clean";
  const mrRef = change.pr_number ? `mr/${change.pr_number}` : `mr/${change.change_id}`;
  const liveBranch =
    attempts.find((a) => a.projected_git_ref)?.projected_git_ref ??
    `refs/live/${shortId(change.change_id, 10)}`;

  const title = resolveChangeTitle(change);
  const branchName = resolveChangeBranch(change);
  const computedStat = computeDiffStat(detail.patch_diff);
  const additions = change.additions ?? computedStat.additions;
  const deletions = change.deletions ?? computedStat.deletions;
  const fileCount =
    change.files_changed_count ??
    computedStat.files ??
    ((change.staged_effects ?? []).find((e) => e.kind === "git_patch") as
      | { files_changed?: string[] }
      | undefined)?.files_changed?.length ??
    0;

  const isolationTierLabel =
    lastDeploy?.promotion.mode === "isolate"
      ? "L0 Isolate"
      : binding?.sandbox_id?.includes("gvisor")
        ? "L2 gVisor"
        : "L3 MicroVM";

  const checkoutCommands: Record<CheckoutMode, string> = {
    acp: `mabox git attach ${mrRef}`,
    git: `git fetch origin refs/changes/${change.change_id}/head`,
    live: `git fetch origin ${liveBranch}`,
  };

  const attestedOk = Boolean(attestation && attestation.exit_code === 0 && attestation.signature_hex);
  const egressLabel = attestation
    ? attestation.egress_hosts.length === 0
      ? "Air-gapped (0 egress)"
      : `${attestation.egress_hosts.length} egress host${attestation.egress_hosts.length === 1 ? "" : "s"}`
    : "Unverified";

  return (
    <div className="forge-page forge-page--wide">
      {/* Compact Editorial Header */}
      <div className="flex flex-wrap items-start justify-between gap-4 pb-3 border-b border-[var(--border-chrome)]">
        <div className="min-w-0 space-y-1">
          <div className="flex items-center gap-2 text-[11.5px] text-fg-subtle">
            <Link
              to="/changes"
              className="inline-flex items-center gap-1 text-fg-subtle no-underline hover:text-fg"
            >
              <ArrowLeftIcon className="size-3" />
              {t.nav.changes}
            </Link>
            <span>/</span>
            <span className="font-mono text-fg-muted">{change.repo_id}</span>
          </div>

          <div className="flex flex-wrap items-baseline gap-2">
            <h1 className="forge-page-title">{title}</h1>
            {change.pr_number && (
              <span className="font-mono text-[15px] text-fg-subtle">#{change.pr_number}</span>
            )}
            <button
              type="button"
              onClick={() => void copyText("change-id", change.change_id)}
              className="inline-flex items-center gap-1 rounded bg-bg-surface px-1.5 py-0.5 font-mono text-[11px] text-fg-muted hover:text-fg cursor-pointer"
              title={`Copy full Change-ID: ${change.change_id}`}
            >
              <span>{shortId(change.change_id, 10)}</span>
              {copiedKey === "change-id" ? (
                <CheckIcon className="size-2.5 text-success" />
              ) : (
                <CopyIcon className="size-2.5 text-fg-subtle" />
              )}
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-[12px] text-fg-muted">
            <span className="inline-flex items-center gap-1.5 font-mono text-[11.5px]">
              <GitBranchIcon className="size-3 text-fg-subtle" />
              <span className="text-fg-subtle">main</span>
              <span className="text-fg-subtle">←</span>
              <span className="text-fg">{branchName}</span>
            </span>
            <span className="text-fg-subtle">·</span>
            <span className="font-mono text-[11.5px] text-fg-subtle">
              {shortSha(change.base_commit_sha, 7)} → {shortSha(change.head_commit_sha, 7)}
            </span>
            <span className="text-fg-subtle">·</span>
            <span className="text-[11.5px] text-fg-subtle">
              {formatRelativeTime(change.updated_at_ms)}
            </span>
          </div>
        </div>

        {/* Right-aligned compact CTA bar */}
        <div className="flex shrink-0 items-center gap-1.5">
          <Button
            size="xs"
            variant="outline"
            onClick={() => {
              setCheckoutMode("acp");
              void copyText("acp-btn", checkoutCommands.acp);
            }}
          >
            <TerminalIcon className="size-3" />
            {t.changes.attachBtn}
          </Button>
          <Button
            size="xs"
            variant="outline"
            disabled={isConflicted || !binding?.sandbox_id}
            loading={deployMutation.isPending}
            onClick={() => {
              setActiveTab("preview");
              deployMutation.mutate();
            }}
          >
            <RocketIcon className="size-3" />
            {t.changes.deployBtn}
          </Button>
          <Button
            size="xs"
            variant={isConflicted ? "destructive" : "default"}
            disabled={isConflicted || change.status === "merged"}
            loading={mergeMutation.isPending}
            title={isConflicted ? t.changes.conflictBlocked : "Speculative CoW Merge into main"}
            onClick={() => mergeMutation.mutate()}
          >
            <GitMergeIcon className="size-3" />
            {change.status === "merged" ? "Merged" : t.changes.mergeBtn}
          </Button>
        </div>
      </div>

      {/* Fail-Closed Conflict Alert Strip */}
      {isConflicted && (
        <div
          role="alert"
          className="mt-3 flex items-center gap-2 rounded-md border border-danger/25 bg-danger-subtle px-3 py-2 text-[12px] text-danger"
        >
          <AlertTriangleIcon className="size-3.5 shrink-0" />
          <span className="font-medium">Fail-Closed Conflict Gate:</span>
          <span className="text-fg-muted">{t.changes.conflictBlocked}</span>
        </div>
      )}

      {/* Sleek 36px Evidence & Verification Bar */}
      <div className="border-b border-[var(--border-chrome)]">
        <button
          type="button"
          onClick={() => setEvidenceExpanded((v) => !v)}
          aria-expanded={evidenceExpanded}
          className="flex min-h-[36px] w-full flex-wrap items-center justify-between gap-2 py-1.5 text-left text-[12px] cursor-pointer hover:text-fg"
        >
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            {attestedOk ? (
              <span className="inline-flex items-center gap-1 font-medium text-success">
                <CheckCircle2Icon className="size-3.5" />
                Verified
              </span>
            ) : isConflicted ? (
              <span className="inline-flex items-center gap-1 font-medium text-danger">
                <XCircleIcon className="size-3.5" />
                Conflicted
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 font-medium text-fg-muted">
                Unverified
              </span>
            )}
            {attestation && (
              <>
                <span className="text-fg-subtle">·</span>
                <span className="text-fg-muted">Ed25519 signed</span>
                <span className="text-fg-subtle">·</span>
                <span className={attestation.egress_hosts.length === 0 ? "text-fg-muted" : "text-warning"}>
                  {egressLabel}
                </span>
              </>
            )}
            {change.smoke_ms !== null && change.smoke_ms !== undefined && (
              <>
                <span className="text-fg-subtle">·</span>
                <span className="font-mono text-[11.5px] text-fg-muted">
                  {change.smoke_ms}ms workerd smoke
                </span>
              </>
            )}
            <span className="text-fg-subtle">·</span>
            <span className="font-mono text-[11.5px] tabular-nums text-fg-muted">
              {fileCount} {fileCount === 1 ? "file" : "files"} (
              <span className="text-success">+{additions}</span>{" "}
              <span className="text-danger">-{deletions}</span>)
            </span>
          </div>

          <span className="inline-flex items-center gap-1 text-[11px] text-fg-subtle">
            {evidenceExpanded ? "Hide receipt" : "Receipt"}
            {evidenceExpanded ? (
              <ChevronDownIcon className="size-3" />
            ) : (
              <ChevronRightIcon className="size-3" />
            )}
          </span>
        </button>

        {evidenceExpanded && attestation && (
          <div className="mb-3 grid grid-cols-1 gap-x-6 gap-y-1 rounded-md border border-[var(--border)] bg-bg-surface px-3 py-2.5 font-mono text-[11.5px] sm:grid-cols-2">
            <div>
              <span className="text-fg-subtle">key_id: </span>
              <span className="text-fg">{attestation.key_id}</span>
            </div>
            <div>
              <span className="text-fg-subtle">signature: </span>
              <span className="text-success">{shortSha(attestation.signature_hex, 24)}…</span>
            </div>
            <div className="truncate">
              <span className="text-fg-subtle">template: </span>
              <span className="text-fg-muted">{attestation.template_digest}</span>
            </div>
            <div className="truncate">
              <span className="text-fg-subtle">egress: </span>
              <span className="text-fg-muted">
                {attestation.egress_hosts.length === 0
                  ? "0 hosts (air-gapped)"
                  : attestation.egress_hosts.join(", ")}
              </span>
            </div>
          </div>
        )}
      </div>

      {/* 2-Column Editorial Layout: Main Tabbed Canvas + 320px Sticky Inspector Rail */}
      <div className="forge-mr-grid mt-4">
        {/* Left Main Canvas */}
        <div className="min-w-0">
          <div className="forge-tabs mb-4" role="tablist" aria-label="Change views">
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "diff"}
              onClick={() => setActiveTab("diff")}
              className="forge-tab"
            >
              <FileDiffIcon className="size-3.5" />
              <span>Diff</span>
              <span className="font-mono text-[11px] text-fg-subtle">{fileCount}</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "preview"}
              onClick={() => setActiveTab("preview")}
              className="forge-tab"
            >
              <GlobeIcon className="size-3.5" />
              <span>Live Preview</span>
              {previewUrl && <span className="size-1.5 rounded-full bg-success" />}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "timeline"}
              onClick={() => setActiveTab("timeline")}
              className="forge-tab"
            >
              <HistoryIcon className="size-3.5" />
              <span>Timeline &amp; Trace</span>
              {attempts.length > 0 && (
                <span className="font-mono text-[11px] text-fg-subtle">{attempts.length}</span>
              )}
            </button>
          </div>

          {/* Tab 1 (Default): Code Diff immediately above the fold */}
          {activeTab === "diff" && (
            <div>
              {detail.patch_diff ? (
                <UnifiedDiffViewer diff={detail.patch_diff} />
              ) : (
                <div className="py-10 text-center text-xs text-fg-subtle">
                  No inline patch diff available for this change.
                </div>
              )}
            </div>
          )}

          {/* Tab 2: Live Preview with macOS Browser Chrome + Inline Distill & Deploy */}
          {activeTab === "preview" && (
            <div className="space-y-4">
              {/* Browser Frame */}
              <div className="overflow-hidden rounded-lg border border-[var(--border)] bg-bg-surface shadow-[var(--surface-sheen)]">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-chrome)] bg-bg-sidebar px-3 py-2">
                  <div className="flex items-center gap-1.5">
                    <span className="size-2.5 rounded-full bg-fg-subtle/30" />
                    <span className="size-2.5 rounded-full bg-fg-subtle/30" />
                    <span className="size-2.5 rounded-full bg-fg-subtle/30" />
                  </div>

                  <div className="flex min-w-0 flex-1 items-center justify-center px-2">
                    <div className="flex max-w-md min-w-0 flex-1 items-center justify-between gap-2 rounded bg-bg px-2.5 py-1 font-mono text-[11.5px] text-fg-muted border border-[var(--border-chrome)]">
                      <span className="truncate">
                        {previewUrl ?? "No preview URL provisioned"}
                      </span>
                      {previewUrl && (
                        <a
                          href={previewUrl}
                          target="_blank"
                          rel="noreferrer"
                          className="shrink-0 text-fg-subtle hover:text-fg"
                          aria-label="Open preview in new tab"
                        >
                          <ExternalLinkIcon className="size-3" />
                        </a>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    <span className="font-mono text-[11px] text-info">{isolationTierLabel}</span>
                    {previewUrl && (
                      <Button
                        size="xs"
                        variant="ghost"
                        onClick={() => setShowIframe((v) => !v)}
                      >
                        <EyeIcon className="size-3" />
                        {showIframe ? "Hide" : "Mount"}
                      </Button>
                    )}
                  </div>
                </div>

                {previewUrl && showIframe ? (
                  <iframe
                    title={`Live preview for ${change.change_id}`}
                    src={previewUrl}
                    sandbox="allow-scripts allow-forms"
                    className="h-72 w-full bg-bg"
                  />
                ) : (
                  <div className="flex flex-col items-center justify-center gap-2 px-6 py-12 text-center">
                    <GlobeIcon className="size-5 text-fg-subtle" />
                    <div className="text-[12.5px] font-medium text-fg">
                      {previewUrl
                        ? "Scale-to-Zero live preview ready"
                        : "No preview environment provisioned"}
                    </div>
                    <p className="max-w-sm text-[11.5px] text-fg-subtle">
                      {previewUrl
                        ? `Wakes automatically on request inside ${isolationTierLabel}. Click Mount to embed or open externally.`
                        : "Resolve conflicts or run verification to provision a Scale-to-Zero preview."}
                    </p>
                  </div>
                )}
              </div>

              {/* Inline Distill & Deploy Bar */}
              <div className="forge-surface p-3.5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-[12.5px] font-medium text-fg">
                    Distill &amp; Deploy
                  </span>
                  <div className="forge-segmented" role="group" aria-label="Deploy mode">
                    {(
                      [
                        { id: "isolate", label: "L3 → L0 Distill" },
                        { id: "service", label: "Service" },
                        { id: "auto", label: "Auto" },
                      ] as const
                    ).map((opt) => (
                      <button
                        key={opt.id}
                        type="button"
                        data-active={deployMode === opt.id ? "true" : undefined}
                        onClick={() => setDeployMode(opt.id)}
                        className="forge-segmented-btn"
                      >
                        {opt.label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 items-end">
                  <div className="space-y-1">
                    <label htmlFor="preview-domain" className="text-[11px] text-fg-subtle">
                      Custom Domain
                    </label>
                    <Input
                      id="preview-domain"
                      value={deployDomain}
                      onChange={(e) => setDeployDomain(e.target.value)}
                      placeholder="shop.mabox.dev"
                      className="font-mono text-xs"
                    />
                  </div>

                  <div className="space-y-1">
                    <div className="flex items-center justify-between text-[11px]">
                      <label htmlFor="preview-canary" className="text-fg-subtle">
                        Canary Traffic
                      </label>
                      <span className="font-mono text-fg">{canaryPct}%</span>
                    </div>
                    <input
                      id="preview-canary"
                      type="range"
                      min={1}
                      max={100}
                      value={canaryPct}
                      onChange={(e) => setCanaryPct(Number(e.target.value))}
                      className="w-full accent-[var(--brand)] cursor-pointer"
                    />
                  </div>

                  <div className="flex items-center justify-between gap-2">
                    <label className="flex items-center gap-1.5 text-[11.5px] text-fg-muted cursor-pointer">
                      <input
                        type="checkbox"
                        checked={deployProd}
                        onChange={(e) => setDeployProd(e.target.checked)}
                        className="size-3.5 accent-[var(--brand)]"
                      />
                      <span className="font-mono">--prod</span>
                    </label>
                    <Button
                      size="xs"
                      disabled={isConflicted || !binding?.sandbox_id}
                      loading={deployMutation.isPending}
                      onClick={() => deployMutation.mutate()}
                    >
                      <RocketIcon className="size-3" />
                      Deploy
                    </Button>
                  </div>
                </div>

                {lastDeploy && (
                  <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border-chrome)] pt-2.5 font-mono text-[11.5px] text-success">
                    <span>
                      Promoted {lastDeploy.promotion.service_id} @ {lastDeploy.promotion.revision_id}{" "}
                      ({lastDeploy.promotion.traffic_weight_pct}%)
                    </span>
                    <span className="text-fg-muted">{lastDeploy.promotion.url}</span>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Tab 3: Timeline & Trace */}
          {activeTab === "timeline" && (
            <div className="space-y-4">
              {trajectoryQuery.data ? (
                <div className="relative pl-5 space-y-4 before:absolute before:top-2 before:bottom-2 before:left-[6px] before:w-px before:bg-[var(--border-chrome)]">
                  {trajectoryQuery.data.trajectory.tree.map((node) => (
                    <div key={node.attempt_id} className="relative space-y-2">
                      <span
                        className={cn(
                          "absolute top-1.5 -left-[18px] size-2.5 rounded-full border-2 border-bg",
                          node.selected
                            ? "bg-success"
                            : node.verifier_passed
                              ? "bg-info"
                              : "bg-danger",
                        )}
                      />
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-[12.5px] font-medium text-fg">
                            {node.harness_ref}
                          </span>
                          <span className="font-mono text-[11px] text-fg-subtle">
                            {node.selected ? "winner" : node.verifier_passed ? "verified" : "failed"}
                          </span>
                        </div>
                        <span
                          className={cn(
                            "font-mono text-[11.5px]",
                            node.verifier_passed ? "text-success" : "text-danger",
                          )}
                        >
                          exit {node.verifier_exit_code ?? "?"}
                        </span>
                      </div>

                      {node.tool_io.map((evt) => (
                        <div
                          key={`${node.attempt_id}-${evt.seq}`}
                          className="rounded-md border border-[var(--border-chrome)] bg-bg-surface px-3 py-2 font-mono text-[11.5px]"
                        >
                          <div className="flex items-center justify-between gap-2 text-fg">
                            <span className="truncate">{evt.input_summary}</span>
                            <span
                              className={cn(
                                "shrink-0",
                                evt.exit_code === 0 ? "text-success" : "text-danger",
                              )}
                            >
                              exit {evt.exit_code ?? "—"}
                            </span>
                          </div>
                          <div className="mt-1 text-fg-muted">{evt.output_summary}</div>
                        </div>
                      ))}
                    </div>
                  ))}
                </div>
              ) : attempts.length > 0 ? (
                <div className="forge-hairline-list">
                  {attempts.map((att) => (
                    <div
                      key={att.attempt_id}
                      className="forge-hairline-row flex items-center justify-between gap-3 py-2.5 text-[12px]"
                    >
                      <div className="flex items-center gap-2">
                        <span
                          className={cn(
                            "size-1.5 rounded-full",
                            att.verifier_exit_code === 0 ? "bg-success" : "bg-danger",
                          )}
                        />
                        <span className="font-mono font-medium text-fg">{att.harness_ref}</span>
                        <span className="text-fg-subtle">
                          {att.verifier_summary ?? att.status}
                        </span>
                      </div>
                      <span className="font-mono text-[11.5px] text-fg-muted">
                        {formatDuration(att.duration_ms)}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="py-8 text-center text-xs text-fg-subtle">
                  No agent timeline recorded for this change yet.
                </div>
              )}
            </div>
          )}
        </div>

        {/* Right Sticky Inspector Rail (320px, clean hairline dividers — NO nested boxes) */}
        <aside className="forge-inspector-rail" aria-label="Change inspector">
          {/* 1. Stack Graph */}
          <div className="forge-inspector-section">
            <h2 className="forge-section-label mb-2.5">Stack</h2>
            <div className="relative pl-5 space-y-2">
              {/* Vertical rail */}
              <svg
                className="pointer-events-none absolute top-2 left-[5px] h-[calc(100%-16px)] w-3"
                aria-hidden="true"
              >
                <line
                  x1="3"
                  y1="0"
                  x2="3"
                  y2="100%"
                  stroke="var(--border-strong)"
                  strokeWidth="1.5"
                />
              </svg>

              {/* Base main node */}
              <div className="relative flex items-center gap-2 text-[12px] text-fg-subtle">
                <span className="absolute -left-[15px] size-2 rounded-full bg-fg-subtle" />
                <span className="font-mono">main</span>
                <span className="font-mono text-[11px]">
                  {shortSha(change.base_commit_sha, 7)}
                </span>
              </div>

              {stackChain.map((node) => {
                const isCurrent = node.change_id === change.change_id;
                return (
                  <div key={node.change_id} className="relative flex items-center gap-2">
                    <span
                      className={cn(
                        "absolute -left-[16px] size-2.5 rounded-full border-2 border-bg",
                        isCurrent
                          ? "bg-fg"
                          : node.status === "ready"
                            ? "bg-success"
                            : node.status === "queued"
                              ? "bg-warning"
                              : "bg-fg-subtle",
                      )}
                    />
                    <Link
                      to={`/changes/${encodeURIComponent(node.change_id)}`}
                      className={cn(
                        "flex min-w-0 flex-1 items-baseline gap-1.5 text-[12px] no-underline",
                        isCurrent ? "font-medium text-fg" : "text-fg-muted hover:text-fg",
                      )}
                    >
                      <span className="shrink-0 font-mono text-[11.5px] text-fg-subtle">
                        {node.pr_number ? `#${node.pr_number}` : shortId(node.change_id, 8)}
                      </span>
                      <span className="truncate">{resolveChangeTitle(node)}</span>
                    </Link>
                  </div>
                );
              })}
            </div>

            {lastMerge && (
              <div className="mt-2.5 font-mono text-[11px] text-success">
                Merged · main v{lastMerge.main_ref_version} · {shortSha(lastMerge.merged_commit_sha, 7)}
              </div>
            )}
          </div>

          {/* 2. Deployment */}
          <div className="forge-inspector-section space-y-2.5">
            <div className="flex items-center justify-between">
              <h2 className="forge-section-label">Deployment</h2>
              <span className="font-mono text-[11px] text-info">{isolationTierLabel}</span>
            </div>

            {previewUrl ? (
              <a
                href={previewUrl}
                target="_blank"
                rel="noreferrer"
                className="flex items-center justify-between gap-1.5 font-mono text-[11.5px] text-fg-muted no-underline hover:text-fg"
              >
                <span className="truncate">{previewUrl.replace(/^https?:\/\//, "")}</span>
                <ExternalLinkIcon className="size-3 shrink-0 text-fg-subtle" />
              </a>
            ) : (
              <div className="text-[11.5px] text-fg-subtle">No preview deployed</div>
            )}

            <div className="flex items-center gap-2">
              <SelectInput
                aria-label="Inspector deploy mode"
                value={deployMode}
                onChange={(e) => setDeployMode(e.target.value as DeployMode)}
                className="h-7 text-[11.5px]"
              >
                <option value="isolate">L3 → L0 Distill</option>
                <option value="service">Service (L2/L3)</option>
                <option value="auto">Auto</option>
              </SelectInput>
              <Button
                size="xs"
                variant="outline"
                disabled={isConflicted || !binding?.sandbox_id}
                loading={deployMutation.isPending}
                onClick={() => deployMutation.mutate()}
                aria-label="Deploy revision"
              >
                Deploy
              </Button>
            </div>

            <div className="flex items-center gap-2 text-[11px] text-fg-subtle">
              <span>Canary</span>
              <input
                type="range"
                aria-label="Canary weight"
                min={1}
                max={100}
                value={canaryPct}
                onChange={(e) => setCanaryPct(Number(e.target.value))}
                className="flex-1 accent-[var(--brand)] cursor-pointer"
              />
              <span className="w-8 text-right font-mono text-fg tabular-nums">{canaryPct}%</span>
            </div>

            {lastDeploy && (
              <div className="font-mono text-[11px] text-success">
                Promoted {lastDeploy.promotion.service_id} @ {lastDeploy.promotion.revision_id}
              </div>
            )}
          </div>

          {/* 3. Local Checkout (3-way segmented pill: ACP | git | live) */}
          <div className="forge-inspector-section space-y-2.5">
            <div className="flex items-center justify-between">
              <h2 className="forge-section-label">Local Checkout</h2>
              <div className="forge-segmented" role="group" aria-label="Checkout command mode">
                {(["acp", "git", "live"] as CheckoutMode[]).map((m) => (
                  <button
                    key={m}
                    type="button"
                    data-active={checkoutMode === m ? "true" : undefined}
                    onClick={() => setCheckoutMode(m)}
                    className="forge-segmented-btn font-mono"
                  >
                    {m === "acp" ? "ACP" : m}
                  </button>
                ))}
              </div>
            </div>

            <button
              type="button"
              onClick={() => void copyText(`checkout-${checkoutMode}`, checkoutCommands[checkoutMode])}
              title={`Copy: ${checkoutCommands[checkoutMode]}`}
              className="flex w-full items-center justify-between gap-2 rounded-md border border-[var(--border)] bg-bg-code px-2.5 py-1.5 text-left font-mono text-[11.5px] text-fg hover:border-[var(--border-strong)] cursor-pointer"
            >
              <span className="min-w-0 truncate">{checkoutCommands[checkoutMode]}</span>
              {copiedKey === `checkout-${checkoutMode}` ? (
                <CheckIcon className="size-3 shrink-0 text-success" />
              ) : (
                <CopyIcon className="size-3 shrink-0 text-fg-subtle" />
              )}
            </button>

            {attachQuery.data && checkoutMode === "acp" && (
              <div className="truncate font-mono text-[11px] text-fg-subtle">
                sandbox {attachQuery.data.sandbox_id}
              </div>
            )}
          </div>

          {/* 4. Attestation */}
          <div className="forge-inspector-section space-y-2">
            <div className="flex items-center justify-between">
              <h2 className="forge-section-label">Attestation</h2>
              {attestedOk && (
                <span className="inline-flex items-center gap-1 text-[11px] text-success">
                  <ShieldCheckIcon className="size-3" />
                  Ed25519
                </span>
              )}
            </div>

            {attestation ? (
              <>
                <dl className="space-y-1">
                  <div className="forge-kv-row">
                    <dt>Key ID</dt>
                    <dd className="font-mono text-[11.5px]" title={attestation.key_id}>
                      {attestation.key_id}
                    </dd>
                  </div>
                  <div className="forge-kv-row">
                    <dt>Digest</dt>
                    <dd className="font-mono text-[11.5px]" title={attestation.template_digest}>
                      {shortSha(attestation.template_digest, 18)}
                    </dd>
                  </div>
                  <div className="forge-kv-row">
                    <dt>Egress</dt>
                    <dd className="font-mono text-[11.5px]">
                      {attestation.egress_hosts.length === 0
                        ? "0 hosts (air-gapped)"
                        : attestation.egress_hosts.join(", ")}
                    </dd>
                  </div>
                </dl>

                {binding?.verified_checkpoint_id && (
                  <button
                    type="button"
                    onClick={() =>
                      void copyText(
                        "fork-cp",
                        `mabox fork --checkpoint ${binding.verified_checkpoint_id}`,
                      )
                    }
                    className="mt-1 flex w-full items-center justify-between gap-2 rounded-md border border-[var(--border)] bg-bg-code px-2.5 py-1.5 text-left font-mono text-[11px] text-fg-muted hover:border-[var(--border-strong)] hover:text-fg cursor-pointer"
                    title="Copy forkable verified checkpoint command"
                  >
                    <span className="truncate">
                      mabox fork --checkpoint {binding.verified_checkpoint_id}
                    </span>
                    {copiedKey === "fork-cp" ? (
                      <CheckIcon className="size-3 shrink-0 text-success" />
                    ) : (
                      <CopyIcon className="size-3 shrink-0 text-fg-subtle" />
                    )}
                  </button>
                )}
              </>
            ) : (
              <div className="text-[11.5px] text-fg-subtle">
                No signed attestation for this revision.
              </div>
            )}
          </div>
        </aside>
      </div>
    </div>
  );
}
