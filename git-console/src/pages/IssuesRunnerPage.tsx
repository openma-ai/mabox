import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CheckCircle2Icon,
  CpuIcon,
  ExternalLinkIcon,
  PlayIcon,
  ShieldCheckIcon,
  TrophyIcon,
  XCircleIcon,
} from "lucide-react";
import { Link } from "react-router";
import { toast } from "sonner";

import { OfflineDemoBanner } from "@/components/OfflineDemoBanner";
import { StatusPill, TagPill } from "@/components/StatusPill";
import { Button } from "@/components/ui/button";
import { Field, Input, SelectInput, Textarea } from "@/components/ui/input";
import { maboxGitApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { formatRelativeTime, shortSha } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import type { Attempt, RunIssueResponse } from "@/lib/types";
import { cn } from "@/lib/utils";

const HARNESS_CATALOG = ["codex", "claude-code", "openma", "gemini", "pi"] as const;

export function IssuesRunnerPage() {
  const { t } = useI18n();
  const { settings } = useConnection();
  const queryClient = useQueryClient();

  const mirrorsQuery = useQuery({
    queryKey: ["mirrors", settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.listMirrors(signal),
  });

  const changesQuery = useQuery({
    queryKey: ["changes", settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.listChanges(undefined, signal),
  });

  const mirrors = mirrorsQuery.data?.mirrors ?? [];
  const [selectedRepo, setSelectedRepo] = useState("");
  const [issueId, setIssueId] = useState("issue/108");
  const [prompt, setPrompt] = useState("");
  const [selectedHarnesses, setSelectedHarnesses] = useState<string[]>([
    "codex",
    "claude-code",
    "gemini",
  ]);
  const [verify, setVerify] = useState(true);
  const [latestRun, setLatestRun] = useState<RunIssueResponse | null>(null);

  const effectiveRepo = selectedRepo || mirrors[0]?.repo_id || "acme/shop";

  const toggleHarness = (h: string) => {
    setSelectedHarnesses((prev) =>
      prev.includes(h) ? prev.filter((item) => item !== h) : [...prev, h],
    );
  };

  const runMutation = useMutation({
    mutationFn: () =>
      maboxGitApi.runIssue({
        repo_id: effectiveRepo,
        issue_id: issueId.trim() || "issue/1",
        harnesses: selectedHarnesses,
        verify,
        prompt: prompt.trim() || undefined,
      }),
    onSuccess: (res) => {
      setLatestRun(res);
      toast.success(
        `Completed ${res.attempts.length}-way run on ${res.base_template_id}`,
      );
      void queryClient.invalidateQueries({ queryKey: ["changes"] });
      void queryClient.invalidateQueries({ queryKey: ["trajectories"] });
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : "Issue run failed");
    },
  });

  // Show latest run attempts, or fallback to latest change with multi-harness attempts
  const recentChangeWithAttempts = (changesQuery.data?.changes ?? []).find(
    (c) => (c.attempts?.length ?? 0) > 0,
  );
  const displayedAttempts: Attempt[] =
    latestRun?.attempts ?? recentChangeWithAttempts?.attempts ?? [];
  const displayedChangeId = latestRun?.change.change_id ?? recentChangeWithAttempts?.change_id;
  const displayedWinnerId =
    latestRun?.selected_attempt_id ??
    displayedAttempts.find((a) => a.status === "selected")?.attempt_id ??
    null;

  return (
    <div className="console-dashboard-layout">
      <div className="console-dashboard-intro">
        <h1>{t.issues.title}</h1>
        <p>{t.issues.subtitle}</p>
      </div>

      {mirrorsQuery.isError && <OfflineDemoBanner error={mirrorsQuery.error} />}

      {/* Launch Form */}
      <section className="console-panel">
        <div className="console-panel-header">
          <div>
            <div className="console-panel-title">Best-of-N Parallel Exploration Launcher</div>
            <div className="console-panel-description">
              Mounts orthogonal HarnessCatalog read-only packages onto one warm main Golden Snapshot.
            </div>
          </div>
          <TagPill mono>POST /v1/issues/{"{id}"}/run</TagPill>
        </div>

        <form
          className="console-panel-content p-4 space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            if (selectedHarnesses.length === 0) {
              toast.error("Select at least one harness");
              return;
            }
            runMutation.mutate();
          }}
        >
          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <Field label="Target Living Repo">
              <SelectInput
                aria-label="Target Living Repo"
                value={effectiveRepo}
                onChange={(e) => setSelectedRepo(e.target.value)}
              >
                {mirrors.length === 0 ? (
                  <option value="acme/shop">acme/shop</option>
                ) : (
                  mirrors.map((m) => (
                    <option key={m.repo_id} value={m.repo_id}>
                      {m.repo_id} ({m.main_template_id ?? "unbaked"})
                    </option>
                  ))
                )}
              </SelectInput>
            </Field>

            <Field label="Issue ID">
              <Input
                aria-label="Issue ID"
                value={issueId}
                onChange={(e) => setIssueId(e.target.value)}
                placeholder="issue/108"
                className="font-mono text-xs"
                required
              />
            </Field>

            <Field label="Objective Verifier">
              <label className="flex h-[var(--control-h)] items-center gap-2 rounded-md border border-border-strong bg-bg-sidebar px-3 text-xs text-fg cursor-pointer">
                <input
                  type="checkbox"
                  checked={verify}
                  onChange={(e) => setVerify(e.target.checked)}
                  className="size-3.5 accent-[var(--brand)]"
                />
                <span>
                  Run <code className="font-mono">--verify</code> & sign Ed25519 receipt
                </span>
              </label>
            </Field>
          </div>

          <Field label="Task Prompt / Repro Instructions (optional)">
            <Textarea
              rows={2}
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
              placeholder="Fix cart total rounding drift in src/cart/pricing.ts and add unit tests…"
              className="text-xs"
            />
          </Field>

          <div className="space-y-1.5">
            <div className="text-xs font-medium text-fg">
              Harnesses ({selectedHarnesses.length} selected)
            </div>
            <div className="flex flex-wrap gap-2" role="group" aria-label="Harness selection">
              {HARNESS_CATALOG.map((harness) => {
                const active = selectedHarnesses.includes(harness);
                return (
                  <button
                    key={harness}
                    type="button"
                    aria-pressed={active}
                    onClick={() => toggleHarness(harness)}
                    className={cn(
                      "inline-flex h-7 items-center gap-1.5 rounded-md border px-2.5 font-mono text-xs transition-colors cursor-pointer",
                      active
                        ? "border-fg/45 bg-[var(--pill-active-bg)] font-medium text-fg"
                        : "border-[var(--pill-border)] bg-[var(--pill-bg)] text-fg-muted hover:text-fg",
                    )}
                  >
                    <CpuIcon className="size-3" />
                    {harness}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex justify-end">
            <Button
              type="submit"
              disabled={selectedHarnesses.length === 0}
              loading={runMutation.isPending}
              loadingLabel={t.issues.running}
            >
              <PlayIcon className="size-3.5" />
              {t.issues.launch}
            </Button>
          </div>
        </form>
      </section>

      {/* Best-of-N Side-by-Side Attempt Comparison Grid */}
      <section className="console-panel">
        <div className="console-panel-header">
          <div>
            <div className="console-panel-title">Best-of-N Attempt Comparison</div>
            <div className="console-panel-description">
              Winning attempt promotes to Evidence-First MR; failed siblings stay preserved for GRPO / DPO.
            </div>
          </div>
          {displayedChangeId && (
            <Link to={`/changes/${encodeURIComponent(displayedChangeId)}`}>
              <Button size="sm" variant="outline">
                <ExternalLinkIcon className="size-3.5" />
                Open Resulting MR
              </Button>
            </Link>
          )}
        </div>

        <div className="console-panel-content p-4">
          {displayedAttempts.length === 0 ? (
            <div className="py-8 text-center text-xs text-fg-subtle">
              Launch a multi-harness run above to compare Best-of-N attempts side by side.
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
              {displayedAttempts.map((att) => {
                const isWinner =
                  att.attempt_id === displayedWinnerId || att.status === "selected";
                const passed = att.verifier_exit_code === 0;
                return (
                  <div
                    key={att.attempt_id}
                    data-attempt-harness={att.harness_ref}
                    className={cn(
                      "rounded-lg border p-3.5 space-y-2.5 bg-bg-sidebar",
                      isWinner
                        ? "border-success/45 shadow-[0_0_0_1px_rgba(52,211,153,0.18)]"
                        : "border-[var(--border-chrome)]",
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-sm font-semibold text-fg">
                          {att.harness_ref}
                        </span>
                        <StatusPill status={att.status} />
                      </div>
                      {isWinner && (
                        <TagPill className="border-success/30 bg-success-subtle text-success">
                          <TrophyIcon className="size-3" />
                          Winner
                        </TagPill>
                      )}
                    </div>

                    <div className="space-y-1 text-xs text-fg-muted">
                      <div className="flex items-center justify-between">
                        <span>Verifier</span>
                        <span
                          className={cn(
                            "inline-flex items-center gap-1 font-mono font-medium",
                            passed ? "text-success" : "text-danger",
                          )}
                        >
                          {passed ? (
                            <CheckCircle2Icon className="size-3" />
                          ) : (
                            <XCircleIcon className="size-3" />
                          )}
                          {passed ? "PASS (exit 0)" : `FAIL (exit ${att.verifier_exit_code ?? "?"})`}
                        </span>
                      </div>
                      <div className="flex items-center justify-between">
                        <span>Commit SHA</span>
                        <code className="font-mono text-fg">{shortSha(att.head_commit_sha, 10)}</code>
                      </div>
                      <div className="flex items-center justify-between">
                        <span>Sandbox</span>
                        <code className="font-mono text-[11px]">{att.sandbox_id}</code>
                      </div>
                      <div className="flex items-center justify-between">
                        <span>Attestation</span>
                        {att.attestation ? (
                          <span className="inline-flex items-center gap-1 font-mono text-[11px] text-success">
                            <ShieldCheckIcon className="size-3" />
                            {att.attestation.key_id}
                          </span>
                        ) : (
                          <span className="text-fg-subtle">—</span>
                        )}
                      </div>
                      {att.projected_git_ref && (
                        <div className="flex items-center justify-between">
                          <span>Live Ref</span>
                          <code className="font-mono text-[11px] text-info">
                            {att.projected_git_ref}
                          </code>
                        </div>
                      )}
                      <div className="flex items-center justify-between text-[11px] text-fg-subtle">
                        <span>Started</span>
                        <span>{formatRelativeTime(att.created_at_ms)}</span>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
