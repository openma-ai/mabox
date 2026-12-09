import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowUpRightIcon,
  CheckCircle2Icon,
  ClockIcon,
  PlayIcon,
  RadioIcon,
  TrophyIcon,
  XCircleIcon,
} from "lucide-react";
import { Link } from "react-router";
import { toast } from "sonner";

import { OfflineDemoBanner } from "@/components/OfflineDemoBanner";
import { Button } from "@/components/ui/button";
import { maboxGitApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { formatDuration, shortSha } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import { useRepoScope } from "@/lib/repo-scope";
import type { Attempt, RunIssueResponse } from "@/lib/types";
import { cn } from "@/lib/utils";

const HARNESS_CATALOG = ["codex", "claude-code", "openma", "gemini", "pi"] as const;

export function IssuesRunnerPage() {
  const { t } = useI18n();
  const { settings } = useConnection();
  const { activeRepo } = useRepoScope();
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
  const [selectedOverrideId, setSelectedOverrideId] = useState<string | null>(null);

  const effectiveRepo = selectedRepo || activeRepo || mirrors[0]?.repo_id || "acme/shop";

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
      setSelectedOverrideId(null);
      toast.success(`Completed ${res.attempts.length}-way run on ${res.base_template_id}`);
      void queryClient.invalidateQueries({ queryKey: ["changes"] });
      void queryClient.invalidateQueries({ queryKey: ["trajectories"] });
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : "Issue run failed");
    },
  });

  const recentChangeWithAttempts = (changesQuery.data?.changes ?? []).find(
    (c) => (c.attempts?.length ?? 0) > 0,
  );
  const displayedAttempts: Attempt[] =
    latestRun?.attempts ?? recentChangeWithAttempts?.attempts ?? [];
  const displayedChangeId = latestRun?.change.change_id ?? recentChangeWithAttempts?.change_id;
  const displayedRepo = latestRun?.change.repo_id ?? recentChangeWithAttempts?.repo_id ?? effectiveRepo;
  const displayedWinnerId =
    selectedOverrideId ??
    latestRun?.selected_attempt_id ??
    displayedAttempts.find((a) => a.status === "selected")?.attempt_id ??
    null;

  return (
    <div className="forge-page">
      {/* Compact Header */}
      <div className="forge-page-header">
        <div className="flex items-baseline gap-3">
          <h1 className="forge-page-title">{t.issues.title}</h1>
          <span className="text-[12px] text-fg-subtle">
            Best-of-N parallel harnesses on a shared warm snapshot
          </span>
        </div>
      </div>

      {mirrorsQuery.isError && <OfflineDemoBanner error={mirrorsQuery.error} />}

      {/* Sleek Command-Bar Composer */}
      <form
        className="forge-surface mt-4 overflow-hidden"
        onSubmit={(e) => {
          e.preventDefault();
          if (selectedHarnesses.length === 0) {
            toast.error("Select at least one harness");
            return;
          }
          runMutation.mutate();
        }}
      >
        {/* Top Inline Metadata Strip */}
        <div className="flex flex-wrap items-center gap-3 border-b border-[var(--border-chrome)] px-3.5 py-2">
          <select
            aria-label="Target Living Repo"
            value={effectiveRepo}
            onChange={(e) => setSelectedRepo(e.target.value)}
            className="h-6 rounded border border-[var(--border)] bg-bg px-2 font-mono text-[12px] text-fg focus:border-[var(--border-strong)] focus:outline-none cursor-pointer"
          >
            {mirrors.length === 0 ? (
              <option value="acme/shop">acme/shop</option>
            ) : (
              mirrors.map((m) => (
                <option key={m.repo_id} value={m.repo_id}>
                  {m.repo_id}
                </option>
              ))
            )}
          </select>

          <input
            aria-label="Issue ID"
            value={issueId}
            onChange={(e) => setIssueId(e.target.value)}
            placeholder="issue/108"
            required
            className="h-6 w-36 rounded border border-[var(--border)] bg-bg px-2 font-mono text-[12px] text-fg placeholder:text-fg-subtle focus:border-[var(--border-strong)] focus:outline-none"
          />

          <label className="ml-auto flex items-center gap-1.5 text-[12px] text-fg-muted cursor-pointer">
            <input
              type="checkbox"
              checked={verify}
              onChange={(e) => setVerify(e.target.checked)}
              className="size-3.5 accent-[var(--brand)]"
            />
            <span className="font-mono text-[11.5px]">--verify</span>
          </label>
        </div>

        {/* Prompt Input */}
        <textarea
          rows={2}
          aria-label="Task prompt"
          value={prompt}
          onChange={(e) => setPrompt(e.target.value)}
          placeholder="Describe the fix or paste reproduction steps…"
          className="w-full resize-none bg-transparent px-3.5 py-2.5 text-[13px] text-fg placeholder:text-fg-subtle focus:outline-none"
        />

        {/* Bottom Harness Chips + Launch CTA */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border-chrome)] bg-bg-sidebar/60 px-3.5 py-2">
          <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Harness selection">
            {HARNESS_CATALOG.map((harness) => {
              const active = selectedHarnesses.includes(harness);
              return (
                <button
                  key={harness}
                  type="button"
                  aria-pressed={active}
                  onClick={() => toggleHarness(harness)}
                  className={cn(
                    "inline-flex h-6 items-center gap-1.5 rounded px-2 font-mono text-[11.5px] transition-colors cursor-pointer",
                    active
                      ? "bg-fg text-bg font-medium"
                      : "text-fg-muted hover:bg-[var(--surface-row-hover)] hover:text-fg",
                  )}
                >
                  {harness}
                </button>
              );
            })}
          </div>

          <Button
            type="submit"
            size="xs"
            disabled={selectedHarnesses.length === 0}
            loading={runMutation.isPending}
            loadingLabel={t.issues.running}
          >
            <PlayIcon className="size-3" />
            {t.issues.launch}
          </Button>
        </div>
      </form>

      {/* 3-Column Agent Arena */}
      <section className="mt-7" aria-label="Agent Arena">
        <div className="flex items-center justify-between border-b border-[var(--border-chrome)] pb-2.5">
          <div className="flex items-baseline gap-2.5">
            <h2 className="forge-section-label">Agent Arena</h2>
            {displayedAttempts.length > 0 && (
              <span className="font-mono text-[11.5px] text-fg-subtle">
                {displayedAttempts.filter((a) => a.verifier_exit_code === 0).length}/
                {displayedAttempts.length} verified
              </span>
            )}
          </div>
          {displayedChangeId && (
            <Link
              to={`/changes/${encodeURIComponent(displayedChangeId)}`}
              className="inline-flex items-center gap-1 text-[12px] font-medium text-fg no-underline hover:underline"
            >
              Open MR
              <ArrowUpRightIcon className="size-3.5" />
            </Link>
          )}
        </div>

        {displayedAttempts.length === 0 ? (
          <div className="py-12 text-center text-xs text-fg-subtle">
            Select harnesses above and launch a run to compare attempts side by side.
          </div>
        ) : (
          <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
            {displayedAttempts.map((att) => {
              const isWinner = att.attempt_id === displayedWinnerId;
              const passed = att.verifier_exit_code === 0;
              const topBarClass = isWinner
                ? "border-t-2 border-t-success"
                : passed
                  ? "border-t-2 border-t-[var(--border-strong)]"
                  : "border-t-2 border-t-danger/70";

              return (
                <div
                  key={att.attempt_id}
                  data-attempt-harness={att.harness_ref}
                  className={cn(
                    "flex flex-col justify-between rounded-lg border border-[var(--border)] bg-bg-surface shadow-[var(--surface-sheen)]",
                    topBarClass,
                  )}
                >
                  <div className="p-3.5 space-y-3">
                    {/* Card Header: Harness + Status + Elapsed Time */}
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="font-mono text-[13px] font-semibold text-fg">
                          {att.harness_ref}
                        </span>
                        {isWinner ? (
                          <span className="inline-flex items-center gap-1 text-[11.5px] font-medium text-success">
                            <TrophyIcon className="size-3" />
                            Winner
                          </span>
                        ) : passed ? (
                          <span className="text-[11.5px] text-fg-muted">Verified</span>
                        ) : (
                          <span className="text-[11.5px] text-danger">Failed</span>
                        )}
                      </div>

                      <span className="inline-flex items-center gap-1 font-mono text-[11.5px] text-fg-subtle tabular-nums">
                        <ClockIcon className="size-3" />
                        {formatDuration(att.duration_ms ?? 12_400)}
                      </span>
                    </div>

                    {/* Verifier Result Line */}
                    <div
                      className={cn(
                        "flex items-start gap-2 rounded-md px-2.5 py-2 font-mono text-[11.5px]",
                        passed
                          ? "bg-success-subtle text-success"
                          : "bg-danger-subtle text-danger",
                      )}
                    >
                      {passed ? (
                        <CheckCircle2Icon className="mt-0.5 size-3.5 shrink-0" />
                      ) : (
                        <XCircleIcon className="mt-0.5 size-3.5 shrink-0" />
                      )}
                      <span className="min-w-0 break-words">
                        {att.verifier_summary ??
                          (passed ? "12/12 passed" : `Verifier exited ${att.verifier_exit_code ?? 1}`)}
                      </span>
                    </div>

                    {/* Metadata & Diffstat */}
                    <div className="flex items-center justify-between text-[11.5px] font-mono">
                      <span className="text-fg-subtle">
                        {shortSha(att.head_commit_sha, 7)}
                      </span>
                      {att.additions !== undefined && att.additions !== null && (
                        <span className="tabular-nums">
                          <span className="text-success">+{att.additions}</span>{" "}
                          <span className="text-danger">-{att.deletions ?? 0}</span>
                        </span>
                      )}
                    </div>

                    {att.projected_git_ref && (
                      <Link
                        to={`/refs?repo=${encodeURIComponent(displayedRepo)}&ref=${encodeURIComponent(att.projected_git_ref)}`}
                        className="flex items-center gap-1.5 truncate font-mono text-[11px] text-fg-muted no-underline hover:text-info"
                      >
                        <RadioIcon className="size-3 shrink-0 text-info" />
                        <span className="truncate">{att.projected_git_ref}</span>
                      </Link>
                    )}
                  </div>

                  {/* Card Footer Action */}
                  <div className="flex items-center justify-between border-t border-[var(--border-chrome)] px-3.5 py-2">
                    <span className="truncate font-mono text-[11px] text-fg-subtle">
                      {att.sandbox_id}
                    </span>
                    {isWinner && displayedChangeId ? (
                      <Link
                        to={`/changes/${encodeURIComponent(displayedChangeId)}`}
                        className="no-underline"
                      >
                        <Button size="xs" variant="ghost">
                          Open MR
                        </Button>
                      </Link>
                    ) : (
                      <Button
                        size="xs"
                        variant="ghost"
                        disabled={!passed}
                        onClick={() => {
                          setSelectedOverrideId(att.attempt_id);
                          toast.success(`Selected ${att.harness_ref} as active candidate`);
                        }}
                      >
                        Select
                      </Button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
