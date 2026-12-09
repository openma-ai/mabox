import { useEffect, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import {
  CheckCircle2Icon,
  ChevronDownIcon,
  ChevronRightIcon,
  DownloadIcon,
  LockIcon,
  MessageSquareIcon,
  ShieldCheckIcon,
  TrophyIcon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";

import { OfflineDemoBanner } from "@/components/OfflineDemoBanner";
import { UnifiedDiffViewer } from "@/components/UnifiedDiffViewer";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, Input } from "@/components/ui/input";
import { maboxGitApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { formatRelativeTime, shortId, shortSha } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import { useRepoScope } from "@/lib/repo-scope";
import type { DatasetExportResponse, DatasetFormat } from "@/lib/types";
import { cn } from "@/lib/utils";

const FORMATS: DatasetFormat[] = ["rlvr", "dpo", "sft"];

export function TrajectoriesPage() {
  const { t } = useI18n();
  const { settings } = useConnection();
  const { activeRepo } = useRepoScope();

  const listQuery = useQuery({
    queryKey: ["trajectories", settings.endpoint, settings.demoMode, activeRepo],
    queryFn: ({ signal }) => maboxGitApi.listTrajectories(activeRepo || undefined, signal),
  });

  const allTrajectories = listQuery.data?.trajectories ?? [];
  const trajectories = activeRepo
    ? allTrajectories.filter((tr) => tr.repo_id === activeRepo)
    : allTrajectories;

  const [selectedTraceId, setSelectedTraceId] = useState<string>("");
  const [selectedAttemptIdx, setSelectedAttemptIdx] = useState<number>(0);
  const [expandedSteps, setExpandedSteps] = useState<Record<string, boolean>>({});
  const [notesOpen, setNotesOpen] = useState(false);

  // Export Modal State
  const [exportOpen, setExportOpen] = useState(false);
  const [tenantId, setTenantId] = useState("acme");
  const [formats, setFormats] = useState<DatasetFormat[]>(["rlvr", "dpo"]);
  const [since, setSince] = useState("7d");
  const [outPath, setOutPath] = useState("s3://acme-train/week-49/");
  const [exportResult, setExportResult] = useState<DatasetExportResponse | null>(null);

  useEffect(() => {
    if ((!selectedTraceId || !trajectories.some((tr) => tr.trace_id === selectedTraceId)) && trajectories.length > 0) {
      setSelectedTraceId(trajectories[0].trace_id);
      setSelectedAttemptIdx(0);
      setNotesOpen(false);
    }
  }, [selectedTraceId, trajectories]);

  const detailQuery = useQuery({
    queryKey: ["trajectory-detail", selectedTraceId, settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.getTrajectoryDetail(selectedTraceId, signal),
    enabled: Boolean(selectedTraceId),
  });

  const toggleFormat = (fmt: DatasetFormat) => {
    setFormats((prev) =>
      prev.includes(fmt) ? prev.filter((item) => item !== fmt) : [...prev, fmt],
    );
  };

  const exportMutation = useMutation({
    mutationFn: () =>
      maboxGitApi.exportDatasets({
        tenant_id: tenantId.trim() || "default",
        formats,
        since: since.trim() || undefined,
        out_path: outPath.trim() || undefined,
      }),
    onSuccess: (res) => {
      setExportResult(res);
      toast.success(
        `Exported ${res.exported_trajectories} opted-in trajectories (skipped ${res.skipped_opt_out} opt-out)`,
      );
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : "Dataset export failed");
    },
  });

  const detail = detailQuery.data;
  const selectedSummary = trajectories.find((tr) => tr.trace_id === selectedTraceId);
  const activeAttempt = detail?.trajectory.tree[selectedAttemptIdx] ?? detail?.trajectory.tree[0];

  const toggleStep = (key: string) => {
    setExpandedSteps((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  return (
    <div className="flex h-full flex-col">
      {/* Compact Page Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-chrome)] px-6 py-3">
        <div className="flex items-baseline gap-3">
          <h1 className="forge-page-title">{t.trajectories.title}</h1>
          <span className="font-mono text-[12px] text-fg-subtle tabular-nums">
            {trajectories.length} recorded
          </span>
        </div>

        <Button size="xs" onClick={() => setExportOpen(true)}>
          <DownloadIcon className="size-3" />
          {t.trajectories.exportBtn}
        </Button>
      </div>

      {listQuery.isError && (
        <div className="px-6">
          <OfflineDemoBanner error={listQuery.error} />
        </div>
      )}

      {/* Clean Master-Detail Split */}
      <div className="forge-split flex-1">
        {/* Left 280px Hairline Trace List */}
        <aside className="forge-split-list" aria-label="Recorded trajectories">
          {trajectories.length === 0 ? (
            <div className="px-4 py-10 text-center text-xs text-fg-subtle">
              {listQuery.isLoading ? t.common.loading : t.common.empty}
            </div>
          ) : (
            <div className="forge-hairline-list">
              {trajectories.map((item) => {
                const active = item.trace_id === selectedTraceId;
                const reward =
                  item.attempts_count > 0 ? (item.passed_count > 0 ? "1.0" : "0.0") : "0.0";
                const taskTitle =
                  item.title ?? `Trace ${shortId(item.trace_id, 12)}`;

                return (
                  <button
                    key={item.trace_id}
                    type="button"
                    onClick={() => {
                      setSelectedTraceId(item.trace_id);
                      setSelectedAttemptIdx(0);
                      setNotesOpen(false);
                    }}
                    className={cn(
                      "w-full border-b border-[var(--border-chrome)] px-4 py-3 text-left transition-colors cursor-pointer",
                      active
                        ? "bg-[var(--surface-row-selected)]"
                        : "hover:bg-[var(--surface-row-hover)]",
                    )}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <span className="line-clamp-1 text-[12.5px] font-medium text-fg">
                        {taskTitle}
                      </span>
                      <span
                        title={
                          item.training_opt_in
                            ? "Training opt-in enabled"
                            : "Fail-closed opt-out (excluded from export)"
                        }
                        className={cn(
                          "mt-1.5 size-1.5 shrink-0 rounded-full",
                          item.training_opt_in ? "bg-success" : "bg-fg-subtle/50",
                        )}
                      />
                    </div>

                    <div className="mt-1 flex items-center justify-between gap-2 font-mono text-[11px] text-fg-subtle tabular-nums">
                      <span className="truncate">
                        {item.selected_harness ?? item.harness_ref} · r={reward}
                      </span>
                      <span className="shrink-0">{formatRelativeTime(item.created_at_ms)}</span>
                    </div>

                    <div className="mt-0.5 flex items-center gap-2 text-[11px] text-fg-subtle">
                      <span className="font-mono">{item.repo_id ?? "—"}</span>
                      {item.has_human_feedback && (
                        <>
                          <span>·</span>
                          <span className="text-info">DPO delta</span>
                        </>
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </aside>

        {/* Right Main Replay Canvas */}
        <div className="forge-split-main">
          {!detail ? (
            <div className="py-12 text-center text-xs text-fg-subtle">
              Select a trajectory to replay its steps.
            </div>
          ) : (
            <div className="max-w-4xl space-y-6">
              {/* Trace Header */}
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[var(--border-chrome)] pb-4">
                <div className="min-w-0 space-y-1">
                  <h2 className="text-[16px] font-semibold tracking-tight text-fg">
                    {selectedSummary?.title ??
                      detail.trajectory.tree[0]?.turns[0]?.content ??
                      shortId(detail.record.trace_id, 14)}
                  </h2>
                  <div className="flex flex-wrap items-center gap-2 font-mono text-[11.5px] text-fg-subtle">
                    <span>{shortId(detail.record.trace_id, 14)}</span>
                    <span>·</span>
                    <span>tenant {detail.trajectory.tenant_id}</span>
                    <span>·</span>
                    <span>{detail.trajectory.env.isolation_class}</span>
                    <span>·</span>
                    <span>{shortSha(detail.trajectory.env.repo_commit, 7)}</span>
                    <span>·</span>
                    <span className={detail.record.training_opt_in ? "text-success" : "text-fg-subtle"}>
                      {detail.record.training_opt_in ? "opt-in" : "opt-out"}
                    </span>
                  </div>
                </div>

                <span className="inline-flex items-center gap-1.5 text-[11.5px] text-success">
                  <ShieldCheckIcon className="size-3.5" />
                  Zero-Secret Redacted
                </span>
              </div>

              {/* Attempt Selector Strip (Winning vs Rejected Sibling) */}
              <div className="flex flex-wrap items-center gap-2">
                {detail.trajectory.tree.map((node, idx) => {
                  const isActive = idx === selectedAttemptIdx;
                  return (
                    <button
                      key={node.attempt_id}
                      type="button"
                      onClick={() => setSelectedAttemptIdx(idx)}
                      className={cn(
                        "inline-flex h-7 items-center gap-2 rounded-md border px-2.5 text-[12px] cursor-pointer transition-colors",
                        isActive
                          ? "border-[var(--border-strong)] bg-bg-elevated text-fg font-medium"
                          : "border-[var(--border)] bg-transparent text-fg-muted hover:text-fg",
                      )}
                    >
                      <span className="font-mono">{node.harness_ref}</span>
                      {node.selected && <TrophyIcon className="size-3 text-success" />}
                      <span
                        className={cn(
                          "font-mono text-[11px] tabular-nums",
                          node.verifier_passed ? "text-success" : "text-danger",
                        )}
                      >
                        r={node.verifier_passed ? "1.0" : "0.0"}
                      </span>
                    </button>
                  );
                })}
              </div>

              {/* Interactive Step-by-Step Replay */}
              {activeAttempt && (
                <section aria-label="Step replay" className="space-y-4">
                  {/* Prompt Header */}
                  {activeAttempt.turns.length > 0 && (
                    <div className="space-y-1.5">
                      {activeAttempt.turns.map((turn) => (
                        <div
                          key={turn.seq}
                          className="flex items-baseline gap-3 border-l-2 border-[var(--border-strong)] pl-3 py-0.5 text-[12.5px]"
                        >
                          <span className="w-16 shrink-0 font-mono text-[10.5px] uppercase text-fg-subtle">
                            {turn.role}
                          </span>
                          <span className="text-fg-muted">{turn.content}</span>
                        </div>
                      ))}
                    </div>
                  )}

                  {/* Expandable Step Timeline */}
                  <div className="forge-hairline-list border-t border-[var(--border-chrome)]">
                    {activeAttempt.tool_io.map((evt) => {
                      const stepKey = `${activeAttempt.attempt_id}:${evt.seq}`;
                      const isExpanded = expandedSteps[stepKey] ?? true;
                      const ok = evt.exit_code === 0;
                      return (
                        <div key={stepKey} className="border-b border-[var(--border-chrome)]">
                          <button
                            type="button"
                            onClick={() => toggleStep(stepKey)}
                            aria-expanded={isExpanded}
                            className="flex w-full items-center justify-between gap-3 py-2.5 text-left cursor-pointer hover:bg-[var(--surface-row-hover)] px-1.5"
                          >
                            <div className="flex min-w-0 items-center gap-2">
                              {isExpanded ? (
                                <ChevronDownIcon className="size-3.5 shrink-0 text-fg-subtle" />
                              ) : (
                                <ChevronRightIcon className="size-3.5 shrink-0 text-fg-subtle" />
                              )}
                              <span className="font-mono text-[11px] text-fg-subtle">
                                #{evt.seq}
                              </span>
                              <span className="font-mono text-[12px] font-medium text-fg">
                                {evt.tool}
                              </span>
                              <span className="truncate font-mono text-[11.5px] text-fg-muted">
                                {evt.input_summary}
                              </span>
                            </div>

                            <span
                              className={cn(
                                "inline-flex shrink-0 items-center gap-1 font-mono text-[11px]",
                                ok ? "text-success" : "text-danger",
                              )}
                            >
                              {ok ? (
                                <CheckCircle2Icon className="size-3" />
                              ) : (
                                <XCircleIcon className="size-3" />
                              )}
                              exit {evt.exit_code ?? "—"}
                            </span>
                          </button>

                          {isExpanded && (
                            <div className="mb-2.5 ml-6 rounded border border-[var(--border-chrome)] bg-bg-code px-3 py-2 font-mono text-[11.5px] text-fg-muted whitespace-pre-wrap">
                              {evt.output_summary}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </section>
              )}

              {/* DPO Preference Delta */}
              {(detail.trajectory.human_feedback.review_comments?.length ||
                detail.trajectory.human_feedback.takeover_acp_diff) && (
                <section aria-label="DPO Preference Delta" className="space-y-2.5 pt-2">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2 text-[12.5px] font-medium text-fg">
                      <MessageSquareIcon className="size-3.5 text-info" />
                      <span>DPO Preference Delta</span>
                      <span className="text-[11.5px] font-normal text-fg-subtle">
                        Agent Rejected → Human Chosen
                      </span>
                    </div>
                  </div>
                  {detail.trajectory.human_feedback.review_comments?.map((c, idx) => (
                    <p
                      key={idx}
                      className="border-l-2 border-info/50 pl-3 text-[12.5px] text-fg-muted"
                    >
                      {c}
                    </p>
                  ))}
                  {detail.trajectory.human_feedback.takeover_acp_diff && (
                    <UnifiedDiffViewer diff={detail.trajectory.human_feedback.takeover_acp_diff} />
                  )}
                </section>
              )}

              {/* Collapsed-by-default refs/notes/mabox Pointer Disclosure */}
              <div className="border-t border-[var(--border-chrome)] pt-3">
                <button
                  type="button"
                  onClick={() => setNotesOpen((v) => !v)}
                  aria-expanded={notesOpen}
                  className="flex w-full items-center justify-between py-1.5 text-left text-[12px] text-fg-muted hover:text-fg cursor-pointer"
                >
                  <span className="flex items-center gap-1.5">
                    {notesOpen ? (
                      <ChevronDownIcon className="size-3.5 text-fg-subtle" />
                    ) : (
                      <ChevronRightIcon className="size-3.5 text-fg-subtle" />
                    )}
                    <span>
                      View <code className="font-mono text-fg">refs/notes/mabox</code> pointer
                      (Agent Trace / Entire)
                    </span>
                  </span>
                  <span className="font-mono text-[11px] text-fg-subtle">
                    {shortId(detail.git_note.trace_cas_ref, 24)}
                  </span>
                </button>

                {notesOpen && (
                  <pre className="console-detail-code-block mt-2">
                    {JSON.stringify(detail.git_note, null, 2)}
                  </pre>
                )}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Export Dataset Modal */}
      <Dialog open={exportOpen} onOpenChange={setExportOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>Export Post-Training Dataset</DialogTitle>
            <DialogDescription>
              Exports single-tenant RLVR, DPO, or SFT JSONL with fail-closed opt-in enforcement and
              zero-secret audit.
            </DialogDescription>
          </DialogHeader>
          <DialogBody>
            <div className="flex items-center gap-2 rounded-md border border-[var(--border)] bg-bg-sidebar px-3 py-2 text-[11.5px] text-fg-muted">
              <LockIcon className="size-3.5 shrink-0 text-warning" />
              <span>
                Fail-closed default: only traces with explicit <code className="font-mono text-fg">training_opt_in = true</code> for the matching tenant are exported.
              </span>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <Field label="Tenant">
                <Input
                  aria-label="Tenant Namespace"
                  value={tenantId}
                  onChange={(e) => setTenantId(e.target.value)}
                  placeholder="acme"
                  className="font-mono text-xs"
                />
              </Field>
              <Field label="Window (--since)">
                <Input
                  aria-label="Window"
                  value={since}
                  onChange={(e) => setSince(e.target.value)}
                  placeholder="7d"
                  className="font-mono text-xs"
                />
              </Field>
            </div>

            <Field label="Destination URI (--out)">
              <Input
                aria-label="Destination URI"
                value={outPath}
                onChange={(e) => setOutPath(e.target.value)}
                placeholder="s3://acme-train/week-49/"
                className="font-mono text-xs"
              />
            </Field>

            <div className="space-y-1.5">
              <div className="text-xs font-medium text-fg">Formats</div>
              <div className="flex items-center gap-2" role="group" aria-label="Dataset formats">
                {FORMATS.map((fmt) => {
                  const active = formats.includes(fmt);
                  return (
                    <button
                      key={fmt}
                      type="button"
                      aria-pressed={active}
                      onClick={() => toggleFormat(fmt)}
                      className={cn(
                        "h-7 rounded-md border px-3 font-mono text-xs uppercase transition-colors cursor-pointer",
                        active
                          ? "border-fg bg-fg text-bg font-semibold"
                          : "border-[var(--border)] bg-bg-sidebar text-fg-muted hover:text-fg",
                      )}
                    >
                      {fmt}
                    </button>
                  );
                })}
              </div>
            </div>

            {exportResult && (
              <div className="rounded-md border border-success/30 bg-success-subtle px-3 py-2.5 text-[12px] space-y-1.5">
                <div className="font-medium text-success">
                  Export Manifest — Secret Audit Passed (0 raw secrets)
                </div>
                <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11.5px] text-fg-muted tabular-nums">
                  <span>scanned {exportResult.total_scanned}</span>
                  <span className="text-success">exported {exportResult.exported_trajectories}</span>
                  <span className="text-warning">skipped opt-out {exportResult.skipped_opt_out}</span>
                  {Object.entries(exportResult.record_counts).map(([fmt, count]) => (
                    <span key={fmt} className="text-fg">
                      {fmt.toUpperCase()}: {count} records
                    </span>
                  ))}
                </div>
              </div>
            )}
          </DialogBody>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setExportOpen(false)}>
              {t.common.close}
            </Button>
            <Button
              type="button"
              disabled={formats.length === 0}
              loading={exportMutation.isPending}
              onClick={() => exportMutation.mutate()}
            >
              <DownloadIcon className="size-3.5" />
              Run Export
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
