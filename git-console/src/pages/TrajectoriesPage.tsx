import { useEffect, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import {
  CheckCircle2Icon,
  DownloadIcon,
  LockIcon,
  MessageSquareIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  TrophyIcon,
  WorkflowIcon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";

import { OfflineDemoBanner } from "@/components/OfflineDemoBanner";
import { StatusPill, TagPill } from "@/components/StatusPill";
import { UnifiedDiffViewer } from "@/components/UnifiedDiffViewer";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/input";
import { maboxGitApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { formatRelativeTime, shortId, shortSha } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import type { DatasetExportResponse, DatasetFormat } from "@/lib/types";
import { cn } from "@/lib/utils";

const FORMATS: DatasetFormat[] = ["rlvr", "dpo", "sft"];

export function TrajectoriesPage() {
  const { t } = useI18n();
  const { settings } = useConnection();

  const listQuery = useQuery({
    queryKey: ["trajectories", settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.listTrajectories(undefined, signal),
  });

  const trajectories = listQuery.data?.trajectories ?? [];
  const [selectedTraceId, setSelectedTraceId] = useState<string>("");

  useEffect(() => {
    if (!selectedTraceId && trajectories.length > 0) {
      setSelectedTraceId(trajectories[0].trace_id);
    }
  }, [selectedTraceId, trajectories]);

  const detailQuery = useQuery({
    queryKey: ["trajectory-detail", selectedTraceId, settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.getTrajectoryDetail(selectedTraceId, signal),
    enabled: Boolean(selectedTraceId),
  });

  // Dataset Export State
  const [tenantId, setTenantId] = useState("acme");
  const [formats, setFormats] = useState<DatasetFormat[]>(["rlvr", "dpo"]);
  const [since, setSince] = useState("7d");
  const [outPath, setOutPath] = useState("s3://acme-train/week-49/");
  const [exportResult, setExportResult] = useState<DatasetExportResponse | null>(null);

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

  return (
    <div className="console-dashboard-layout">
      <div className="console-dashboard-intro">
        <h1>{t.trajectories.title}</h1>
        <p>{t.trajectories.subtitle}</p>
      </div>

      {listQuery.isError && <OfflineDemoBanner error={listQuery.error} />}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        {/* Left column: Trajectory list */}
        <section className="console-panel xl:col-span-4">
          <div className="console-panel-header">
            <div>
              <div className="console-panel-title">Recorded Trajectories</div>
              <div className="console-panel-description">
                Fail-closed default: training_opt_in = false
              </div>
            </div>
            <TagPill mono>{trajectories.length}</TagPill>
          </div>

          <div className="console-panel-content divide-y divide-[var(--border-chrome)]">
            {trajectories.length === 0 ? (
              <div className="px-4 py-8 text-center text-xs text-fg-subtle">
                {listQuery.isLoading ? t.common.loading : t.common.empty}
              </div>
            ) : (
              trajectories.map((item) => {
                const active = item.trace_id === selectedTraceId;
                return (
                  <button
                    key={item.trace_id}
                    type="button"
                    onClick={() => setSelectedTraceId(item.trace_id)}
                    className={cn(
                      "w-full px-3.5 py-3 text-left transition-colors cursor-pointer space-y-1.5",
                      active
                        ? "bg-[var(--surface-row-selected)]"
                        : "hover:bg-[var(--surface-row-hover)]",
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-fg">
                        {shortId(item.trace_id, 18)}
                      </span>
                      <StatusPill
                        status={item.training_opt_in ? "opt-in" : "opt-out"}
                        label={item.training_opt_in ? "Opted-In" : "Fail-Closed Opt-Out"}
                      />
                    </div>
                    <div className="flex flex-wrap items-center gap-2 text-[11px] text-fg-muted">
                      <span className="font-mono">{item.selected_harness ?? item.harness_ref}</span>
                      <span>
                        reward {item.passed_count}/{item.attempts_count} passed
                      </span>
                      {item.has_human_feedback && (
                        <TagPill className="border-info/30 bg-info-subtle text-info">
                          DPO feedback
                        </TagPill>
                      )}
                    </div>
                    <div className="text-[11px] text-fg-subtle">
                      {item.repo_id ?? "—"} · {formatRelativeTime(item.created_at_ms)}
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </section>

        {/* Right column: Interactive Exploration Tree Replay + refs/notes/mabox */}
        <div className="space-y-4 xl:col-span-8">
          <section className="console-panel">
            <div className="console-panel-header flex-wrap">
              <div>
                <div className="console-panel-title flex items-center gap-2">
                  <WorkflowIcon className="size-4 text-info" />
                  Interactive Exploration Tree Replay
                </div>
                <div className="console-panel-description">
                  Inspect winning vs. rejected sibling attempts, tool I/O, verifier rewards, and
                  human takeover DPO pairs.
                </div>
              </div>
              <TagPill className="border-success/25 bg-success-subtle text-success">
                <ShieldCheckIcon className="size-3" />
                Zero-Secret Placeholder Redacted
              </TagPill>
            </div>

            <div className="console-panel-content p-4 space-y-4">
              {!detail ? (
                <div className="py-6 text-center text-xs text-fg-subtle">
                  Select a trajectory to inspect its exploration tree.
                </div>
              ) : (
                <>
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <TagPill mono>trace: {detail.record.trace_id}</TagPill>
                    <TagPill mono>tenant: {detail.trajectory.tenant_id}</TagPill>
                    <TagPill mono>isolation: {detail.trajectory.env.isolation_class}</TagPill>
                    <TagPill mono>template: {detail.trajectory.env.base_template_cas}</TagPill>
                  </div>

                  {/* Exploration Tree Attempt Nodes */}
                  <div className="space-y-3">
                    {detail.trajectory.tree.map((node) => (
                      <div
                        key={node.attempt_id}
                        className={cn(
                          "rounded-lg border p-3.5 space-y-2.5 bg-bg-sidebar",
                          node.selected
                            ? "border-success/40"
                            : "border-[var(--border-chrome)]",
                        )}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-xs font-semibold text-fg">
                              {node.harness_ref}
                            </span>
                            <TagPill mono>{node.attempt_id}</TagPill>
                            {node.selected ? (
                              <TagPill className="border-success/30 bg-success-subtle text-success">
                                <TrophyIcon className="size-3" />
                                Selected Winner
                              </TagPill>
                            ) : (
                              <TagPill>Rejected Sibling (GRPO / PRM negative)</TagPill>
                            )}
                          </div>
                          <span
                            className={cn(
                              "inline-flex items-center gap-1 font-mono text-xs",
                              node.verifier_passed ? "text-success" : "text-danger",
                            )}
                          >
                            {node.verifier_passed ? (
                              <CheckCircle2Icon className="size-3.5" />
                            ) : (
                              <XCircleIcon className="size-3.5" />
                            )}
                            reward={node.verifier_passed ? "+1.0" : "0.0"} (exit{" "}
                            {node.verifier_exit_code ?? "?"})
                          </span>
                        </div>

                        {node.step_commits.length > 0 && (
                          <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-fg-muted">
                            <span>steps:</span>
                            {node.step_commits.map((sha) => (
                              <TagPill key={sha} mono>
                                {shortSha(sha, 10)}
                              </TagPill>
                            ))}
                          </div>
                        )}

                        {node.turns.length > 0 && (
                          <div className="space-y-1">
                            {node.turns.map((turn) => (
                              <div
                                key={turn.seq}
                                className="rounded border border-[var(--border-chrome)] bg-bg px-2.5 py-1.5 text-xs"
                              >
                                <span className="mr-2 font-mono text-[10px] uppercase text-fg-subtle">
                                  {turn.role}
                                </span>
                                <span className="text-fg-muted">{turn.content}</span>
                              </div>
                            ))}
                          </div>
                        )}

                        {node.tool_io.length > 0 && (
                          <div className="space-y-1.5">
                            {node.tool_io.map((evt) => (
                              <div
                                key={evt.seq}
                                className="rounded border border-[var(--border-chrome)] bg-bg px-2.5 py-2 font-mono text-[11px] space-y-1"
                              >
                                <div className="flex items-center justify-between text-fg">
                                  <span>
                                    #{evt.seq} {evt.tool}: {evt.input_summary}
                                  </span>
                                  <span
                                    className={
                                      evt.exit_code === 0 ? "text-success" : "text-danger"
                                    }
                                  >
                                    exit {evt.exit_code ?? "—"}
                                  </span>
                                </div>
                                <div className="text-fg-muted whitespace-pre-wrap">
                                  {evt.output_summary}
                                </div>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>

                  {/* Human Takeover DPO Preference Pair */}
                  {(detail.trajectory.human_feedback.review_comments?.length ||
                    detail.trajectory.human_feedback.takeover_acp_diff) && (
                    <div className="rounded-lg border border-info/30 bg-info-subtle/40 p-3.5 space-y-2.5">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-1.5 text-xs font-semibold text-info">
                          <MessageSquareIcon className="size-3.5" />
                          Human Takeover DPO Preference Pair (Agent Rejected → Human Chosen)
                        </div>
                        <TagPill mono>MABOX_SECRET_* Redacted</TagPill>
                      </div>
                      {detail.trajectory.human_feedback.review_comments?.map((c, idx) => (
                        <p key={idx} className="text-xs text-fg">
                          “{c}”
                        </p>
                      ))}
                      {detail.trajectory.human_feedback.takeover_acp_diff && (
                        <UnifiedDiffViewer
                          diff={detail.trajectory.human_feedback.takeover_acp_diff}
                        />
                      )}
                    </div>
                  )}

                  {/* refs/notes/mabox JSON Pointer Inspector */}
                  <div className="space-y-1.5">
                    <div className="text-xs font-medium text-fg">
                      <code className="font-mono">refs/notes/mabox</code> Pointer (Agent Trace &amp;
                      Entire Compatible)
                    </div>
                    <pre className="console-detail-code-block">
                      {JSON.stringify(detail.git_note, null, 2)}
                    </pre>
                  </div>
                </>
              )}
            </div>
          </section>

          {/* Fail-Closed Dataset Export Studio */}
          <section className="console-panel">
            <div className="console-panel-header flex-wrap">
              <div>
                <div className="console-panel-title flex items-center gap-2">
                  <DownloadIcon className="size-4 text-fg-muted" />
                  Post-Training Dataset Export Studio
                </div>
                <div className="console-panel-description">
                  Single-tenant RLVR (Harbor/SWE-bench), DPO, and SFT JSONL exporter with final secret-leak audit.
                </div>
              </div>
              <TagPill className="border-warning/30 bg-warning-subtle text-warning">
                <LockIcon className="size-3" />
                Fail-Closed Opt-In Enforced
              </TagPill>
            </div>

            <div className="console-panel-content p-4 space-y-4">
              <div className="flex items-start gap-2 rounded-md border border-[var(--border-chrome)] bg-bg-sidebar px-3 py-2 text-xs text-fg-muted">
                <ShieldAlertIcon className="mt-0.5 size-3.5 shrink-0 text-warning" />
                <span>
                  Default <code className="font-mono text-fg">export_for_training = false</code>.
                  Only trajectories where both repository policy and trace explicitly opt in for the
                  same tenant are exported.
                </span>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <Field label="Tenant Namespace">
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
                <Field label="Destination URI (--out)">
                  <Input
                    aria-label="Destination URI"
                    value={outPath}
                    onChange={(e) => setOutPath(e.target.value)}
                    placeholder="s3://acme-train/week-49/"
                    className="font-mono text-xs"
                  />
                </Field>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3">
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
                          "h-7 rounded-md border px-2.5 font-mono text-xs uppercase transition-colors cursor-pointer",
                          active
                            ? "border-fg/45 bg-[var(--pill-active-bg)] font-semibold text-fg"
                            : "border-[var(--pill-border)] bg-[var(--pill-bg)] text-fg-muted hover:text-fg",
                        )}
                      >
                        {fmt}
                      </button>
                    );
                  })}
                </div>

                <Button
                  size="sm"
                  disabled={formats.length === 0}
                  loading={exportMutation.isPending}
                  onClick={() => exportMutation.mutate()}
                >
                  <DownloadIcon className="size-3.5" />
                  {t.trajectories.exportBtn}
                </Button>
              </div>

              {exportResult && (
                <div className="rounded-lg border border-success/30 bg-bg-sidebar p-3.5 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="font-semibold text-success">
                      Export Manifest — Secret Audit Passed (0 raw secrets)
                    </span>
                    <TagPill mono>tenant: {exportResult.tenant_id}</TagPill>
                  </div>
                  <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 font-mono text-xs">
                    <div className="rounded border border-[var(--border-chrome)] bg-bg px-2.5 py-1.5">
                      <div className="text-[10px] text-fg-subtle">SCANNED</div>
                      <div className="text-fg">{exportResult.total_scanned}</div>
                    </div>
                    <div className="rounded border border-[var(--border-chrome)] bg-bg px-2.5 py-1.5">
                      <div className="text-[10px] text-fg-subtle">EXPORTED</div>
                      <div className="text-success">{exportResult.exported_trajectories}</div>
                    </div>
                    <div className="rounded border border-[var(--border-chrome)] bg-bg px-2.5 py-1.5">
                      <div className="text-[10px] text-fg-subtle">SKIPPED OPT-OUT</div>
                      <div className="text-warning">{exportResult.skipped_opt_out}</div>
                    </div>
                    <div className="rounded border border-[var(--border-chrome)] bg-bg px-2.5 py-1.5">
                      <div className="text-[10px] text-fg-subtle">OTHER TENANT</div>
                      <div className="text-fg-muted">{exportResult.skipped_other_tenant}</div>
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {Object.entries(exportResult.record_counts).map(([fmt, count]) => (
                      <TagPill key={fmt} mono>
                        {fmt.toUpperCase()}: {count} records
                      </TagPill>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
