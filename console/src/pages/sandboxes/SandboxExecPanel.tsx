import { useEffect, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { CornerDownLeftIcon, Loader2Icon, TerminalIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { maboxApi, streamExecNdjson } from "@/lib/api";
import { decodeUtf8Bytes, formatDurationMs } from "@/lib/format";
import type { PersistedExecRequest, PersistedExecResult, PersistedSandbox } from "@/lib/types";
import { cn } from "@/lib/utils";

interface ExecEntry {
  id: string;
  command: string;
  cwd?: string | null;
  stdout: string;
  stderr: string;
  exitCode: number | null;
  error: string | null;
  running: boolean;
  durationMs?: number;
}

export function SandboxExecPanel({
  sandbox,
  historicalRequests,
  historicalResults,
}: {
  sandbox: PersistedSandbox;
  historicalRequests: PersistedExecRequest[];
  historicalResults: PersistedExecResult[];
}) {
  const queryClient = useQueryClient();
  const [command, setCommand] = useState("");
  const [cwd, setCwd] = useState(sandbox.policy.template_workdir ?? "");
  const [entries, setEntries] = useState<ExecEntry[]>([]);
  const [history, setHistory] = useState<string[]>([]);
  const [histIndex, setHistIndex] = useState(-1);
  const [running, setRunning] = useState(false);
  const outputRef = useRef<HTMLDivElement>(null);

  const pastEntries: ExecEntry[] = historicalRequests.map((req) => {
    const res = historicalResults.find((r) => r.operation_id === req.operation_id);
    const cmdLine =
      req.request.program === "/bin/sh" &&
      req.request.args[0] === "-lc" &&
      req.request.args.length === 2
        ? req.request.args[1]
        : [req.request.program, ...req.request.args].join(" ");
    return {
      id: req.operation_id,
      command: cmdLine,
      cwd: req.request.cwd,
      stdout: decodeUtf8Bytes(res?.stdout),
      stderr: decodeUtf8Bytes(res?.stderr),
      exitCode: res?.exit_code ?? null,
      error: res?.error ?? null,
      running: !res,
    };
  });

  // Merge persisted entries with live ones (avoid duplicates by op id)
  const mergedEntries: ExecEntry[] = [
    ...pastEntries.filter((p) => !entries.some((e) => e.id === p.id)),
    ...entries,
  ];

  useEffect(() => {
    const el = outputRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  }, [mergedEntries.length, entries]);

  const runCommand = async (rawCmd: string) => {
    const cmd = rawCmd.trim();
    if (!cmd || running) return;
    if (sandbox.observed !== "Running") {
      toast.error(`Sandbox must be Running to exec (currently ${sandbox.observed})`);
      return;
    }

    setCommand("");
    setHistory((prev) => [cmd, ...prev.filter((c) => c !== cmd)].slice(0, 50));
    setHistIndex(-1);
    setRunning(true);

    const startedAt = performance.now();
    const tempId = `local-${Date.now()}`;
    setEntries((prev) => [
      ...prev,
      {
        id: tempId,
        command: cmd,
        cwd: cwd.trim() || null,
        stdout: "",
        stderr: "",
        exitCode: null,
        error: null,
        running: true,
      },
    ]);

    try {
      const execResp = await maboxApi.execInSandbox({
        tenant: sandbox.tenant,
        sandbox: sandbox.sandbox,
        revision: sandbox.revision,
        program: "/bin/sh",
        args: ["-lc", cmd],
        cwd: cwd.trim() || undefined,
        timeoutMs: 30_000,
        waitMs: 5_000,
      });

      const opId = execResp.operation_id;

      // If fast 1-RTT completion already returned result, render immediately!
      if (execResp.result || execResp.phase === "Succeeded" || execResp.phase === "Failed") {
        const res = execResp.result;
        setEntries((prev) =>
          prev.map((item) =>
            item.id === tempId
              ? {
                  ...item,
                  id: opId,
                  stdout: decodeUtf8Bytes(res?.stdout),
                  stderr: decodeUtf8Bytes(res?.stderr),
                  exitCode: res?.exit_code ?? (execResp.phase === "Succeeded" ? 0 : 1),
                  error: execResp.error ?? res?.error ?? null,
                  running: false,
                  durationMs: performance.now() - startedAt,
                }
              : item,
          ),
        );
      } else {
        // Stream live NDJSON events
        setEntries((prev) =>
          prev.map((item) => (item.id === tempId ? { ...item, id: opId } : item)),
        );
        const decoder = new TextDecoder();
        let gotFinished = false;
        try {
          for await (const ev of streamExecNdjson(opId, 30_000)) {
            if (ev.kind === "stdout" && ev.data) {
              const chunk = decoder.decode(new Uint8Array(ev.data), { stream: true });
              setEntries((prev) =>
                prev.map((item) =>
                  item.id === opId ? { ...item, stdout: item.stdout + chunk } : item,
                ),
              );
            } else if (ev.kind === "stderr" && ev.data) {
              const chunk = decoder.decode(new Uint8Array(ev.data), { stream: true });
              setEntries((prev) =>
                prev.map((item) =>
                  item.id === opId ? { ...item, stderr: item.stderr + chunk } : item,
                ),
              );
            } else if (ev.kind === "finished") {
              gotFinished = true;
              setEntries((prev) =>
                prev.map((item) =>
                  item.id === opId
                    ? {
                        ...item,
                        exitCode: ev.exit_code ?? 0,
                        running: false,
                        durationMs: performance.now() - startedAt,
                      }
                    : item,
                ),
              );
            } else if (ev.kind === "error") {
              gotFinished = true;
              setEntries((prev) =>
                prev.map((item) =>
                  item.id === opId
                    ? {
                        ...item,
                        error: ev.error ?? "exec failed",
                        running: false,
                        durationMs: performance.now() - startedAt,
                      }
                    : item,
                ),
              );
            }
          }
        } catch {
          // Fallback to status lookup if stream closes early
        }

        if (!gotFinished) {
          const status = await maboxApi.getExecStatus(opId, 5_000);
          setEntries((prev) =>
            prev.map((item) =>
              item.id === opId
                ? {
                    ...item,
                    stdout: item.stdout || decodeUtf8Bytes(status.result?.stdout),
                    stderr: item.stderr || decodeUtf8Bytes(status.result?.stderr),
                    exitCode: status.result?.exit_code ?? null,
                    error: status.error ?? status.result?.error ?? null,
                    running: status.phase === "Pending",
                    durationMs: performance.now() - startedAt,
                  }
                : item,
            ),
          );
        }
      }
      void queryClient.invalidateQueries({ queryKey: ["state"] });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setEntries((prev) =>
        prev.map((item) =>
          item.id === tempId
            ? {
                ...item,
                error: msg,
                running: false,
                durationMs: performance.now() - startedAt,
              }
            : item,
        ),
      );
      toast.error(msg);
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="overflow-hidden rounded-[var(--console-radius-card)] border border-[var(--border-chrome)] bg-[#040405]">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-chrome)] bg-[#08080b] px-3 py-2">
        <div className="flex items-center gap-2 text-xs text-fg-muted">
          <TerminalIcon className="size-3.5 text-fg-subtle" />
          <span className="font-mono font-medium text-fg">vsock exec</span>
          <span className="text-fg-subtle">·</span>
          <span className="font-mono text-[11px] text-fg-subtle">/bin/sh -lc</span>
        </div>
        <div className="flex items-center gap-2">
          <Input
            value={cwd}
            onChange={(e) => setCwd(e.target.value)}
            placeholder="cwd (e.g. /workspace)"
            className="h-6 w-44 font-mono text-[11px]"
          />
          {entries.length > 0 && (
            <Button
              variant="ghost"
              size="xs"
              onClick={() => setEntries([])}
              title="Clear session output"
            >
              <Trash2Icon className="size-3" />
              Clear
            </Button>
          )}
        </div>
      </div>

      <div
        ref={outputRef}
        className="h-[380px] overflow-y-auto p-3.5 font-mono text-[12px] leading-relaxed"
      >
        {mergedEntries.length === 0 ? (
          <div className="flex h-full flex-col items-center justify-center gap-2 text-center text-fg-subtle">
            <TerminalIcon className="size-5 opacity-40" />
            <p className="text-xs">
              {sandbox.observed === "Running"
                ? "Run any guest command over virtio-vsock (e.g. uname -a, ls -la, env)."
                : `Sandbox is ${sandbox.observed}. Resume or start it to run guest commands.`}
            </p>
            {sandbox.observed === "Running" && (
              <div className="mt-1 flex flex-wrap justify-center gap-1.5">
                {["uname -a", "id && pwd", "ls -la /", "free -m"].map((preset) => (
                  <button
                    key={preset}
                    type="button"
                    onClick={() => void runCommand(preset)}
                    className="rounded border border-[var(--border-chrome)] bg-bg-surface px-2 py-0.5 text-[11px] text-fg-muted hover:border-border-strong hover:text-fg cursor-pointer"
                  >
                    {preset}
                  </button>
                ))}
              </div>
            )}
          </div>
        ) : (
          <div className="space-y-4">
            {mergedEntries.map((entry) => (
              <div key={entry.id} className="space-y-1">
                <div className="flex items-center gap-2">
                  <span className="select-none text-fg-subtle">$</span>
                  <span className="font-medium text-fg">{entry.command}</span>
                  {entry.cwd && (
                    <span className="text-[10px] text-fg-subtle">in {entry.cwd}</span>
                  )}
                  <span className="ml-auto flex items-center gap-2 text-[10px]">
                    {entry.running ? (
                      <Loader2Icon className="size-3 animate-spin text-warning" />
                    ) : entry.exitCode !== null ? (
                      <span
                        className={cn(
                          "rounded px-1.5 py-0.5",
                          entry.exitCode === 0
                            ? "bg-success-subtle text-success"
                            : "bg-danger-subtle text-danger",
                        )}
                      >
                        exit {entry.exitCode}
                      </span>
                    ) : null}
                    {entry.durationMs !== undefined && (
                      <span className="text-fg-subtle">{formatDurationMs(entry.durationMs)}</span>
                    )}
                  </span>
                </div>
                {entry.stdout && (
                  <pre className="whitespace-pre-wrap break-words pl-3.5 text-[#e4e4ec]">
                    {entry.stdout}
                  </pre>
                )}
                {entry.stderr && (
                  <pre className="whitespace-pre-wrap break-words pl-3.5 text-danger">
                    {entry.stderr}
                  </pre>
                )}
                {entry.error && (
                  <div className="pl-3.5 text-xs text-danger">error: {entry.error}</div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          void runCommand(command);
        }}
        className="flex items-center gap-2 border-t border-[var(--border-chrome)] bg-[#08080b] px-3 py-2"
      >
        <span className="select-none font-mono text-xs text-fg-subtle">$</span>
        <input
          value={command}
          onChange={(e) => setCommand(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "ArrowUp" && history.length > 0) {
              e.preventDefault();
              const nextIdx = Math.min(history.length - 1, histIndex + 1);
              setHistIndex(nextIdx);
              setCommand(history[nextIdx] ?? "");
            } else if (e.key === "ArrowDown") {
              e.preventDefault();
              const nextIdx = histIndex - 1;
              if (nextIdx < 0) {
                setHistIndex(-1);
                setCommand("");
              } else {
                setHistIndex(nextIdx);
                setCommand(history[nextIdx] ?? "");
              }
            }
          }}
          disabled={sandbox.observed !== "Running" || running}
          placeholder={
            sandbox.observed === "Running"
              ? "Type a command and press Enter…"
              : `Sandbox is ${sandbox.observed}`
          }
          className="h-7 flex-1 bg-transparent font-mono text-xs text-fg placeholder:text-fg-subtle outline-none disabled:opacity-45"
        />
        <Button
          type="submit"
          size="xs"
          disabled={!command.trim() || sandbox.observed !== "Running" || running}
          loading={running}
        >
          Run
          <CornerDownLeftIcon className="size-3" />
        </Button>
      </form>
    </div>
  );
}
