const textDecoder = new TextDecoder();

export type ExecSignal =
  | "SIGINT"
  | "SIGTERM"
  | "SIGKILL"
  | "SIGHUP"
  | "SIGQUIT"
  | "SIGUSR1"
  | "SIGUSR2";

export interface ExecSignalResult {
  operation_id: string;
  signal: string;
  delivered: boolean;
  pid?: number | null;
  already_finished: boolean;
  error?: string | null;
}

export interface ExecOptions {
  /** Optional working directory inside the guest VM. */
  cwd?: string;
  /** Optional per-command environment overrides injected into the guest process. */
  env?: Record<string, string>;
  /** Optional guest-side execution timeout in milliseconds. */
  timeoutMs?: number;
  /** Optional long-poll wait budget in milliseconds for 1-RTT completion (default 15_000). */
  waitMs?: number;
  /**
   * When true, submits with `wait_ms=0` so `operationId` resolves immediately
   * and `stdout`/`stderr`/`lines()` stream live chunks with zero buffering delay.
   */
  stream?: boolean;
  /** Optional idempotency key for safe retries. */
  idempotencyKey?: string;
}

export class ExecError extends Error {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;

  constructor(message: string, result: ExecResult) {
    super(message);
    this.name = "ExecError";
    this.exitCode = result.exitCode;
    this.stdout = result.text();
    this.stderr = result.stderrText();
  }
}

export type AttestationKind = "exec" | "checkpoint";

export interface ExecutionAttestationPayload {
  schema_version: number;
  kind: AttestationKind;
  tenant: string;
  sandbox_id: string;
  node_id: string;
  isolation_class: string;
  template_digest: string | null;
  harness_digest: string | null;
  input_checkpoint_id: string | null;
  output_checkpoint_id: string | null;
  command_digest: string | null;
  exit_code: number | null;
  oom_killed: boolean;
  egress_hosts_observed: string[];
  started_at_unix_ms: number;
  finished_at_unix_ms: number;
}

export interface SignedExecutionAttestation {
  key_id: string;
  algorithm: string;
  payload: ExecutionAttestationPayload;
  payload_sha256: string;
  signature_base64: string;
}

export interface AttestationPublicKey {
  key_id: string;
  algorithm: string;
  public_key_base64: string;
  node_id: string;
  created_at_unix_ms: number;
  expires_at_unix_ms?: number | null;
}

export interface AttestationKeySet {
  keys: AttestationPublicKey[];
}

export class ExecResult {
  readonly operationId: string;
  readonly stdout: Uint8Array;
  readonly stderr: Uint8Array;
  readonly exitCode: number;
  readonly attestation?: SignedExecutionAttestation | null;

  constructor(params: {
    operationId: string;
    stdout: Uint8Array;
    stderr: Uint8Array;
    exitCode: number;
    attestation?: SignedExecutionAttestation | null;
  }) {
    this.operationId = params.operationId;
    this.stdout = params.stdout;
    this.stderr = params.stderr;
    this.exitCode = params.exitCode;
    this.attestation = params.attestation;
  }

  get ok(): boolean {
    return this.exitCode === 0;
  }

  text(): string {
    return textDecoder.decode(this.stdout);
  }

  stderrText(): string {
    return textDecoder.decode(this.stderr);
  }

  json<T = unknown>(): T {
    return JSON.parse(this.text()) as T;
  }

  throwIfFailed(): this {
    if (!this.ok) {
      throw new ExecError(
        `sandbox command exited with code ${this.exitCode}: ${this.stderrText().trim()}`,
        this,
      );
    }
    return this;
  }
}

export interface ExecStreamEvent {
  kind: "accepted" | "stdout" | "stderr" | "finished" | "error";
  operation_id?: string;
  data?: number[];
  exit_code?: number;
  error?: string;
}

export interface ExecDriver {
  start(preferStream?: boolean): Promise<{
    operationId: string;
    settled?: ExecResult;
  }>;
  stream(operationId: string): AsyncIterable<ExecStreamEvent>;
  awaitResult(operationId: string): Promise<ExecResult>;
  signal?(
    operationId: string,
    signal: ExecSignal,
    options?: { waitMs?: number },
  ): Promise<ExecSignalResult>;
}

function concatBytes(chunks: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const chunk of chunks) {
    total += chunk.length;
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.length;
  }
  return merged;
}

/**
 * Gondolin-style Thenable command handle:
 * - `const res = await sb.exec("pytest -q")` resolves directly to {@link ExecResult}.
 * - `for await (const chunk of sb.exec(["pytest"]).stdout)` streams output chunks live.
 */
export class ExecProcess implements PromiseLike<ExecResult> {
  readonly #driver: ExecDriver;
  #startedPromise: Promise<{ operationId: string; settled?: ExecResult }> | null = null;
  #resultPromise: Promise<ExecResult> | null = null;
  #aborted = false;

  constructor(driver: ExecDriver) {
    this.#driver = driver;
  }

  #ensureStarted(preferStream = false): Promise<{ operationId: string; settled?: ExecResult }> {
    if (!this.#startedPromise) {
      this.#startedPromise = this.#driver.start(preferStream);
    }
    return this.#startedPromise;
  }

  get operationId(): Promise<string> {
    return this.#ensureStarted(true).then((s) => s.operationId);
  }

  /** Streams raw stdout chunks as they arrive over the control NDJSON stream. */
  get stdout(): AsyncIterable<Uint8Array> {
    return this.#streamKind("stdout");
  }

  /** Streams raw stderr chunks as they arrive over the control NDJSON stream. */
  get stderr(): AsyncIterable<Uint8Array> {
    return this.#streamKind("stderr");
  }

  /** Convenience line iterator over UTF-8 stdout. */
  async *lines(): AsyncIterable<string> {
    let carry = "";
    for await (const chunk of this.stdout) {
      carry += textDecoder.decode(chunk, { stream: true });
      const parts = carry.split(/\r?\n/);
      carry = parts.pop() ?? "";
      for (const line of parts) {
        yield line;
      }
    }
    carry += textDecoder.decode();
    if (carry.length > 0) {
      yield carry;
    }
  }

  /** Delivers a POSIX signal to the guest process group running this command. */
  async signal(
    signal: ExecSignal = "SIGTERM",
    options?: { waitMs?: number },
  ): Promise<ExecSignalResult> {
    const started = await this.#ensureStarted(true);
    if (started.settled) {
      return {
        operation_id: started.operationId,
        signal,
        delivered: false,
        pid: null,
        already_finished: true,
        error: null,
      };
    }
    if (!this.#driver.signal) {
      throw new Error("exec signal delivery is not supported by this driver");
    }
    return this.#driver.signal(started.operationId, signal, options);
  }

  /** Cancels the remote guest process with SIGTERM and stops local stream consumption. */
  async cancel(options?: { waitMs?: number }): Promise<ExecSignalResult> {
    this.#aborted = true;
    return this.signal("SIGTERM", options);
  }

  /**
   * Stops local stream consumption and delivers a termination signal (default
   * `SIGKILL`) to the remote guest process group if the command was started.
   */
  async kill(
    signal: ExecSignal = "SIGKILL",
    options?: { waitMs?: number },
  ): Promise<ExecSignalResult> {
    this.#aborted = true;
    if (!this.#startedPromise || !this.#driver.signal) {
      return {
        operation_id: "",
        signal,
        delivered: false,
        pid: null,
        already_finished: true,
        error: null,
      };
    }
    const started = await this.#startedPromise;
    if (started.settled) {
      return {
        operation_id: started.operationId,
        signal,
        delivered: false,
        pid: null,
        already_finished: true,
        error: null,
      };
    }
    return this.#driver.signal(started.operationId, signal, options);
  }

  async *#streamKind(target: "stdout" | "stderr"): AsyncIterable<Uint8Array> {
    const started = await this.#ensureStarted(true);
    if (started.settled) {
      const bytes = target === "stdout" ? started.settled.stdout : started.settled.stderr;
      if (bytes.length > 0) {
        yield bytes;
      }
      return;
    }
    for await (const event of this.#driver.stream(started.operationId)) {
      if (this.#aborted) {
        return;
      }
      if (event.kind === target && event.data && event.data.length > 0) {
        yield new Uint8Array(event.data);
      }
      if (event.kind === "error") {
        throw new Error(event.error ?? "sandbox exec failed");
      }
    }
  }

  async #resolve(): Promise<ExecResult> {
    const started = await this.#ensureStarted();
    if (started.settled) {
      return started.settled;
    }
    try {
      const stdoutChunks: Uint8Array[] = [];
      const stderrChunks: Uint8Array[] = [];
      let exitCode: number | null = null;
      for await (const event of this.#driver.stream(started.operationId)) {
        if (event.kind === "stdout" && event.data) {
          stdoutChunks.push(new Uint8Array(event.data));
        } else if (event.kind === "stderr" && event.data) {
          stderrChunks.push(new Uint8Array(event.data));
        } else if (event.kind === "finished") {
          exitCode = event.exit_code ?? 0;
        } else if (event.kind === "error") {
          throw new Error(event.error ?? "sandbox exec failed");
        }
      }
      if (exitCode !== null) {
        return new ExecResult({
          operationId: started.operationId,
          stdout: concatBytes(stdoutChunks),
          stderr: concatBytes(stderrChunks),
          exitCode,
        });
      }
    } catch (error) {
      if (error instanceof Error && error.message !== "stream_unavailable") {
        throw error;
      }
    }
    return this.#driver.awaitResult(started.operationId);
  }

  then<TResult1 = ExecResult, TResult2 = never>(
    onfulfilled?: ((value: ExecResult) => TResult1 | PromiseLike<TResult1>) | null,
    onrejected?: ((reason: unknown) => TResult2 | PromiseLike<TResult2>) | null,
  ): Promise<TResult1 | TResult2> {
    if (!this.#resultPromise) {
      this.#resultPromise = this.#resolve();
    }
    return this.#resultPromise.then(onfulfilled, onrejected);
  }
}

export function normalizeCommand(command: string | readonly [string, ...string[]]): {
  program: string;
  args: string[];
} {
  if (typeof command === "string") {
    return { program: "/bin/sh", args: ["-lc", command] };
  }
  const [program, ...args] = command;
  return { program, args };
}
