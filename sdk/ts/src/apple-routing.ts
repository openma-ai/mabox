import { randomBytes } from "node:crypto";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { dirname, posix as posixPath } from "node:path";

import { type ExecResult, normalizeCommand } from "./exec.ts";
import { MaboxApiError, Sandbox, type SandboxCreateOptions } from "./sandbox.ts";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export const APPLE_TOOLS = [
  "xcodebuild",
  "xcrun",
  "simctl",
  "codesign",
  "notarytool",
  "productbuild",
  "ibtool",
  "actool",
  "pkgbuild",
  "xcresulttool",
  "xcode-select",
  "pod",
] as const;

export const XCRUN_SUBTOOLS: ReadonlySet<string> = new Set([
  "simctl",
  "notarytool",
  "xcresulttool",
]);

export const DEFAULT_FORWARD_ENV_KEYS = [
  "DEVELOPER_DIR",
  "CONFIGURATION",
  "SDKROOT",
  "CODE_SIGNING_ALLOWED",
  "CODE_SIGNING_REQUIRED",
  "CI",
] as const;

const BLOCKED_FORWARD_ENV_KEYS = new Set([
  "PATH",
  "HOME",
  "USER",
  "LOGNAME",
  "SHELL",
  "PWD",
  "OLDPWD",
  "SHLVL",
  "_",
  "TMPDIR",
  "MABOX_APPLE_MAILBOX",
  "MABOX_APPLE_FORWARD_ENV",
]);

const SHELL_BASENAMES = new Set(["sh", "dash", "ash", "bash", "zsh"]);

const SHELL_COMPOUND_MARKERS = [
  "&&",
  "||",
  ";",
  "|",
  "\n",
  "\r",
  ">",
  "<",
  "`",
  "$(",
  "&",
];

export const APPLE_SHIM_SCRIPT = `#!/bin/sh
umask 077

fail() {
    printf '%s\\n' "mabox: $*" >&2
    exit 125
}

case \${MABOX_APPLE_MAILBOX:-} in
    /*) ;;
    *) fail "missing Apple routing mailbox" ;;
esac
call=$(mktemp -d "$MABOX_APPLE_MAILBOX/queue/call.XXXXXXXXXX") ||
    fail "cannot open Apple routing mailbox"

# A sentinel preserves any trailing newlines in the directory name across
# command substitution. Strip it and the one newline written by pwd.
cwd=$(pwd -P && printf .) || fail "cannot resolve working directory"
cwd=\${cwd%?}
cwd=\${cwd%?}

if [ -n "\${MABOX_APPLE_FORWARD_ENV:-}" ]; then
    old_ifs=$IFS
    IFS=', '
    for key in $MABOX_APPLE_FORWARD_ENV; do
        case $key in
            ''|[0-9]*|*[!A-Za-z0-9_]*) continue ;;
        esac
        eval "mabox_is_set=\\\${$key+x}"
        if [ -n "$mabox_is_set" ]; then
            eval "mabox_val=\\$$key"
            printf '%s=%s\\000' "$key" "$mabox_val"
        fi
    done > "$call/env.tmp" && mv "$call/env.tmp" "$call/env" || fail "cannot publish Apple env"
    IFS=$old_ifs
fi

printf '%s\\000' "\${0##*/}" "$cwd" "$@" > "$call/request.tmp" &&
    mv "$call/request.tmp" "$call/request" || fail "cannot publish Apple command"

while [ ! -s "$call/done" ]; do
    [ -d "$call" ] || fail "Apple routing mailbox closed"
    sleep 0.1 2>/dev/null || sleep 1 || exit 125
done

status=$(cat "$call/done") || fail "cannot read Apple command status"
case $status in
    ''|*[!0-9]*) fail "invalid Apple command status" ;;
esac
[ "$status" -le 255 ] || fail "invalid Apple command status"
cat "$call/stdout" || fail "cannot read Apple command stdout"
cat "$call/stderr" >&2 || fail "cannot read Apple command stderr"
exit "$status"
`;

export type AppleCommandInput = string | readonly [string, ...string[]];
export type MacosLifecycle = "reuse" | "pause" | "ephemeral";
export type ExecutionTarget = "linux" | "macos" | "hybrid";

export interface ShimRequest {
  tool: string;
  cwd: string;
  args: string[];
  env: Record<string, string>;
}

export interface RouteDecision {
  target: "linux" | "macos";
  reason: string;
  matchedTool?: string;
  directMacosArgv?: [string, ...string[]];
  directEnv: Record<string, string>;
}

export interface CommandProfile {
  key: string;
  runs: number;
  appleRuns: number;
  linuxOnlyRuns: number;
  toolsSeen: string[];
  lastTarget: string;
  lastSeenUnixMs: number;
}

export interface RoutingMemorySummary {
  commandsTracked: number;
  totalRuns: number;
  appleRuns: number;
  linuxOnlyRuns: number;
  linuxOnlyRatio: number;
}

export interface AppleRoutingOptions {
  linuxPool?: string;
  macosPool?: string;
  macosImageRef?: string;
  macosProfile?: string;
  macosVcpuCount?: number;
  macosMemoryMib?: number;
  macosReadyTimeoutMs?: number;
  macosQueueIfUnavailable?: boolean;
  macosLifecycle?: MacosLifecycle;
  workspaceDir?: string | null;
  macosWorkspaceDir?: string | null;
  syncWorkspace?: boolean;
  appleTools?: readonly string[];
  forwardEnvKeys?: readonly string[];
  directAppleFastPath?: boolean;
  pollIntervalMs?: number;
  archiveMaxBytes?: number;
  repoKey?: string;
  mailboxRoot?: string;
}

export interface AppleRouterOpenOptions extends SandboxCreateOptions {
  routing?: AppleRoutingOptions;
  memory?: RoutingMemory;
}

export interface AppleRunOptions {
  cwd?: string;
  env?: Record<string, string>;
  timeoutMs?: number;
  onAppleCall?: (call: OffloadedAppleCall) => void | Promise<void>;
}

export interface OffloadedAppleCall {
  tool: string;
  resolvedCommand: string[];
  linuxCwd?: string;
  macosCwd?: string;
  exitCode: number;
  durationMs: number;
  syncToMacosBytes: number;
  syncFromMacosBytes: number;
  macosSandboxId: string;
  direct: boolean;
}

export interface AppleExecResult {
  result: ExecResult;
  target: ExecutionTarget;
  offloadedCalls: OffloadedAppleCall[];
  linuxDurationMs: number;
  macosDurationMs: number;
  macosSandboxId?: string;
  readonly ok: boolean;
  readonly exitCode: number;
  readonly stdout: Uint8Array;
  readonly stderr: Uint8Array;
  text(): string;
  stderrText(): string;
  throwIfFailed(): AppleExecResult;
}

export function isSafeForwardEnvKey(key: string): boolean {
  if (!key || BLOCKED_FORWARD_ENV_KEYS.has(key)) {
    return false;
  }
  if (key.startsWith("LD_") || key.startsWith("DYLD_") || key.startsWith("MABOX_")) {
    return false;
  }
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(key);
}

export function filterForwardEnv(
  env?: Record<string, string>,
  allowedKeys?: readonly string[],
): Record<string, string> {
  if (!env) {
    return {};
  }
  const allow = allowedKeys ? new Set(allowedKeys) : undefined;
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(env)) {
    if (!isSafeForwardEnvKey(key)) {
      continue;
    }
    if (allow && !allow.has(key)) {
      continue;
    }
    out[key] = String(value);
  }
  return out;
}

export function parseShimRequest(raw: Uint8Array, envRaw?: Uint8Array): ShimRequest {
  if (raw.length === 0 || raw[raw.length - 1] !== 0) {
    throw new Error("malformed Apple shim request: missing NUL terminator");
  }
  const fields: string[] = [];
  let start = 0;
  for (let i = 0; i < raw.length; i += 1) {
    if (raw[i] === 0) {
      fields.push(textDecoder.decode(raw.subarray(start, i)));
      start = i + 1;
    }
  }
  const rawTool = fields[0];
  const cwd = fields[1];
  if (fields.length < 2 || !rawTool || cwd === undefined) {
    throw new Error("malformed Apple shim request: expected tool and cwd");
  }

  const env: Record<string, string> = {};
  if (envRaw && envRaw.length > 0) {
    const limit = envRaw[envRaw.length - 1] === 0 ? envRaw.length - 1 : envRaw.length;
    let envStart = 0;
    for (let i = 0; i <= limit; i += 1) {
      if (i === limit || envRaw[i] === 0) {
        if (i > envStart) {
          const item = textDecoder.decode(envRaw.subarray(envStart, i));
          const eq = item.indexOf("=");
          if (eq > 0) {
            const key = item.slice(0, eq);
            const val = item.slice(eq + 1);
            if (isSafeForwardEnvKey(key)) {
              env[key] = val;
            }
          }
        }
        envStart = i + 1;
      }
    }
  }

  return {
    tool: posixPath.basename(rawTool),
    cwd,
    args: fields.slice(2),
    env,
  };
}

export function resolveMacosCommand(tool: string, args: readonly string[]): [string, ...string[]] {
  const base = posixPath.basename(tool);
  if (XCRUN_SUBTOOLS.has(base)) {
    return ["xcrun", base, ...args];
  }
  return [base, ...args];
}

function writeTarOctal(buf: Uint8Array, offset: number, width: number, value: number): void {
  const oct = Math.max(0, Math.floor(value)).toString(8).padStart(width - 1, "0");
  const bytes = textEncoder.encode(oct.slice(-(width - 1)));
  buf.set(bytes, offset);
  buf[offset + width - 1] = 0;
}

function createUstarHeader(name: string, size: number, mode: number, isDir: boolean): Uint8Array {
  const header = new Uint8Array(512);
  const nameBytes = textEncoder.encode(name);
  if (nameBytes.length > 100) {
    throw new Error(`tar entry name exceeds 100 bytes: ${name}`);
  }
  header.set(nameBytes, 0);
  writeTarOctal(header, 100, 8, mode);
  writeTarOctal(header, 108, 8, 0);
  writeTarOctal(header, 116, 8, 0);
  writeTarOctal(header, 124, 12, isDir ? 0 : size);
  writeTarOctal(header, 136, 12, Math.floor(Date.now() / 1000));
  header.fill(0x20, 148, 156);
  header[156] = isDir ? 0x35 : 0x30; // '5' dir, '0' file
  header.set(textEncoder.encode("ustar\0"), 257);
  header.set(textEncoder.encode("00"), 263);

  let checksum = 0;
  for (let i = 0; i < 512; i += 1) {
    checksum += header[i] ?? 0;
  }
  const chkStr = checksum.toString(8).padStart(6, "0");
  header.set(textEncoder.encode(chkStr), 148);
  header[154] = 0;
  header[155] = 0x20;
  return header;
}

export function buildShimMailboxTar(tools: readonly string[] = APPLE_TOOLS): Uint8Array {
  const shimBytes = textEncoder.encode(APPLE_SHIM_SCRIPT);
  const chunks: Uint8Array[] = [
    createUstarHeader("bin/", 0, 0o755, true),
    createUstarHeader("queue/", 0, 0o700, true),
  ];
  const seen = new Set<string>();
  for (const rawTool of tools) {
    const tool = posixPath.basename(rawTool.trim());
    if (!tool || seen.has(tool) || tool.includes("/") || tool === "." || tool === "..") {
      continue;
    }
    seen.add(tool);
    chunks.push(createUstarHeader(`bin/${tool}`, shimBytes.length, 0o755, false));
    chunks.push(shimBytes);
    const pad = (512 - (shimBytes.length % 512)) % 512;
    if (pad > 0) {
      chunks.push(new Uint8Array(pad));
    }
  }
  chunks.push(new Uint8Array(1024)); // EOF marker (two 512-byte zero blocks)
  const total = chunks.reduce((acc, c) => acc + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

export function wrapCommandWithAppleShims(
  command: AppleCommandInput,
  mailbox: string,
  options?: { env?: Record<string, string>; forwardEnvKeys?: readonly string[] },
): { command: [string, ...string[]]; env: Record<string, string> } {
  const { program, args } = normalizeCommand(command);
  const env: Record<string, string> = { ...(options?.env ?? {}) };
  env.MABOX_APPLE_MAILBOX = mailbox;
  const keys = (options?.forwardEnvKeys ?? DEFAULT_FORWARD_ENV_KEYS).filter(isSafeForwardEnvKey);
  if (keys.length > 0 && !env.MABOX_APPLE_FORWARD_ENV) {
    env.MABOX_APPLE_FORWARD_ENV = keys.join(",");
  }
  if (env.PATH !== undefined) {
    env.PATH = env.PATH ? `${mailbox}/bin:${env.PATH}` : `${mailbox}/bin`;
  }

  const base = posixPath.basename(program);
  const flag = args[0];
  const script = args[1];
  if (
    SHELL_BASENAMES.has(base) &&
    args.length >= 2 &&
    (flag === "-c" || flag === "-lc") &&
    script !== undefined
  ) {
    const injected =
      'PATH="$MABOX_APPLE_MAILBOX/bin${PATH:+:$PATH}"; export PATH\n' + script;
    return {
      command: [program, flag, injected, ...args.slice(2)],
      env,
    };
  }

  return {
    command: [
      "/bin/sh",
      "-c",
      'PATH="$MABOX_APPLE_MAILBOX/bin${PATH:+:$PATH}"; export PATH; exec "$@"',
      "mabox-apple-router",
      program,
      ...args,
    ],
    env,
  };
}

export function translateGuestCwd(
  guestCwd: string | undefined,
  linuxWorkspace: string | null | undefined,
  macosWorkspace: string | null | undefined,
): string | undefined {
  const normMacos = macosWorkspace ? posixPath.normalize(macosWorkspace) : undefined;
  if (!guestCwd) {
    return normMacos;
  }
  const normCwd = posixPath.normalize(guestCwd);
  if (linuxWorkspace && normMacos) {
    const normLinux = posixPath.normalize(linuxWorkspace);
    if (normCwd === normLinux) {
      return normMacos;
    }
    const prefix = normLinux === "/" ? "/" : `${normLinux}/`;
    if (normCwd.startsWith(prefix)) {
      const rel = normCwd.slice(prefix.length);
      if (rel && !rel.startsWith("..") && !`/${rel}/`.includes("/../")) {
        return posixPath.normalize(posixPath.join(normMacos, rel));
      }
    }
  }
  return normMacos;
}

function splitSimpleShellCommand(script: string): string[] | null {
  const tokens: string[] = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  let hasToken = false;

  for (let i = 0; i < script.length; i += 1) {
    const ch = script[i]!;
    if (escaped) {
      current += ch;
      escaped = false;
      hasToken = true;
      continue;
    }
    if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      } else {
        current += ch;
      }
      hasToken = true;
      continue;
    }
    if (inDouble) {
      if (ch === '"') {
        inDouble = false;
      } else if (ch === "\\") {
        escaped = true;
      } else {
        current += ch;
      }
      hasToken = true;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      hasToken = true;
    } else if (ch === "'") {
      inSingle = true;
      hasToken = true;
    } else if (ch === '"') {
      inDouble = true;
      hasToken = true;
    } else if (ch === " " || ch === "\t") {
      if (hasToken) {
        tokens.push(current);
        current = "";
        hasToken = false;
      }
    } else {
      current += ch;
      hasToken = true;
    }
  }
  if (inSingle || inDouble || escaped) {
    return null;
  }
  if (hasToken) {
    tokens.push(current);
  }
  return tokens;
}

function unwrapEnvPrefix(tokens: readonly string[]): {
  tokens: string[];
  env: Record<string, string>;
} {
  let idx = 0;
  const env: Record<string, string> = {};
  while (idx < tokens.length) {
    const tok = tokens[idx]!;
    if (idx === 0 && posixPath.basename(tok) === "env") {
      idx += 1;
      while (idx < tokens.length) {
        const opt = tokens[idx]!;
        if (opt === "-i" || opt === "--ignore-environment" || opt === "--") {
          idx += 1;
          if (opt === "--") {
            break;
          }
        } else {
          break;
        }
      }
      continue;
    }
    const eq = tok.indexOf("=");
    if (eq > 0) {
      const key = tok.slice(0, eq);
      const val = tok.slice(eq + 1);
      if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
        if (isSafeForwardEnvKey(key)) {
          env[key] = val;
        }
        idx += 1;
        continue;
      }
    }
    break;
  }
  return { tokens: tokens.slice(idx), env };
}

export function commandSignature(command: AppleCommandInput, repoKey?: string): string {
  const { program, args } = normalizeCommand(command);
  const base = posixPath.basename(program);
  const sig =
    SHELL_BASENAMES.has(base) && args.length >= 2 && (args[0] === "-c" || args[0] === "-lc")
      ? `sh:${(args[1] ?? "").trim().replace(/\s+/g, " ")}`
      : [base, ...args.slice(0, 4)].join(" ");
  return repoKey ? `${repoKey}::${sig}` : sig;
}

export class RoutingMemory {
  readonly #entries = new Map<string, CommandProfile>();

  record(
    key: string,
    params: {
      touchedApple: boolean;
      tools?: readonly string[];
      target?: string;
      nowUnixMs?: number;
    },
  ): CommandProfile {
    const prev = this.#entries.get(key);
    const seen = new Set<string>(prev?.toolsSeen ?? []);
    for (const tool of params.tools ?? []) {
      if (tool) {
        seen.add(posixPath.basename(tool));
      }
    }
    const profile: CommandProfile = {
      key,
      runs: (prev?.runs ?? 0) + 1,
      appleRuns: (prev?.appleRuns ?? 0) + (params.touchedApple ? 1 : 0),
      linuxOnlyRuns: (prev?.linuxOnlyRuns ?? 0) + (params.touchedApple ? 0 : 1),
      toolsSeen: [...seen].sort(),
      lastTarget: params.target ?? "linux",
      lastSeenUnixMs: params.nowUnixMs ?? Date.now(),
    };
    this.#entries.set(key, profile);
    return profile;
  }

  profileFor(key: string): CommandProfile | undefined {
    return this.#entries.get(key);
  }

  allProfiles(): CommandProfile[] {
    return [...this.#entries.values()];
  }

  summary(): RoutingMemorySummary {
    let totalRuns = 0;
    let appleRuns = 0;
    let linuxOnlyRuns = 0;
    for (const p of this.#entries.values()) {
      totalRuns += p.runs;
      appleRuns += p.appleRuns;
      linuxOnlyRuns += p.linuxOnlyRuns;
    }
    return {
      commandsTracked: this.#entries.size,
      totalRuns,
      appleRuns,
      linuxOnlyRuns,
      linuxOnlyRatio: totalRuns > 0 ? linuxOnlyRuns / totalRuns : 0,
    };
  }

  async save(filePath: string): Promise<void> {
    const payload: Record<string, Omit<CommandProfile, "key">> = {};
    for (const [key, p] of this.#entries.entries()) {
      payload[key] = {
        runs: p.runs,
        appleRuns: p.appleRuns,
        linuxOnlyRuns: p.linuxOnlyRuns,
        toolsSeen: p.toolsSeen,
        lastTarget: p.lastTarget,
        lastSeenUnixMs: p.lastSeenUnixMs,
      };
    }
    await mkdir(dirname(filePath), { recursive: true });
    const tmp = `${filePath}.tmp`;
    await writeFile(tmp, JSON.stringify(payload, null, 2), "utf8");
    await rename(tmp, filePath);
  }

  static async load(filePath: string): Promise<RoutingMemory> {
    const mem = new RoutingMemory();
    try {
      const raw = JSON.parse(await readFile(filePath, "utf8")) as Record<
        string,
        Partial<CommandProfile>
      >;
      for (const [key, item] of Object.entries(raw)) {
        if (!item || typeof item !== "object") {
          continue;
        }
        mem.#entries.set(key, {
          key,
          runs: Number(item.runs ?? 0),
          appleRuns: Number(item.appleRuns ?? 0),
          linuxOnlyRuns: Number(item.linuxOnlyRuns ?? 0),
          toolsSeen: Array.isArray(item.toolsSeen) ? item.toolsSeen.map(String) : [],
          lastTarget: String(item.lastTarget ?? "linux"),
          lastSeenUnixMs: Number(item.lastSeenUnixMs ?? 0),
        });
      }
    } catch {
      // Missing or unreadable file returns an empty memory instance.
    }
    return mem;
  }
}

export function classifyCommand(
  command: AppleCommandInput,
  options?: {
    appleTools?: readonly string[];
    memory?: RoutingMemory;
    memoryKey?: string;
  },
): RouteDecision {
  const toolSet = new Set((options?.appleTools ?? APPLE_TOOLS).map((t) => posixPath.basename(t)));
  const { program, args } = normalizeCommand(command);

  const direct = unwrapEnvPrefix([program, ...args]);
  if (direct.tokens.length > 0) {
    const base = posixPath.basename(direct.tokens[0]!);
    if (toolSet.has(base)) {
      return {
        target: "macos",
        reason: "direct_apple_tool",
        matchedTool: base,
        directMacosArgv: resolveMacosCommand(base, direct.tokens.slice(1)),
        directEnv: direct.env,
      };
    }
  }

  const base = posixPath.basename(program);
  if (
    SHELL_BASENAMES.has(base) &&
    args.length === 2 &&
    (args[0] === "-c" || args[0] === "-lc")
  ) {
    const script = (args[1] ?? "").trim();
    if (script && !SHELL_COMPOUND_MARKERS.some((m) => script.includes(m))) {
      const parsed = splitSimpleShellCommand(script);
      if (parsed && parsed.length > 0) {
        const unwrapped = unwrapEnvPrefix(parsed);
        if (unwrapped.tokens.length > 0) {
          const shellBase = posixPath.basename(unwrapped.tokens[0]!);
          if (toolSet.has(shellBase)) {
            return {
              target: "macos",
              reason: "direct_apple_shell_command",
              matchedTool: shellBase,
              directMacosArgv: resolveMacosCommand(shellBase, unwrapped.tokens.slice(1)),
              directEnv: unwrapped.env,
            };
          }
        }
      }
    }
  }

  if (options?.memory) {
    const key = options.memoryKey ?? commandSignature(command);
    const profile = options.memory.profileFor(key);
    if (profile && profile.appleRuns > 0) {
      return {
        target: "linux",
        reason: "linux_primary_known_hybrid",
        matchedTool: profile.toolsSeen[0],
        directEnv: {},
      };
    }
  }

  return { target: "linux", reason: "linux_primary_with_apple_shims", directEnv: {} };
}

function isNotFoundError(err: unknown): boolean {
  if (err instanceof MaboxApiError && (err.status === 404 || err.status === 410)) {
    return true;
  }
  const msg = (err instanceof Error ? err.message : String(err)).toLowerCase();
  return msg.includes("no such file") || msg.includes("not found") || msg.includes("enoent");
}

function makeAppleExecResult(params: {
  result: ExecResult;
  target: ExecutionTarget;
  offloadedCalls: OffloadedAppleCall[];
  linuxDurationMs: number;
  macosDurationMs: number;
  macosSandboxId?: string;
}): AppleExecResult {
  const out: AppleExecResult = {
    result: params.result,
    target: params.target,
    offloadedCalls: params.offloadedCalls,
    linuxDurationMs: params.linuxDurationMs,
    macosDurationMs: params.macosDurationMs,
    macosSandboxId: params.macosSandboxId,
    get ok() {
      return params.result.ok;
    },
    get exitCode() {
      return params.result.exitCode;
    },
    get stdout() {
      return params.result.stdout;
    },
    get stderr() {
      return params.result.stderr;
    },
    text() {
      return params.result.text();
    },
    stderrText() {
      return params.result.stderrText();
    },
    throwIfFailed() {
      params.result.throwIfFailed();
      return out;
    },
  };
  return out;
}

function delay(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal?.aborted) {
      resolve();
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export class AppleRouter {
  readonly linuxSandbox: Sandbox;
  readonly memory: RoutingMemory;
  readonly #options: Required<
    Pick<
      AppleRoutingOptions,
      | "linuxPool"
      | "macosPool"
      | "macosImageRef"
      | "macosVcpuCount"
      | "macosMemoryMib"
      | "macosReadyTimeoutMs"
      | "macosQueueIfUnavailable"
      | "macosLifecycle"
      | "syncWorkspace"
      | "appleTools"
      | "forwardEnvKeys"
      | "directAppleFastPath"
      | "pollIntervalMs"
    >
  > &
    Pick<
      AppleRoutingOptions,
      | "macosProfile"
      | "workspaceDir"
      | "macosWorkspaceDir"
      | "archiveMaxBytes"
      | "repoKey"
      | "mailboxRoot"
    >;
  readonly #ownsLinuxSandbox: boolean;
  readonly #ownsMacosSandbox: boolean;
  readonly #macosSandboxFactory?: () => Promise<Sandbox>;
  #macosSandbox?: Sandbox;
  #macosPaused = false;
  #mailbox?: string;
  #closed = false;

  constructor(
    linuxSandbox: Sandbox,
    params?: {
      routing?: AppleRoutingOptions;
      macosSandbox?: Sandbox;
      macosSandboxFactory?: () => Promise<Sandbox>;
      memory?: RoutingMemory;
      ownsLinuxSandbox?: boolean;
    },
  ) {
    const r = params?.routing ?? {};
    this.linuxSandbox = linuxSandbox;
    this.memory = params?.memory ?? new RoutingMemory();
    this.#ownsLinuxSandbox = Boolean(params?.ownsLinuxSandbox);
    this.#macosSandbox = params?.macosSandbox;
    this.#ownsMacosSandbox = !params?.macosSandbox;
    this.#macosSandboxFactory = params?.macosSandboxFactory;
    this.#options = {
      linuxPool: r.linuxPool ?? "default",
      macosPool: r.macosPool ?? "macos-arm64",
      macosImageRef: r.macosImageRef ?? "macos",
      macosProfile: r.macosProfile,
      macosVcpuCount: r.macosVcpuCount ?? 4,
      macosMemoryMib: r.macosMemoryMib ?? 4096,
      macosReadyTimeoutMs: r.macosReadyTimeoutMs ?? 120_000,
      macosQueueIfUnavailable: r.macosQueueIfUnavailable ?? true,
      macosLifecycle: r.macosLifecycle ?? "reuse",
      workspaceDir: r.workspaceDir === undefined ? "/workspace" : r.workspaceDir,
      macosWorkspaceDir: r.macosWorkspaceDir,
      syncWorkspace: r.syncWorkspace ?? true,
      appleTools: r.appleTools ?? APPLE_TOOLS,
      forwardEnvKeys: r.forwardEnvKeys ?? DEFAULT_FORWARD_ENV_KEYS,
      directAppleFastPath: r.directAppleFastPath ?? true,
      pollIntervalMs: r.pollIntervalMs ?? 50,
      archiveMaxBytes: r.archiveMaxBytes,
      repoKey: r.repoKey,
      mailboxRoot: r.mailboxRoot,
    };
  }

  static async open(options: AppleRouterOpenOptions = {}): Promise<AppleRouter> {
    const { routing, memory, ...createOpts } = options;
    const linuxPool = routing?.linuxPool ?? createOpts.pool ?? "default";
    const linuxSandbox = await Sandbox.create({
      ...createOpts,
      pool: linuxPool,
    });
    return new AppleRouter(linuxSandbox, {
      routing: { ...routing, linuxPool },
      memory,
      ownsLinuxSandbox: true,
    });
  }

  get macosSandbox(): Sandbox | undefined {
    return this.#macosSandbox;
  }

  get mailboxPath(): string | undefined {
    return this.#mailbox;
  }

  #effectiveMacosWorkspace(): string | null | undefined {
    return this.#options.macosWorkspaceDir !== undefined
      ? this.#options.macosWorkspaceDir
      : this.#options.workspaceDir;
  }

  #chooseMailboxPath(): string {
    const token = randomBytes(8).toString("hex");
    if (this.#options.mailboxRoot) {
      return posixPath.join(posixPath.normalize(this.#options.mailboxRoot), `mabox-apple-${token}`);
    }
    const ws = this.#options.workspaceDir ? posixPath.normalize(this.#options.workspaceDir) : "";
    const base = ws === "/tmp" || ws.startsWith("/tmp/") ? "/var/tmp" : "/tmp";
    return posixPath.join(base, `mabox-apple-${token}`);
  }

  async #ensureMailbox(): Promise<string> {
    if (this.#mailbox) {
      return this.#mailbox;
    }
    const mailbox = this.#chooseMailboxPath();
    const tarBytes = buildShimMailboxTar(this.#options.appleTools);
    try {
      await this.linuxSandbox.fs.uploadArchive(mailbox, tarBytes, { createParents: true });
    } catch {
      const shimB64 = Buffer.from(APPLE_SHIM_SCRIPT, "utf8").toString("base64");
      const tools = this.#options.appleTools
        .map((t) => posixPath.basename(t.trim()))
        .filter((t) => t && !t.includes("/") && t !== "." && t !== "..");
      const script =
        'set -eu; umask 077; mkdir -p "$1/bin" "$1/queue"; shift; ' +
        'for tool in "$@"; do printf "%s" "$MABOX_APPLE_SHIM_B64" | base64 -d > "$MABOX_APPLE_MAILBOX_INIT/bin/$tool"; ' +
        'chmod 0755 "$MABOX_APPLE_MAILBOX_INIT/bin/$tool"; done';
      const res = await this.linuxSandbox.exec(
        ["/bin/sh", "-c", script, "mabox-shim-init", mailbox, ...tools],
        {
          env: {
            MABOX_APPLE_SHIM_B64: shimB64,
            MABOX_APPLE_MAILBOX_INIT: mailbox,
          },
        },
      );
      res.throwIfFailed();
    }
    this.#mailbox = mailbox;
    return mailbox;
  }

  async #acquireMacosSandbox(): Promise<Sandbox> {
    if (this.#macosSandbox) {
      if (this.#macosPaused) {
        await this.#macosSandbox.resume({ timeoutMs: this.#options.macosReadyTimeoutMs });
        this.#macosPaused = false;
      }
      return this.#macosSandbox;
    }
    const sb = this.#macosSandboxFactory
      ? await this.#macosSandboxFactory()
      : await Sandbox.create({
          endpoint: this.linuxSandbox.client.endpoint,
          token: this.linuxSandbox.client.token,
          edgeEndpoint: this.linuxSandbox.client.edgeEndpoint,
          edgeToken: this.linuxSandbox.client.edgeToken,
          tenant: this.linuxSandbox.tenant,
          pool: this.#options.macosPool,
          imageRef: this.#options.macosImageRef,
          profile: this.#options.macosProfile,
          vcpuCount: this.#options.macosVcpuCount,
          memoryMib: this.#options.macosMemoryMib,
          readyTimeoutMs: this.#options.macosReadyTimeoutMs,
          queueIfUnavailable: this.#options.macosQueueIfUnavailable,
          labels: { "mabox.apple_router.linux_sandbox": this.linuxSandbox.id },
        });
    this.#macosSandbox = sb;
    this.#macosPaused = false;
    return sb;
  }

  async #afterRunReleaseMacos(): Promise<void> {
    const sb = this.#macosSandbox;
    if (!sb || !this.#ownsMacosSandbox) {
      return;
    }
    if (this.#options.macosLifecycle === "pause" && !this.#macosPaused) {
      await sb.pause({ timeoutMs: this.#options.macosReadyTimeoutMs });
      this.#macosPaused = true;
    } else if (this.#options.macosLifecycle === "ephemeral") {
      this.#macosSandbox = undefined;
      this.#macosPaused = false;
      await sb.destroy();
    }
  }

  async #syncLinuxToMacos(macosSb: Sandbox): Promise<number> {
    const ws = this.#options.workspaceDir;
    const macWs = this.#effectiveMacosWorkspace();
    if (!this.#options.syncWorkspace || !ws || !macWs) {
      return 0;
    }
    try {
      const st = await this.linuxSandbox.fs.stat(ws);
      if (!st.exists) {
        return 0;
      }
    } catch {
      return 0;
    }
    const tarBytes = await this.linuxSandbox.fs.downloadArchive(ws, {
      maxBytes: this.#options.archiveMaxBytes,
    });
    await macosSb.fs.uploadArchive(macWs, tarBytes, {
      createParents: true,
      maxBytes: this.#options.archiveMaxBytes,
    });
    return tarBytes.length;
  }

  async #syncMacosToLinux(macosSb: Sandbox): Promise<number> {
    const ws = this.#options.workspaceDir;
    const macWs = this.#effectiveMacosWorkspace();
    if (!this.#options.syncWorkspace || !ws || !macWs) {
      return 0;
    }
    try {
      const st = await macosSb.fs.stat(macWs);
      if (!st.exists) {
        return 0;
      }
    } catch {
      return 0;
    }
    const tarBytes = await macosSb.fs.downloadArchive(macWs, {
      maxBytes: this.#options.archiveMaxBytes,
    });
    await this.linuxSandbox.fs.uploadArchive(ws, tarBytes, {
      createParents: true,
      maxBytes: this.#options.archiveMaxBytes,
    });
    return tarBytes.length;
  }

  async #executeOnMacos(params: {
    tool: string;
    resolvedArgv: [string, ...string[]];
    linuxCwd?: string;
    env?: Record<string, string>;
    timeoutMs?: number;
    direct: boolean;
  }): Promise<{ result: ExecResult; call: OffloadedAppleCall }> {
    const t0 = Date.now();
    const macosSb = await this.#acquireMacosSandbox();
    const toBytes = await this.#syncLinuxToMacos(macosSb);
    const macCwd = translateGuestCwd(
      params.linuxCwd,
      this.#options.workspaceDir,
      this.#effectiveMacosWorkspace(),
    );
    const result = await macosSb.exec(params.resolvedArgv, {
      cwd: macCwd,
      env: params.env && Object.keys(params.env).length > 0 ? params.env : undefined,
      timeoutMs: params.timeoutMs,
    });
    const fromBytes = await this.#syncMacosToLinux(macosSb);
    const call: OffloadedAppleCall = {
      tool: params.tool,
      resolvedCommand: [...params.resolvedArgv],
      linuxCwd: params.linuxCwd,
      macosCwd: macCwd,
      exitCode: result.exitCode,
      durationMs: Math.max(0, Date.now() - t0),
      syncToMacosBytes: toBytes,
      syncFromMacosBytes: fromBytes,
      macosSandboxId: macosSb.id,
      direct: params.direct,
    };
    return { result, call };
  }

  async #handleShimCall(
    callDir: string,
    params: {
      baseForwardEnv: Record<string, string>;
      timeoutMs?: number;
      offloadedCalls: OffloadedAppleCall[];
      onAppleCall?: (call: OffloadedAppleCall) => void | Promise<void>;
    },
  ): Promise<void> {
    const reqBytes = await this.linuxSandbox.fs.readFile(posixPath.join(callDir, "request"));
    let envBytes: Uint8Array | undefined;
    try {
      envBytes = await this.linuxSandbox.fs.readFile(posixPath.join(callDir, "env"));
    } catch (err) {
      if (!isNotFoundError(err)) {
        throw err;
      }
    }
    const req = parseShimRequest(reqBytes, envBytes);
    const mergedEnv = { ...params.baseForwardEnv, ...req.env };
    const resolvedArgv = resolveMacosCommand(req.tool, req.args);
    try {
      const { result, call } = await this.#executeOnMacos({
        tool: req.tool,
        resolvedArgv,
        linuxCwd: req.cwd,
        env: mergedEnv,
        timeoutMs: params.timeoutMs,
        direct: false,
      });
      params.offloadedCalls.push(call);
      if (params.onAppleCall) {
        await params.onAppleCall(call);
      }
      await this.linuxSandbox.fs.writeFile(posixPath.join(callDir, "stdout"), result.stdout);
      await this.linuxSandbox.fs.writeFile(posixPath.join(callDir, "stderr"), result.stderr);
      const exitByte = Math.max(0, Math.min(255, Math.trunc(result.exitCode)));
      await this.linuxSandbox.fs.writeFile(posixPath.join(callDir, "done"), `${exitByte}\n`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      await this.linuxSandbox.fs.writeFile(posixPath.join(callDir, "stdout"), new Uint8Array());
      await this.linuxSandbox.fs.writeFile(
        posixPath.join(callDir, "stderr"),
        `mabox: Apple offload for ${req.tool} failed: ${msg}\n`,
      );
      await this.linuxSandbox.fs.writeFile(posixPath.join(callDir, "done"), "125\n");
    }
  }

  async run(command: AppleCommandInput, options: AppleRunOptions = {}): Promise<AppleExecResult> {
    if (this.#closed) {
      throw new Error("AppleRouter is already closed");
    }
    const memKey = commandSignature(command, this.#options.repoKey);
    const decision = classifyCommand(command, {
      appleTools: this.#options.appleTools,
      memory: this.memory,
      memoryKey: memKey,
    });
    const baseForwardEnv = filterForwardEnv(options.env, this.#options.forwardEnvKeys);

    if (
      this.#options.directAppleFastPath &&
      decision.target === "macos" &&
      decision.directMacosArgv
    ) {
      const mergedEnv = { ...baseForwardEnv, ...decision.directEnv };
      let execOut: { result: ExecResult; call: OffloadedAppleCall };
      try {
        execOut = await this.#executeOnMacos({
          tool: decision.matchedTool ?? decision.directMacosArgv[0],
          resolvedArgv: decision.directMacosArgv,
          linuxCwd: options.cwd ?? this.#options.workspaceDir ?? undefined,
          env: mergedEnv,
          timeoutMs: options.timeoutMs,
          direct: true,
        });
        if (options.onAppleCall) {
          await options.onAppleCall(execOut.call);
        }
      } finally {
        await this.#afterRunReleaseMacos();
      }
      this.memory.record(memKey, {
        touchedApple: true,
        tools: [execOut.call.tool],
        target: "macos",
      });
      return makeAppleExecResult({
        result: execOut.result,
        target: "macos",
        offloadedCalls: [execOut.call],
        linuxDurationMs: 0,
        macosDurationMs: execOut.call.durationMs,
        macosSandboxId: execOut.call.macosSandboxId,
      });
    }

    const mailbox = await this.#ensureMailbox();
    const queueDir = posixPath.join(mailbox, "queue");
    const wrapped = wrapCommandWithAppleShims(command, mailbox, {
      env: options.env,
      forwardEnvKeys: this.#options.forwardEnvKeys,
    });

    const abort = new AbortController();
    const offloadedCalls: OffloadedAppleCall[] = [];
    const handled = new Set<string>();

    const pollLoop = async (): Promise<void> => {
      while (!abort.signal.aborted) {
        let entries;
        try {
          entries = await this.linuxSandbox.fs.listDir(queueDir);
        } catch {
          await delay(this.#options.pollIntervalMs, abort.signal);
          continue;
        }
        let didWork = false;
        entries.sort((a, b) => a.name.localeCompare(b.name));
        for (const entry of entries) {
          if (!entry.isDir || handled.has(entry.name)) {
            continue;
          }
          const callDir = posixPath.join(queueDir, entry.name);
          try {
            const st = await this.linuxSandbox.fs.stat(posixPath.join(callDir, "request"));
            if (!st.exists) {
              continue;
            }
          } catch {
            continue;
          }
          handled.add(entry.name);
          didWork = true;
          await this.#handleShimCall(callDir, {
            baseForwardEnv,
            timeoutMs: options.timeoutMs,
            offloadedCalls,
            onAppleCall: options.onAppleCall,
          });
        }
        if (!didWork) {
          await delay(this.#options.pollIntervalMs, abort.signal);
        }
      }
    };

    const t0 = Date.now();
    const pollerPromise = pollLoop();
    let linuxRes: ExecResult;
    try {
      linuxRes = await this.linuxSandbox.exec(wrapped.command, {
        cwd: options.cwd,
        env: wrapped.env,
        timeoutMs: options.timeoutMs,
      });
    } finally {
      abort.abort();
      await pollerPromise;
      if (offloadedCalls.length > 0) {
        await this.#afterRunReleaseMacos();
      }
    }

    const totalMs = Math.max(0, Date.now() - t0);
    const macosMs = offloadedCalls.reduce((acc, c) => acc + c.durationMs, 0);
    const linuxMs = Math.max(0, totalMs - macosMs);
    const target: ExecutionTarget = offloadedCalls.length > 0 ? "hybrid" : "linux";
    this.memory.record(memKey, {
      touchedApple: offloadedCalls.length > 0,
      tools: offloadedCalls.map((c) => c.tool),
      target,
    });
    return makeAppleExecResult({
      result: linuxRes,
      target,
      offloadedCalls,
      linuxDurationMs: linuxMs,
      macosDurationMs: macosMs,
      macosSandboxId: offloadedCalls[offloadedCalls.length - 1]?.macosSandboxId,
    });
  }

  async close(): Promise<void> {
    if (this.#closed) {
      return;
    }
    this.#closed = true;
    if (this.#mailbox) {
      const mailbox = this.#mailbox;
      this.#mailbox = undefined;
      try {
        await this.linuxSandbox.fs.rm(mailbox, { recursive: true, force: true });
      } catch {
        // Best-effort cleanup.
      }
    }
    if (this.#macosSandbox && this.#ownsMacosSandbox) {
      const sb = this.#macosSandbox;
      this.#macosSandbox = undefined;
      this.#macosPaused = false;
      try {
        await sb.destroy();
      } catch {
        // Best-effort cleanup.
      }
    }
    if (this.#ownsLinuxSandbox) {
      try {
        await this.linuxSandbox.destroy();
      } catch {
        // Best-effort cleanup.
      }
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}
