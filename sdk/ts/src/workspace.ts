import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, posix } from "node:path";

import type { ExecOptions, ExecResult } from "./exec.ts";
import {
  Mount,
  type MountConfig,
  type SecretConfig,
  allowAllNetwork,
  allowHosts,
  denyAllNetwork,
} from "./policy.ts";
import {
  type AgentToolDefinition,
  MaboxClient,
  Sandbox,
} from "./sandbox.ts";
import type { TemplateRecordView } from "./template.ts";

export const DEFAULT_WORKSPACE_HIDE_PATHS: readonly string[] = [
  ".env",
  ".env.*",
  ".git/hooks",
  "*.pem",
  "*.key",
];

export const DEFAULT_MAX_PATCH_BYTES = 32 * 1024 * 1024;

const SAFE_GIT_ARGS = [
  "-c",
  "core.hooksPath=/dev/null",
  "-c",
  "core.fsmonitor=false",
  "-c",
  "core.autocrlf=false",
  "-c",
  "protocol.file.allow=never",
];

export interface WorkspacePatchSummary {
  filesChanged: number;
  added: string[];
  modified: string[];
  deleted: string[];
  renamed: Array<[string, string]>;
  insertions: number;
  deletions: number;
  patchBytes: number;
}

export interface WorkspaceStepView {
  stepIndex: number;
  commitSha: string;
  message: string;
  createdAtUnixMs: number;
  vmCheckpointId?: string;
}

export interface WorkspaceSummary {
  name: string;
  sandboxId: string;
  parentWorktree: string | null;
  baseSpec: string;
  baseCommit: string;
  stepCount: number;
  lastCheckpointId: string | null;
  createdAtUnixMs: number;
}

export interface WorkspaceProjectOptions {
  client?: MaboxClient;
  endpoint?: string;
  token?: string;
  tenant?: string;
  template?: string;
  workdir?: string;
  defaultBase?: string;
  publishBranchPrefix?: string;
  idleEvictSecs?: number;
  vcpuCount?: number;
  memoryMib?: number;
  hide?: string[];
  allowHosts?: string[];
  allowPrivateIps?: boolean;
  secrets?: Record<string, SecretConfig>;
  testCmd?: string;
}

export interface WorkspaceForkOptions {
  base?: "working-tree" | "HEAD" | string;
  fetch?: boolean;
  from?: Workspace | string;
  template?: string;
  allowHosts?: string[];
  secrets?: Record<string, SecretConfig>;
  hide?: string[];
  includeDefaultHides?: boolean;
  vcpuCount?: number;
  memoryMib?: number;
}

export interface WorkspaceDiffResult {
  worktree: string;
  base: string;
  patch: string;
  summary: WorkspacePatchSummary;
}

export interface WorkspaceMergeResult {
  status: "clean" | "conflict" | "verify_failed";
  target: string;
  source: string;
  stepCommit?: string;
  conflicts: string[];
  verifyExitCode?: number;
  verifyOutput?: string;
}

export type WorkspacePublishMode = "branch" | "working-tree" | "patch";

export interface WorkspacePublishOptions {
  mode?: WorkspacePublishMode;
  branch?: string;
  message?: string;
  verify?: boolean;
  force?: boolean;
  maxPatchBytes?: number;
}

export interface WorkspacePublishResult {
  mode: WorkspacePublishMode;
  worktree: string;
  branch?: {
    branch: string;
    commitSha: string;
    parentCommit: string;
  };
  summary: WorkspacePatchSummary;
  patch?: string;
}

function runHostGit(
  repoRoot: string,
  args: string[],
  options?: { input?: Buffer | string; env?: NodeJS.ProcessEnv },
): Buffer {
  return execFileSync("git", [...SAFE_GIT_ARGS, "-C", repoRoot, ...args], {
    input: options?.input,
    env: options?.env ?? process.env,
    stdio: ["pipe", "pipe", "pipe"],
    maxBuffer: 64 * 1024 * 1024,
  });
}

function isLocalEndpoint(endpoint: string): boolean {
  try {
    const u = new URL(endpoint);
    return u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "::1";
  } catch {
    return false;
  }
}

function globMatch(pattern: string, text: string): boolean {
  const p = [...pattern];
  const t = [...text];
  const matchAt = (pi: number, ti: number): boolean => {
    while (ti < t.length) {
      if (pi + 1 < p.length && p[pi] === "*" && p[pi + 1] === "*") {
        let nextPi = pi + 2;
        if (nextPi < p.length && p[nextPi] === "/") {
          nextPi += 1;
        }
        if (matchAt(nextPi, ti)) {
          return true;
        }
        ti += 1;
        continue;
      }
      if (pi < p.length && ((p[pi] === "?" && t[ti] !== "/") || p[pi] === t[ti])) {
        pi += 1;
        ti += 1;
        continue;
      }
      if (pi < p.length && p[pi] === "*") {
        for (let k = ti; k <= t.length; k += 1) {
          if (k > ti && t[k - 1] === "/") {
            break;
          }
          if (matchAt(pi + 1, k)) {
            return true;
          }
        }
        return false;
      }
      return false;
    }
    while (pi < p.length) {
      if (pi + 1 < p.length && p[pi] === "*" && p[pi + 1] === "*") {
        pi += 2;
        if (pi < p.length && p[pi] === "/") {
          pi += 1;
        }
      } else if (p[pi] === "*") {
        pi += 1;
      } else {
        break;
      }
    }
    return pi === p.length;
  };
  return matchAt(0, 0);
}

/** Checks whether `relPath` matches any configured `hidePaths` rule. */
export function isWorkspacePathHidden(relPath: string, hidePaths: readonly string[]): boolean {
  const normalized = relPath.replace(/^\.\/+/, "").replace(/^\/+/, "");
  if (!normalized) {
    return false;
  }
  const candidate = normalized.toLowerCase();
  for (const raw of hidePaths) {
    const rule = raw
      .trim()
      .replace(/^\.\/+/, "")
      .replace(/^\/+/, "")
      .replace(/\/+$/, "")
      .toLowerCase();
    if (!rule) {
      continue;
    }
    if (candidate === rule || candidate.startsWith(`${rule}/`)) {
      return true;
    }
    if (rule.includes("/")) {
      if (globMatch(rule, candidate) || globMatch(`${rule}/**`, candidate)) {
        return true;
      }
    } else if (candidate.split("/").some((seg) => globMatch(rule, seg))) {
      return true;
    }
  }
  return false;
}

/** Validates a single repository-relative POSIX path against traversal, `.git`, and hidden files. */
export function validateWorkspaceRelativePath(path: string, hidePaths: readonly string[]): void {
  if (!path) {
    throw new Error("unsafe patch rejected: empty path");
  }
  if (path.includes("\0")) {
    throw new Error(`unsafe patch rejected: NUL byte in path ${JSON.stringify(path)}`);
  }
  if (path.startsWith("/") || path.startsWith("\\") || path.includes("\\")) {
    throw new Error(`unsafe patch rejected: non-relative or backslash path \`${path}\``);
  }
  if (/^[A-Za-z]:/.test(path)) {
    throw new Error(`unsafe patch rejected: Windows drive prefix in path \`${path}\``);
  }
  const normalized = path.replace(/^\.\/+/, "");
  for (const part of normalized.split("/")) {
    if (!part || part === "." || part === "..") {
      throw new Error(`unsafe patch rejected: forbidden segment \`${part}\` in \`${path}\``);
    }
    if (part.toLowerCase() === ".git") {
      throw new Error(`unsafe patch rejected: forbidden Git metadata path \`${path}\``);
    }
  }
  if (isWorkspacePathHidden(normalized, hidePaths)) {
    throw new Error(`unsafe patch rejected: hidden/protected path \`${path}\``);
  }
}

function validateSymlinkTarget(linkRelPath: string, target: string): void {
  if (!target || target.includes("\0")) {
    throw new Error(`unsafe patch rejected: empty or NUL symlink target for \`${linkRelPath}\``);
  }
  if (target.startsWith("/") || target.startsWith("\\") || /^[A-Za-z]:/.test(target)) {
    throw new Error(
      `unsafe patch rejected: symlink \`${linkRelPath}\` points to absolute target \`${target}\``,
    );
  }
  const dir = posix.dirname(linkRelPath);
  const stack = dir === "." ? [] : dir.split("/").filter(Boolean);
  for (const seg of target.split("/")) {
    if (!seg || seg === ".") {
      continue;
    }
    if (seg === "..") {
      if (stack.length === 0) {
        throw new Error(
          `unsafe patch rejected: symlink \`${linkRelPath}\` escapes repo root via \`${target}\``,
        );
      }
      stack.pop();
    } else {
      if (seg.toLowerCase() === ".git") {
        throw new Error(
          `unsafe patch rejected: symlink \`${linkRelPath}\` points into .git via \`${target}\``,
        );
      }
      stack.push(seg);
    }
  }
}

function unquoteGitPath(token: string): string {
  if (!token.startsWith('"') || !token.endsWith('"')) {
    return token;
  }
  const inner = token.slice(1, -1);
  const bytes: number[] = [];
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i];
    if (ch !== "\\") {
      bytes.push(...Buffer.from(ch, "utf8"));
      continue;
    }
    const next = inner[i + 1];
    if (next === undefined) {
      throw new Error("unsafe patch rejected: dangling escape in quoted Git path");
    }
    if (next >= "0" && next <= "7") {
      const oct = inner.slice(i + 1, i + 4);
      if (oct.length < 3) {
        throw new Error("unsafe patch rejected: truncated octal escape in Git path");
      }
      bytes.push(Number.parseInt(oct, 8));
      i += 3;
    } else {
      const map: Record<string, number> = { "\\": 92, '"': 34, n: 10, r: 13, t: 9 };
      bytes.push(map[next] ?? next.charCodeAt(0));
      i += 1;
    }
  }
  return Buffer.from(bytes).toString("utf8");
}

function parseDiffGitPair(rest: string): [string, string] {
  const trimmed = rest.trim();
  const take = (input: string): [string, string] => {
    if (input.startsWith('"')) {
      let escaped = false;
      for (let i = 1; i < input.length; i += 1) {
        if (escaped) {
          escaped = false;
          continue;
        }
        if (input[i] === "\\") {
          escaped = true;
        } else if (input[i] === '"') {
          return [input.slice(0, i + 1), input.slice(i + 1)];
        }
      }
      throw new Error(`unsafe patch rejected: unterminated quoted path in \`${input}\``);
    }
    const bIdx = input.indexOf(" b/");
    if (bIdx !== -1) {
      return [input.slice(0, bIdx), input.slice(bIdx + 1)];
    }
    const sp = input.indexOf(" ");
    if (sp !== -1) {
      return [input.slice(0, sp), input.slice(sp + 1)];
    }
    return [input, ""];
  };
  const [first, afterFirst] = take(trimmed);
  const [second] = take(afterFirst.trimStart());
  const a = unquoteGitPath(first).replace(/^a\//, "");
  const b = unquoteGitPath(second).replace(/^b\//, "");
  return [a, b];
}

/**
 * Fail-closed host-side validator for Git patches exported from a guest
 * sandbox. Mirrors `crates/mabox-workspace/src/patch.rs`.
 */
export function validateWorkspacePatch(
  patch: Buffer | string,
  hidePaths: readonly string[],
  maxPatchBytes = DEFAULT_MAX_PATCH_BYTES,
): WorkspacePatchSummary {
  const bytes = Buffer.isBuffer(patch) ? patch : Buffer.from(patch, "utf8");
  if (bytes.length > maxPatchBytes) {
    throw new Error(
      `unsafe patch rejected: size ${bytes.length} exceeds max ${maxPatchBytes} bytes`,
    );
  }
  const summary: WorkspacePatchSummary = {
    filesChanged: 0,
    added: [],
    modified: [],
    deleted: [],
    renamed: [],
    insertions: 0,
    deletions: 0,
    patchBytes: bytes.length,
  };
  if (bytes.length === 0) {
    return summary;
  }

  const seen = new Set<string>();
  let currentOld: string | null = null;
  let currentNew: string | null = null;
  let isNew = false;
  let isDeleted = false;
  let isSymlink = false;
  let renFrom: string | null = null;
  let renTo: string | null = null;
  let inHunk = false;

  const flush = (): void => {
    if (renFrom && renTo) {
      seen.add(renTo);
      summary.renamed.push([renFrom, renTo]);
    } else if (isNew && (currentNew ?? currentOld)) {
      const p = (currentNew ?? currentOld)!;
      seen.add(p);
      summary.added.push(p);
    } else if (isDeleted && (currentOld ?? currentNew)) {
      const p = (currentOld ?? currentNew)!;
      seen.add(p);
      summary.deleted.push(p);
    } else if (currentNew ?? currentOld) {
      const p = (currentNew ?? currentOld)!;
      seen.add(p);
      summary.modified.push(p);
    }
    currentOld = null;
    currentNew = null;
    isNew = false;
    isDeleted = false;
    renFrom = null;
    renTo = null;
  };

  for (const rawLine of bytes.toString("utf8").split("\n")) {
    const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
    if (line.startsWith("diff --git ")) {
      flush();
      isSymlink = false;
      inHunk = false;
      const [a, b] = parseDiffGitPair(line.slice("diff --git ".length));
      validateWorkspaceRelativePath(a, hidePaths);
      validateWorkspaceRelativePath(b, hidePaths);
      currentOld = a;
      currentNew = b;
      continue;
    }

    if (inHunk) {
      if (line.startsWith("@@ ")) {
        continue;
      }
      if (line.startsWith("+")) {
        summary.insertions += 1;
        if (isSymlink) {
          validateSymlinkTarget(currentNew ?? currentOld ?? "<unknown>", line.slice(1));
        }
      } else if (line.startsWith("-")) {
        summary.deletions += 1;
      }
    } else {
      if (line.startsWith("new file mode ") || line.startsWith("new mode ")) {
        if (line.startsWith("new file mode ")) {
          isNew = true;
        }
        if (line.trim().endsWith("120000")) {
          isSymlink = true;
        }
      } else if (line.startsWith("index ") && line.trimEnd().endsWith(" 120000")) {
        isSymlink = true;
      } else if (line.startsWith("deleted file mode ")) {
        isDeleted = true;
      } else if (line.startsWith("rename from ") || line.startsWith("copy from ")) {
        const p = unquoteGitPath(line.slice(line.indexOf("from ") + 5).trim());
        validateWorkspaceRelativePath(p, hidePaths);
        renFrom = p;
      } else if (line.startsWith("rename to ") || line.startsWith("copy to ")) {
        const p = unquoteGitPath(line.slice(line.indexOf("to ") + 3).trim());
        validateWorkspaceRelativePath(p, hidePaths);
        renTo = p;
      } else if (line.startsWith("--- ")) {
        const cleaned = line.slice(4).split("\t")[0]!.trim();
        if (cleaned === "/dev/null") {
          isNew = true;
        } else {
          const p = unquoteGitPath(cleaned).replace(/^a\//, "");
          validateWorkspaceRelativePath(p, hidePaths);
          currentOld = p;
        }
      } else if (line.startsWith("+++ ")) {
        const cleaned = line.slice(4).split("\t")[0]!.trim();
        if (cleaned === "/dev/null") {
          isDeleted = true;
        } else {
          const p = unquoteGitPath(cleaned).replace(/^b\//, "");
          validateWorkspaceRelativePath(p, hidePaths);
          currentNew = p;
        }
      } else if (line.startsWith("@@ ")) {
        inHunk = true;
      } else if (line === "GIT binary patch") {
        if (isSymlink) {
          throw new Error("unsafe patch rejected: binary patch for symlink 120000 not permitted");
        }
      }
    }
  }

  flush();
  summary.filesChanged = seen.size;
  return summary;
}

function extractConflictPaths(unmergedStdout: string, applyStderr: string): string[] {
  const out: string[] = [];
  const push = (val: string): void => {
    const t = val.trim();
    if (t && !out.includes(t)) {
      out.push(t);
    }
  };
  for (const line of unmergedStdout.split("\n")) {
    push(line);
  }
  for (const raw of applyStderr.split("\n")) {
    const line = raw.trim();
    if (line.startsWith("U ")) {
      push(line.slice(2));
    } else if (line.startsWith("Applied patch to '") && line.endsWith("' with conflicts.")) {
      push(line.slice("Applied patch to '".length, -"' with conflicts.".length));
    } else if (line.startsWith("error: patch failed: ")) {
      const rest = line.slice("error: patch failed: ".length);
      const colon = rest.lastIndexOf(":");
      push(colon > 0 ? rest.slice(0, colon) : rest);
    } else if (
      line.startsWith("error: ") &&
      (line.endsWith(": patch does not apply") || line.endsWith(": does not match index"))
    ) {
      const suffix = line.endsWith(": patch does not apply")
        ? ": patch does not apply"
        : ": does not match index";
      push(line.slice("error: ".length, -suffix.length));
    } else {
      const idx = line.indexOf("Merge conflict in ");
      if (idx !== -1) {
        push(line.slice(idx + "Merge conflict in ".length));
      }
    }
  }
  return out;
}

function validateWorktreeName(name: string): void {
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(name) || name.includes("..")) {
    throw new Error(`invalid worktree name \`${name}\``);
  }
}

function mergeHidePaths(
  includeDefaults: boolean,
  base: readonly string[],
  extra?: readonly string[],
): string[] {
  const out: string[] = [];
  const push = (item: string): void => {
    const t = item.trim();
    if (t && !out.includes(t)) {
      out.push(t);
    }
  };
  if (includeDefaults) {
    for (const d of DEFAULT_WORKSPACE_HIDE_PATHS) {
      push(d);
    }
  }
  for (const b of base) {
    push(b);
  }
  for (const e of extra ?? []) {
    push(e);
  }
  return out;
}

/**
 * Isolated Agent Worktree project handle matching `mabox worktree` (`wt`)
 * semantics across both local `mabox dev` (Shadow mounts) and cloud clusters
 * (`ADR-011` Templates).
 */
export class WorkspaceProject {
  readonly repoRoot: string;
  readonly client: MaboxClient;
  readonly tenant: string;
  readonly workdir: string;
  readonly defaultBase: string;
  readonly publishBranchPrefix: string;
  readonly idleEvictSecs: number;
  readonly vcpuCount?: number;
  readonly memoryMib?: number;
  readonly template?: string;
  readonly testCmd?: string;
  readonly hidePaths: string[];
  readonly allowHostsList: string[];
  readonly allowPrivateIps: boolean;
  readonly secrets: Record<string, SecretConfig>;
  readonly #worktrees = new Map<string, Workspace>();

  private constructor(repoRoot: string, client: MaboxClient, opts: WorkspaceProjectOptions) {
    this.repoRoot = repoRoot;
    this.client = client;
    this.tenant = opts.tenant ?? "default";
    this.workdir = opts.workdir ?? "/repo";
    this.defaultBase = opts.defaultBase ?? "working-tree";
    this.publishBranchPrefix = opts.publishBranchPrefix ?? "mabox/";
    this.idleEvictSecs = opts.idleEvictSecs ?? 120;
    this.vcpuCount = opts.vcpuCount;
    this.memoryMib = opts.memoryMib;
    this.template = opts.template;
    this.testCmd = opts.testCmd;
    this.hidePaths = mergeHidePaths(true, opts.hide ?? []);
    this.allowHostsList = [...(opts.allowHosts ?? [])];
    this.allowPrivateIps = opts.allowPrivateIps ?? false;
    this.secrets = { ...(opts.secrets ?? {}) };
  }

  /** Opens a Git repository as a `WorkspaceProject`. */
  static async open(
    repoDir: string,
    options: WorkspaceProjectOptions = {},
  ): Promise<WorkspaceProject> {
    const repoRoot = runHostGit(repoDir, ["rev-parse", "--show-toplevel"]).toString("utf8").trim();
    const client =
      options.client ??
      new MaboxClient({
        endpoint: options.endpoint,
        token: options.token,
      });
    return new WorkspaceProject(repoRoot, client, options);
  }

  /** Creates a new isolated worktree from the repository or from another `Workspace`. */
  async fork(name: string, options: WorkspaceForkOptions = {}): Promise<Workspace> {
    validateWorktreeName(name);
    if (this.#worktrees.has(name)) {
      throw new Error(`worktree \`${name}\` already exists`);
    }

    const effectiveHide = mergeHidePaths(
      options.includeDefaultHides ?? true,
      this.hidePaths,
      options.hide,
    );

    if (options.from) {
      const parent =
        typeof options.from === "string" ? await this.get(options.from) : options.from;
      const cp = await parent.sandbox.checkpoint();
      const childSandbox = await cp.fork({
        sandboxId: this.#makeSandboxId(name),
      });
      const child = Workspace._create({
        project: this,
        name,
        sandbox: childSandbox,
        parentWorktree: parent.name,
        baseSpec: parent.baseSpec,
        baseCommit: parent.baseCommit,
        guestBaseCommit: parent.guestBaseCommit,
        hidePaths: effectiveHide,
        steps: [...parent.steps],
      });
      this.#worktrees.set(name, child);
      return child;
    }

    const baseSpec = options.base ?? this.defaultBase;
    if (options.fetch && baseSpec !== "working-tree") {
      if (baseSpec.includes("/")) {
        const [remote, ...branchParts] = baseSpec.split("/");
        runHostGit(this.repoRoot, ["fetch", "--quiet", remote!, branchParts.join("/")]);
      } else {
        runHostGit(this.repoRoot, ["fetch", "--quiet", "--all"]);
      }
    }

    const baseCommit = runHostGit(this.repoRoot, [
      "rev-parse",
      "--verify",
      `${baseSpec === "working-tree" ? "HEAD" : baseSpec}^{commit}`,
    ])
      .toString("utf8")
      .trim();

    const mergedAllowHosts = [...new Set([...this.allowHostsList, ...(options.allowHosts ?? [])])];
    const network =
      mergedAllowHosts.length > 0
        ? allowHosts(mergedAllowHosts, { allowPrivateIps: this.allowPrivateIps })
        : this.allowPrivateIps
          ? allowAllNetwork({ allowPrivateIps: true })
          : denyAllNetwork();

    const mergedSecrets = { ...this.secrets, ...(options.secrets ?? {}) };
    const mounts: Record<string, MountConfig> = {};
    if (isLocalEndpoint(this.client.endpoint)) {
      mounts[this.workdir] = Mount.shadow(this.repoRoot, {
        hide: effectiveHide,
        writeMode: "ephemeral",
      });
    }

    const sandbox = await Sandbox.create({
      endpoint: this.client.endpoint,
      token: this.client.token,
      edgeEndpoint: this.client.edgeEndpoint,
      edgeToken: this.client.edgeToken,
      tenant: this.tenant,
      sandboxId: this.#makeSandboxId(name),
      template: options.template ?? this.template,
      vcpuCount: options.vcpuCount ?? this.vcpuCount ?? 1,
      memoryMib: options.memoryMib ?? this.memoryMib ?? 512,
      network,
      secrets: mergedSecrets,
      mounts,
      autopause:
        this.idleEvictSecs > 0
          ? { enabled: true, idleTtlMs: this.idleEvictSecs * 1000, gracePeriodMs: 5_000 }
          : undefined,
    });

    if (baseSpec !== "working-tree" && isLocalEndpoint(this.client.endpoint)) {
      const resetRes = await sandbox.exec(
        `git -c core.hooksPath=/dev/null reset --hard --quiet ${baseCommit}`,
        { cwd: this.workdir, rejectOnNonZero: false },
      );
      if (resetRes.exitCode !== 0) {
        await sandbox.destroy().catch(() => undefined);
        throw new Error(`failed to checkout ${baseSpec} inside sandbox: ${resetRes.stderrText()}`);
      }
    }

    const guestBaseCommit = await this.#anchorGuestBase(sandbox, baseCommit);
    const ws = Workspace._create({
      project: this,
      name,
      sandbox,
      parentWorktree: null,
      baseSpec,
      baseCommit,
      guestBaseCommit,
      hidePaths: effectiveHide,
      steps: [],
    });
    this.#worktrees.set(name, ws);
    return ws;
  }

  /** Lists all worktrees opened in this project session. */
  async list(): Promise<WorkspaceSummary[]> {
    return [...this.#worktrees.values()].map((w) => w.summary());
  }

  /** Returns an existing worktree by name. */
  async get(name: string): Promise<Workspace> {
    const found = this.#worktrees.get(name);
    if (!found) {
      throw new Error(`worktree not found: ${name}`);
    }
    return found;
  }

  /** Destroys a worktree by name. */
  async remove(name: string, options?: { force?: boolean }): Promise<void> {
    const ws = await this.get(name);
    await ws.remove(options);
  }

  /** Re-triggers template baking for this project's warm Golden Snapshot. */
  async refreshTemplate(templateId?: string): Promise<TemplateRecordView> {
    const id = templateId ?? this.template;
    if (!id) {
      throw new Error("no template configured on WorkspaceProject");
    }
    const existing = await this.client.getTemplate(id, { tenant: this.tenant });
    const record = await this.client.request<TemplateRecordView>(
      "POST",
      "/v1/templates?wait_ms=15000",
      {
        tenant: this.tenant,
        template_id: existing.template_id,
        spec: existing.spec,
        build: true,
      },
    );
    return record;
  }

  /**
   * Exports JSON-Schema agent tool descriptors (`worktree_fork`,
   * `worktree_exec`, `worktree_diff`, `worktree_step`, `worktree_rollback`,
   * `worktree_merge`, `worktree_publish`, `worktree_rm`) ready for LLM
   * orchestrators and future MCP adapters.
   */
  asTools(): AgentToolDefinition[] {
    return [
      {
        name: "worktree_fork",
        description:
          "Create an isolated microVM worktree branched from the repository (--base) or another worktree (--from).",
        inputSchema: {
          type: "object",
          properties: {
            name: { type: "string", description: "Unique worktree name" },
            base: {
              type: "string",
              description: "Base ref: working-tree (default), HEAD, origin/main, or commit SHA",
            },
            from: { type: "string", description: "Optional parent worktree name to CoW-clone" },
          },
          required: ["name"],
        },
        execute: async (input) => {
          const ws = await this.fork(String(input.name), {
            base: typeof input.base === "string" ? input.base : undefined,
            from: typeof input.from === "string" ? input.from : undefined,
          });
          return ws.summary();
        },
      },
      {
        name: "worktree_exec",
        description: "Run a shell command inside an isolated worktree.",
        inputSchema: {
          type: "object",
          properties: {
            name: { type: "string", description: "Worktree name" },
            command: { type: "string", description: "Shell command to run" },
            cwd: { type: "string", description: "Optional working directory (defaults to /repo)" },
          },
          required: ["name", "command"],
        },
        execute: async (input) => {
          const ws = await this.get(String(input.name));
          const res = await ws.exec(String(input.command), {
            cwd: typeof input.cwd === "string" ? input.cwd : undefined,
            rejectOnNonZero: false,
          });
          return { exitCode: res.exitCode, stdout: res.text(), stderr: res.stderrText() };
        },
      },
      {
        name: "worktree_diff",
        description: "Return validated clean source diff for a worktree.",
        inputSchema: {
          type: "object",
          properties: {
            name: { type: "string", description: "Worktree name" },
            base: { type: "string", description: "Optional diff base ref" },
          },
          required: ["name"],
        },
        execute: async (input) => {
          const ws = await this.get(String(input.name));
          return ws.diff({ base: typeof input.base === "string" ? input.base : undefined });
        },
      },
      {
        name: "worktree_step",
        description: "Record a lightweight Git step savepoint inside a worktree.",
        inputSchema: {
          type: "object",
          properties: {
            name: { type: "string", description: "Worktree name" },
            message: { type: "string", description: "Step message" },
            vmCheckpoint: { type: "boolean", description: "Also capture full VM checkpoint" },
          },
          required: ["name", "message"],
        },
        execute: async (input) => {
          const ws = await this.get(String(input.name));
          return ws.step(String(input.message), {
            vmCheckpoint: Boolean(input.vmCheckpoint),
          });
        },
      },
      {
        name: "worktree_rollback",
        description: "Rewind a worktree to a previous code step or full VM checkpoint.",
        inputSchema: {
          type: "object",
          properties: {
            name: { type: "string", description: "Worktree name" },
            step: { type: "string", description: "Optional target commit SHA or ref" },
            vmCheckpointId: { type: "string", description: "Optional VM checkpoint ID" },
          },
          required: ["name"],
        },
        execute: async (input) => {
          const ws = await this.get(String(input.name));
          const restored = await ws.rollback({
            step: typeof input.step === "string" ? input.step : undefined,
            vmCheckpointId:
              typeof input.vmCheckpointId === "string" ? input.vmCheckpointId : undefined,
          });
          return { restoredTo: restored };
        },
      },
      {
        name: "worktree_merge",
        description: "Git 3-way merge source worktree changes into target worktree's warm VM.",
        inputSchema: {
          type: "object",
          properties: {
            target: { type: "string", description: "Target worktree name" },
            source: { type: "string", description: "Source worktree name" },
            verify: { type: "boolean", description: "Run configured testCmd after clean merge" },
          },
          required: ["target", "source"],
        },
        execute: async (input) => {
          const dst = await this.get(String(input.target));
          return dst.mergeFrom(String(input.source), { verify: Boolean(input.verify) });
        },
      },
      {
        name: "worktree_publish",
        description:
          "Publish validated worktree source changes to a host Git branch, working tree, or patch.",
        inputSchema: {
          type: "object",
          properties: {
            name: { type: "string", description: "Worktree name" },
            mode: { type: "string", enum: ["branch", "working-tree", "patch"] },
            branch: { type: "string", description: "Target Git branch name" },
            message: { type: "string", description: "Commit message for branch mode" },
            verify: { type: "boolean", description: "Run configured testCmd before publishing" },
            force: { type: "boolean", description: "Overwrite existing branch if moved" },
          },
          required: ["name"],
        },
        execute: async (input) => {
          const ws = await this.get(String(input.name));
          return ws.publish({
            mode:
              input.mode === "branch" || input.mode === "working-tree" || input.mode === "patch"
                ? input.mode
                : "branch",
            branch: typeof input.branch === "string" ? input.branch : undefined,
            message: typeof input.message === "string" ? input.message : undefined,
            verify: Boolean(input.verify),
            force: Boolean(input.force),
          });
        },
      },
      {
        name: "worktree_rm",
        description: "Destroy a worktree and clean up its backing sandbox.",
        inputSchema: {
          type: "object",
          properties: {
            name: { type: "string", description: "Worktree name" },
            force: { type: "boolean", description: "Discard unpublished changes" },
          },
          required: ["name"],
        },
        execute: async (input) => {
          await this.remove(String(input.name), { force: Boolean(input.force) });
          return { removed: String(input.name) };
        },
      },
    ];
  }

  /** @internal */
  _unregister(name: string): void {
    this.#worktrees.delete(name);
  }

  #makeSandboxId(wtName: string): string {
    const repoHash = createHash("sha256").update(this.repoRoot).digest("hex").slice(0, 8);
    const clean = wtName
      .toLowerCase()
      .replace(/[^a-z0-9-]/g, "-")
      .slice(0, 24);
    const suffix = randomBytes(3).toString("hex");
    return `wt-${repoHash}-${clean}-${suffix}`;
  }

  async #anchorGuestBase(sandbox: Sandbox, fallbackCommit: string): Promise<string> {
    const script = [
      "set -e",
      'if [ -n "$MABOX_HOST_UNIX_SECS" ]; then date -u -s "@$MABOX_HOST_UNIX_SECS" >/dev/null 2>&1 || true; fi',
      "if ! command -v git >/dev/null 2>&1; then echo MABOX_GUEST_MISSING_GIT >&2; exit 127; fi",
      "git config --global --add safe.directory '*' 2>/dev/null || true",
      'if [ ! -d .git ]; then printf "%s" "$MABOX_FALLBACK"; exit 0; fi',
      "git -c safe.directory='*' config core.checkStat minimal 2>/dev/null || true",
      "git -c safe.directory='*' config core.trustctime false 2>/dev/null || true",
      "git -c safe.directory='*' config core.untrackedCache true 2>/dev/null || true",
      "git -c safe.directory='*' -c core.hooksPath=/dev/null update-index -q --refresh >/dev/null 2>&1 || true",
      "dirty=$(git -c safe.directory='*' -c core.hooksPath=/dev/null status --porcelain)",
      'if [ -z "$dirty" ]; then base=$(git -c safe.directory=\'*\' rev-parse HEAD); else tmp_idx=/tmp/mabox-base-$$.idx; cp .git/index "$tmp_idx" 2>/dev/null || true; GIT_INDEX_FILE="$tmp_idx" git -c safe.directory=\'*\' -c core.hooksPath=/dev/null -c core.looseCompression=0 add -A; tree=$(GIT_INDEX_FILE="$tmp_idx" git -c safe.directory=\'*\' -c core.hooksPath=/dev/null write-tree); rm -f "$tmp_idx"; head_tree=$(git -c safe.directory=\'*\' rev-parse \'HEAD^{tree}\'); if [ "$tree" = "$head_tree" ]; then base=$(git -c safe.directory=\'*\' rev-parse HEAD); else base=$(git -c safe.directory=\'*\' -c core.hooksPath=/dev/null -c user.name=mabox -c user.email=mabox@local commit-tree "$tree" -p HEAD -m "mabox base snapshot"); fi; fi',
      'git -c safe.directory=\'*\' update-ref refs/mabox/base "$base"',
      'printf "%s" "$base"',
    ].join("; ");
    const out = await sandbox.exec(script, {
      cwd: this.workdir,
      env: {
        MABOX_FALLBACK: fallbackCommit,
        MABOX_HOST_UNIX_SECS: String(Math.floor(Date.now() / 1000) + 1),
      },
      rejectOnNonZero: false,
    });
    if (out.exitCode !== 0) {
      if (out.stderrText().includes("MABOX_GUEST_MISSING_GIT")) {
        throw new Error(
          "guest image does not contain `git` (required by Workspace); rebuild local artifacts with `mabox init --force` or configure a template/image that includes `git`",
        );
      }
      return fallbackCommit;
    }
    const sha = out.text().trim();
    return sha || fallbackCommit;
  }
}

interface WorkspaceInit {
  project: WorkspaceProject;
  name: string;
  sandbox: Sandbox;
  parentWorktree: string | null;
  baseSpec: string;
  baseCommit: string;
  guestBaseCommit: string;
  hidePaths: string[];
  steps: WorkspaceStepView[];
}

/** One named isolated agent worktree backed by a `mabox` `Sandbox`. */
export class Workspace {
  readonly #project: WorkspaceProject;
  readonly name: string;
  readonly sandbox: Sandbox;
  readonly parentWorktree: string | null;
  readonly baseSpec: string;
  baseCommit: string;
  readonly guestBaseCommit: string;
  readonly hidePaths: string[];
  readonly steps: WorkspaceStepView[];
  lastCheckpointId: string | null = null;
  readonly createdAtUnixMs: number;
  #removed = false;

  private constructor(init: WorkspaceInit) {
    this.#project = init.project;
    this.name = init.name;
    this.sandbox = init.sandbox;
    this.parentWorktree = init.parentWorktree;
    this.baseSpec = init.baseSpec;
    this.baseCommit = init.baseCommit;
    this.guestBaseCommit = init.guestBaseCommit;
    this.hidePaths = init.hidePaths;
    this.steps = init.steps;
    this.createdAtUnixMs = Date.now();
  }

  /** @internal */
  static _create(init: WorkspaceInit): Workspace {
    return new Workspace(init);
  }

  summary(): WorkspaceSummary {
    return {
      name: this.name,
      sandboxId: this.sandbox.id,
      parentWorktree: this.parentWorktree,
      baseSpec: this.baseSpec,
      baseCommit: this.baseCommit,
      stepCount: this.steps.length,
      lastCheckpointId: this.lastCheckpointId,
      createdAtUnixMs: this.createdAtUnixMs,
    };
  }

  /** Runs a command inside this worktree (default `cwd = project.workdir`). */
  async exec(command: string | string[], options?: ExecOptions): Promise<ExecResult> {
    return this.sandbox.exec(command, {
      cwd: options?.cwd ?? this.#project.workdir,
      env: options?.env,
      timeoutMs: options?.timeoutMs,
      rejectOnNonZero: options?.rejectOnNonZero,
      onEvent: options?.onEvent,
    });
  }

  /** CoW-forks a child worktree from this worktree's live state. */
  async fork(childName: string, options?: WorkspaceForkOptions): Promise<Workspace> {
    return this.#project.fork(childName, { ...options, from: this });
  }

  /** Records a lightweight Git step savepoint (and optional full VM checkpoint). */
  async step(
    message: string,
    options?: { vmCheckpoint?: boolean },
  ): Promise<WorkspaceStepView> {
    const script = [
      "set -e",
      "git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.looseCompression=0 -c core.fsync=none add -A",
      "tree=$(git -c safe.directory='*' -c core.hooksPath=/dev/null -c core.looseCompression=0 -c core.fsync=none write-tree)",
      "parent=$(git -c safe.directory='*' rev-parse --verify HEAD 2>/dev/null || true)",
      'if [ -n "$parent" ]; then sha=$(git -c safe.directory=\'*\' -c core.hooksPath=/dev/null -c core.looseCompression=0 -c core.fsync=none -c gc.auto=0 -c maintenance.auto=false -c user.name=mabox-worktree -c user.email=worktree@mabox.local commit-tree "$tree" -p "$parent" -m "$MABOX_STEP_MSG"); else sha=$(git -c safe.directory=\'*\' -c core.hooksPath=/dev/null -c core.looseCompression=0 -c core.fsync=none -c gc.auto=0 -c maintenance.auto=false -c user.name=mabox-worktree -c user.email=worktree@mabox.local commit-tree "$tree" -m "$MABOX_STEP_MSG"); fi',
      'printf "update HEAD %s\\nupdate %s %s\\n" "$sha" "$MABOX_WT_REF" "$sha" | git -c safe.directory=\'*\' -c core.hooksPath=/dev/null -c core.fsync=none update-ref --stdin',
      'printf "%s" "$sha"',
    ].join("; ");
    const res = await this.exec(script, {
      env: {
        MABOX_STEP_MSG: message,
        MABOX_WT_REF: `refs/mabox/wt/${this.name}`,
      },
    });
    const commitSha = res.text().trim();
    let vmCheckpointId: string | undefined;
    if (options?.vmCheckpoint) {
      const cp = await this.sandbox.checkpoint();
      vmCheckpointId = cp.id;
      this.lastCheckpointId = cp.id;
    }
    const stepView: WorkspaceStepView = {
      stepIndex: this.steps.length + 1,
      commitSha,
      message,
      createdAtUnixMs: Date.now(),
      ...(vmCheckpointId ? { vmCheckpointId } : {}),
    };
    this.steps.push(stepView);
    return stepView;
  }

  /** Lists recorded steps (newest first). */
  log(options?: { limit?: number }): WorkspaceStepView[] {
    const reversed = [...this.steps].reverse();
    return options?.limit !== undefined ? reversed.slice(0, options.limit) : reversed;
  }

  /** Rewinds code via in-VM Git reset or restores full VM state (`vmCheckpointId`). */
  async rollback(options?: { step?: string; vmCheckpointId?: string }): Promise<string> {
    if (options?.vmCheckpointId) {
      await this.sandbox.restore(options.vmCheckpointId);
      this.lastCheckpointId = options.vmCheckpointId;
      return options.vmCheckpointId;
    }
    const targetRef =
      options?.step ??
      (this.steps.length >= 2
        ? this.steps[this.steps.length - 2]!.commitSha
        : this.guestBaseCommit);
    const res = await this.exec(
      'set -e; git -c safe.directory=\'*\' -c core.hooksPath=/dev/null reset --hard "$MABOX_TARGET_REF" >/dev/null && git -c safe.directory=\'*\' -c core.hooksPath=/dev/null clean -fd >/dev/null && git -c safe.directory=\'*\' rev-parse HEAD',
      { env: { MABOX_TARGET_REF: targetRef } },
    );
    const resolved = res.text().trim();
    const idx = this.steps.findLastIndex(
      (s) => s.commitSha === resolved || s.commitSha === targetRef,
    );
    if (idx !== -1) {
      this.steps.splice(idx + 1);
    } else if (!options?.step && this.steps.length <= 1) {
      this.steps.length = 0;
    }
    return resolved;
  }

  /** Extracts and host-validates the clean source diff of this worktree. */
  async diff(options?: { base?: string; maxPatchBytes?: number }): Promise<WorkspaceDiffResult> {
    const baseRef = options?.base ?? this.guestBaseCommit;
    const script = [
      "set -e",
      "tmp_idx=/tmp/mabox-export-$$.idx",
      'trap \'rm -f "$tmp_idx"\' EXIT',
      'cp .git/index "$tmp_idx" 2>/dev/null || GIT_INDEX_FILE="$tmp_idx" git -c safe.directory=\'*\' -c core.hooksPath=/dev/null read-tree "$MABOX_DIFF_BASE"',
      'GIT_INDEX_FILE="$tmp_idx" git -c safe.directory=\'*\' -c core.hooksPath=/dev/null -c core.looseCompression=0 -c core.fsync=none add -A',
      'GIT_INDEX_FILE="$tmp_idx" git -c safe.directory=\'*\' -c core.hooksPath=/dev/null diff --cached --binary "$MABOX_DIFF_BASE"',
    ].join("; ");
    const out = await this.exec(script, {
      env: { MABOX_DIFF_BASE: baseRef },
    });
    const patch = out.text();
    const summary = validateWorkspacePatch(
      patch,
      this.hidePaths,
      options?.maxPatchBytes ?? DEFAULT_MAX_PATCH_BYTES,
    );
    return {
      worktree: this.name,
      base: baseRef,
      patch,
      summary,
    };
  }

  /** Exports validated source patch from `source` and performs Git 3-way merge inside this warm VM. */
  async mergeFrom(
    source: Workspace | string,
    options?: { verify?: boolean },
  ): Promise<WorkspaceMergeResult> {
    const srcWs = typeof source === "string" ? await this.#project.get(source) : source;
    if (srcWs.name === this.name) {
      throw new Error("cannot merge a worktree into itself");
    }
    const srcDiff = await srcWs.diff();
    if (srcDiff.summary.filesChanged === 0) {
      return { status: "clean", target: this.name, source: srcWs.name, conflicts: [] };
    }

    await this.sandbox.fs.writeFile("/tmp/mabox-merge.patch", srcDiff.patch, {
      createParents: true,
    });
    const apply = await this.exec(
      "git -c safe.directory='*' -c core.hooksPath=/dev/null add -A && git -c safe.directory='*' -c core.hooksPath=/dev/null apply --3way --whitespace=nowarn /tmp/mabox-merge.patch; rc=$?; rm -f /tmp/mabox-merge.patch; exit $rc",
      { rejectOnNonZero: false },
    );
    if (apply.exitCode !== 0) {
      const conf = await this.exec(
        "git -c safe.directory='*' -c core.hooksPath=/dev/null diff --name-only --diff-filter=U",
        { rejectOnNonZero: false },
      );
      const conflicts = extractConflictPaths(
        conf.text(),
        `${apply.text()}\n${apply.stderrText()}`,
      );
      return {
        status: "conflict",
        target: this.name,
        source: srcWs.name,
        conflicts: conflicts.length > 0 ? conflicts : [apply.stderrText().trim()],
      };
    }

    if (options?.verify && this.#project.testCmd) {
      const testRes = await this.exec(this.#project.testCmd, { rejectOnNonZero: false });
      if (testRes.exitCode !== 0) {
        return {
          status: "verify_failed",
          target: this.name,
          source: srcWs.name,
          conflicts: [],
          verifyExitCode: testRes.exitCode,
          verifyOutput: `${testRes.text()}${testRes.stderrText()}`,
        };
      }
    }

    const step = await this.step(`merge worktree \`${srcWs.name}\``);
    return {
      status: "clean",
      target: this.name,
      source: srcWs.name,
      stepCommit: step.commitSha,
      conflicts: [],
      ...(options?.verify ? { verifyExitCode: 0 } : {}),
    };
  }

  /** Publishes validated changes to a host Git branch (temp-index), host working tree, or patch. */
  async publish(options: WorkspacePublishOptions = {}): Promise<WorkspacePublishResult> {
    const mode: WorkspacePublishMode = options.mode ?? "branch";
    const maxBytes = options.maxPatchBytes ?? DEFAULT_MAX_PATCH_BYTES;

    if (options.verify && this.#project.testCmd) {
      const testRes = await this.exec(this.#project.testCmd, { rejectOnNonZero: false });
      if (testRes.exitCode !== 0) {
        throw new Error(
          `verification failed (exit=${testRes.exitCode}): ${testRes.text()}${testRes.stderrText()}`,
        );
      }
    }

    const diffRes = await this.diff({ maxPatchBytes: maxBytes });
    if (mode === "patch") {
      return {
        mode,
        worktree: this.name,
        summary: diffRes.summary,
        patch: diffRes.patch,
      };
    }

    const patchBuf = Buffer.from(diffRes.patch, "utf8");
    const summary = validateWorkspacePatch(patchBuf, this.hidePaths, maxBytes);
    if (summary.filesChanged === 0) {
      throw new Error("worktree has no source changes to publish");
    }

    if (mode === "working-tree") {
      runHostGit(this.#project.repoRoot, ["apply", "--check", "--whitespace=nowarn"], {
        input: patchBuf,
      });
      runHostGit(this.#project.repoRoot, ["apply", "--whitespace=nowarn"], {
        input: patchBuf,
      });
      return { mode, worktree: this.name, summary };
    }

    // Non-destructive temp-index branch commit (`GIT_INDEX_FILE=<tmp>`).
    const branch = options.branch ?? `${this.#project.publishBranchPrefix}${this.name}`;
    const message = options.message ?? `mabox worktree publish: ${this.name}`;
    const refName = `refs/heads/${branch}`;
    let existingTip: string | null = null;
    try {
      existingTip = runHostGit(this.#project.repoRoot, [
        "rev-parse",
        "--verify",
        "--quiet",
        refName,
      ])
        .toString("utf8")
        .trim();
    } catch {
      existingTip = null;
    }

    if (existingTip && existingTip !== this.baseCommit && !options.force) {
      throw new Error(
        `branch \`${branch}\` already exists at ${existingTip}; pass force: true or choose another branch`,
      );
    }

    const tmpIdxDir = join(tmpdir(), `mabox-ts-idx-${randomBytes(6).toString("hex")}`);
    mkdirSync(tmpIdxDir, { recursive: true });
    const tmpIndex = join(tmpIdxDir, "index");
    try {
      const idxEnv = { ...process.env, GIT_INDEX_FILE: tmpIndex };
      runHostGit(this.#project.repoRoot, ["read-tree", this.baseCommit], { env: idxEnv });
      runHostGit(this.#project.repoRoot, ["apply", "--cached", "--whitespace=nowarn"], {
        env: idxEnv,
        input: patchBuf,
      });
      const treeSha = runHostGit(this.#project.repoRoot, ["write-tree"], { env: idxEnv })
        .toString("utf8")
        .trim();
      const commitSha = runHostGit(this.#project.repoRoot, [
        "-c",
        "user.name=mabox-worktree",
        "-c",
        "user.email=worktree@mabox.local",
        "commit-tree",
        treeSha,
        "-p",
        this.baseCommit,
        "-m",
        message,
      ])
        .toString("utf8")
        .trim();
      runHostGit(this.#project.repoRoot, [
        "update-ref",
        refName,
        commitSha,
        existingTip ?? "0000000000000000000000000000000000000000",
      ]);

      return {
        mode,
        worktree: this.name,
        summary,
        branch: {
          branch,
          commitSha,
          parentCommit: this.baseCommit,
        },
      };
    } finally {
      if (existsSync(tmpIdxDir)) {
        rmSync(tmpIdxDir, { recursive: true, force: true });
      }
    }
  }

  /** Syncs newer commits from `fromRef` into this warm VM without losing build caches. */
  async sync(options?: { fromRef?: string }): Promise<WorkspaceMergeResult> {
    const fromRef = options?.fromRef ?? "HEAD";
    const targetCommit = runHostGit(this.#project.repoRoot, [
      "rev-parse",
      "--verify",
      `${fromRef}^{commit}`,
    ])
      .toString("utf8")
      .trim();
    if (targetCommit === this.baseCommit) {
      return { status: "clean", target: this.name, source: fromRef, conflicts: [] };
    }
    const delta = runHostGit(this.#project.repoRoot, [
      "diff",
      "--binary",
      this.baseCommit,
      targetCommit,
    ]);
    if (delta.length === 0) {
      return { status: "clean", target: this.name, source: fromRef, conflicts: [] };
    }
    validateWorkspacePatch(delta, this.hidePaths, DEFAULT_MAX_PATCH_BYTES);
    await this.sandbox.fs.writeFile("/tmp/mabox-sync.patch", delta, { createParents: true });
    const apply = await this.exec(
      "git -c safe.directory='*' -c core.hooksPath=/dev/null add -A && git -c safe.directory='*' -c core.hooksPath=/dev/null apply --3way --whitespace=nowarn /tmp/mabox-sync.patch; rc=$?; rm -f /tmp/mabox-sync.patch; exit $rc",
      { rejectOnNonZero: false },
    );
    if (apply.exitCode !== 0) {
      const conf = await this.exec(
        "git -c safe.directory='*' -c core.hooksPath=/dev/null diff --name-only --diff-filter=U",
        { rejectOnNonZero: false },
      );
      return {
        status: "conflict",
        target: this.name,
        source: fromRef,
        conflicts: extractConflictPaths(conf.text(), `${apply.text()}\n${apply.stderrText()}`),
      };
    }
    const step = await this.step(`sync from \`${fromRef}\``);
    this.baseCommit = targetCommit;
    return {
      status: "clean",
      target: this.name,
      source: fromRef,
      stepCommit: step.commitSha,
      conflicts: [],
    };
  }

  /** Destroys this worktree's backing sandbox (refuses if dirty unless `force: true`). */
  async remove(options?: { force?: boolean }): Promise<void> {
    if (this.#removed) {
      return;
    }
    if (!options?.force) {
      const diffRes = await this.diff().catch(() => null);
      if (diffRes && diffRes.summary.filesChanged > 0) {
        throw new Error(
          `worktree \`${this.name}\` has unpublished changes; publish first or pass force: true`,
        );
      }
    }
    this.#removed = true;
    this.#project._unregister(this.name);
    await this.sandbox.destroy();
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.remove({ force: true });
  }
}
