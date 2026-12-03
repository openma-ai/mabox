import type { ExecOptions, ExecProcess } from "./exec.ts";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export interface PathStat {
  exists: boolean;
  isDir: boolean;
  isFile: boolean;
  sizeBytes: number;
  mode: number;
}

export interface DirEntry {
  name: string;
  isDir: boolean;
  isFile: boolean;
  sizeBytes: number;
  mode: number;
}

export interface WriteFileOptions {
  createParents?: boolean;
  mode?: number;
}

type ExecRunner = (
  command: string | readonly [string, ...string[]],
  options?: ExecOptions,
) => ExecProcess;

export interface DirectEdgeFsDriver {
  readFile(path: string, maxBytes?: number): Promise<Uint8Array>;
  writeFile(path: string, data: Uint8Array, options?: WriteFileOptions): Promise<void>;
  stat(path: string): Promise<PathStat>;
  listDir(path: string): Promise<DirEntry[]>;
}

function assertAbsolutePath(filePath: string): void {
  if (!filePath.startsWith("/") || filePath.includes("\0")) {
    throw new Error(`sandbox path must be a clean absolute path: ${JSON.stringify(filePath)}`);
  }
}

/**
 * Injection-safe binary & text file API over a running mabox sandbox.
 *
 * When `edgeEndpoint` is configured on the client, `readFile`, `writeFile`,
 * `stat`, and `listDir` execute natively against `mabox-edge-proxy`
 * (`/_mabox/agent/{sandbox}/fs/*` -> `vsock:1024`) with zero control-plane DB
 * writes and no shell spawning. Otherwise falls back cleanly to positional
 * arguments (`sh -c ... -- <path>`) and base64 framing.
 */
export class SandboxFS {
  readonly #exec: ExecRunner;
  readonly #directEdge?: DirectEdgeFsDriver;

  constructor(exec: ExecRunner, directEdge?: DirectEdgeFsDriver) {
    this.#exec = exec;
    this.#directEdge = directEdge;
  }

  async readFile(filePath: string): Promise<Uint8Array> {
    assertAbsolutePath(filePath);
    if (this.#directEdge) {
      return this.#directEdge.readFile(filePath);
    }
    const res = await this.#exec([
      "/bin/sh",
      "-c",
      'base64 "$1" | tr -d "\\n"',
      "--",
      filePath,
    ]);
    res.throwIfFailed();
    return Uint8Array.from(Buffer.from(res.text().trim(), "base64"));
  }

  async readText(filePath: string): Promise<string> {
    return textDecoder.decode(await this.readFile(filePath));
  }

  async writeFile(
    filePath: string,
    data: string | Uint8Array,
    options?: WriteFileOptions,
  ): Promise<void> {
    assertAbsolutePath(filePath);
    const bytes = typeof data === "string" ? textEncoder.encode(data) : data;
    if (this.#directEdge) {
      await this.#directEdge.writeFile(filePath, bytes, options);
      return;
    }
    const b64 = Buffer.from(bytes).toString("base64");
    const createParents = options?.createParents ? "1" : "0";
    const modeOctal = options?.mode !== undefined ? options.mode.toString(8) : "";
    const res = await this.#exec(
      [
        "/bin/sh",
        "-c",
        'set -eu; if [ "$2" = "1" ]; then mkdir -p "$(dirname "$1")"; fi; printf "%s" "$MABOX_FS_B64" | base64 -d > "$1"; if [ -n "$3" ]; then chmod "$3" "$1"; fi',
        "--",
        filePath,
        createParents,
        modeOctal,
      ],
      { env: { MABOX_FS_B64: b64 } },
    );
    res.throwIfFailed();
  }

  async stat(filePath: string): Promise<PathStat> {
    assertAbsolutePath(filePath);
    if (this.#directEdge) {
      return this.#directEdge.stat(filePath);
    }
    const res = await this.#exec([
      "/bin/sh",
      "-c",
      'if [ ! -e "$1" ]; then printf "MISSING\\n"; exit 0; fi; if [ -d "$1" ]; then t=d; else t=f; fi; s=$(wc -c < "$1" 2>/dev/null || echo 0); printf "OK %s %s\\n" "$t" "$s"',
      "--",
      filePath,
    ]);
    res.throwIfFailed();
    const out = res.text().trim();
    if (out === "MISSING") {
      return { exists: false, isDir: false, isFile: false, sizeBytes: 0, mode: 0 };
    }
    const [, kind, sizeStr] = out.split(/\s+/);
    return {
      exists: true,
      isDir: kind === "d",
      isFile: kind === "f",
      sizeBytes: Number(sizeStr ?? 0) || 0,
      mode: kind === "d" ? 0o755 : 0o644,
    };
  }

  async exists(filePath: string): Promise<boolean> {
    return (await this.stat(filePath)).exists;
  }

  async listDir(dirPath: string): Promise<DirEntry[]> {
    assertAbsolutePath(dirPath);
    if (this.#directEdge) {
      return this.#directEdge.listDir(dirPath);
    }
    const res = await this.#exec([
      "/bin/sh",
      "-c",
      'set -eu; for f in "$1"/* "$1"/.[!.]* "$1"/..?*; do [ -e "$f" ] || continue; b=$(basename "$f"); if [ -d "$f" ]; then printf "d\\t0\\t%s\\n" "$b"; else s=$(wc -c < "$f" 2>/dev/null || echo 0); printf "f\\t%s\\t%s\\n" "$s" "$b"; fi; done',
      "--",
      dirPath,
    ]);
    res.throwIfFailed();
    const entries: DirEntry[] = [];
    for (const line of res.text().split(/\r?\n/)) {
      if (!line) continue;
      const [kind, sizeStr, ...nameParts] = line.split("\t");
      const name = nameParts.join("\t");
      if (!name) continue;
      entries.push({
        name,
        isDir: kind === "d",
        isFile: kind === "f",
        sizeBytes: Number(sizeStr ?? 0) || 0,
        mode: kind === "d" ? 0o755 : 0o644,
      });
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    return entries;
  }

  async mkdir(dirPath: string, options?: { recursive?: boolean }): Promise<void> {
    assertAbsolutePath(dirPath);
    const flag = options?.recursive === false ? "" : "-p";
    const args = flag ? ["/bin/mkdir", flag, dirPath] : ["/bin/mkdir", dirPath];
    const res = await this.#exec(args as [string, ...string[]]);
    res.throwIfFailed();
  }

  async rm(filePath: string, options?: { recursive?: boolean; force?: boolean }): Promise<void> {
    assertAbsolutePath(filePath);
    const flags = `-${options?.recursive ? "r" : ""}${options?.force ? "f" : ""}`;
    const args: [string, ...string[]] =
      flags === "-" ? ["/bin/rm", filePath] : ["/bin/rm", flags, filePath];
    const res = await this.#exec(args);
    res.throwIfFailed();
  }
}
