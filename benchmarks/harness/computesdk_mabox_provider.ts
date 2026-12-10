/**
 * ComputeSDK-compatible Mabox provider adapter for running official
 * `computesdk/benchmarks` suites (`tti.bench.ts`, `dax.bench.ts`, `cpu.bench.ts`,
 * `sandbox-fs-io.bench.ts`, `sandbox-pause-resume.bench.ts`,
 * `sandbox-snapshot.bench.ts`, `sandbox-snapshot-fanout.bench.ts`) directly
 * against a live Mabox public HTTPS Edge + Control Plane front-door.
 *
 * Environment variables:
 *   MABOX_CONTROL_URL             Public HTTPS front-door (e.g. https://bench.mabox.dev)
 *                                 or internal control URL (https://172.31.10.10:8443)
 *   MABOX_EDGE_URL                Optional explicit zero-DB edge data-plane URL.
 *                                 Auto-defaults to MABOX_CONTROL_URL when hitting a public
 *                                 HTTPS front-door (non-:8443) that serves both /v1/* and /_mabox/*.
 *   MABOX_DISABLE_EDGE            Set "true" to force PG /v1/exec instead of /_mabox/agent/*.
 *   MABOX_CONTROL_API_TOKEN       Bearer API token (required in production)
 *   MABOX_TLS_CA_FILE             Optional custom CA PEM (for IP-TLS or private PKI)
 *   MABOX_TLS_CLIENT_CERT_FILE    Optional client cert PEM (only needed for direct :8443 mTLS)
 *   MABOX_TLS_CLIENT_KEY_FILE     Optional client key PEM (only needed for direct :8443 mTLS)
 *   MABOX_IMAGE_REF               Rootfs image ref (e.g. /mnt/mabox/artifacts/dev-rootfs.ext4)
 *   MABOX_PROFILE                 Optional golden runtime profile (default: "default" when shape
 *                                 matches defaultVcpu/defaultMemMib; set "" to disable)
 *   MABOX_NODE_IDS                Comma-separated worker node IDs for placement (optional)
 *   MABOX_TENANT                  Tenant name (default: computesdk-bench)
 *   MABOX_DEFAULT_VCPU            Default vCPUs (default: 2)
 *   MABOX_DEFAULT_MEM_MIB         Default memory MiB (default: 2048)
 *   MABOX_WAIT_SNAPSHOT_DURABLE   Set "true" to wait for S3/GCS durability in snapshot.create()
 */

import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import crypto from 'node:crypto';

export interface MaboxProviderOptions {
  controlUrl?: string;
  edgeUrl?: string;
  apiToken?: string;
  caFile?: string;
  clientCertFile?: string;
  clientKeyFile?: string;
  imageRef?: string;
  profile?: string;
  nodeIds?: string[];
  tenant?: string;
  defaultVcpu?: number;
  defaultMemMib?: number;
  waitSnapshotDurable?: boolean;
}

class MaboxHttpClient {
  private readonly baseUrl: URL;
  private readonly edgeBaseUrl?: URL;
  private readonly apiToken?: string;
  private readonly agent: http.Agent | https.Agent;
  private readonly edgeAgent?: http.Agent | https.Agent;
  readonly tenant: string;
  readonly imageRef: string;
  readonly profile?: string;
  readonly nodeIds: string[];
  readonly defaultVcpu: number;
  readonly defaultMemMib: number;
  readonly waitSnapshotDurable: boolean;
  private rrCounter = 0;

  constructor(opts: MaboxProviderOptions = {}) {
    const rawUrl = (opts.controlUrl ?? process.env.MABOX_CONTROL_URL ?? '').replace(/\/+$/, '');
    if (!rawUrl) {
      throw new Error('MABOX_CONTROL_URL is required');
    }
    this.baseUrl = new URL(rawUrl);

    const disableEdge = (process.env.MABOX_DISABLE_EDGE ?? '').toLowerCase() === 'true';
    let rawEdgeUrl = (opts.edgeUrl ?? process.env.MABOX_EDGE_URL ?? '').trim().replace(/\/+$/, '');
    if (!rawEdgeUrl && !disableEdge && this.baseUrl.protocol === 'https:' && this.baseUrl.port !== '8443') {
      // Unified public HTTPS front-door (Caddy :443) routes both /v1/* and /_mabox/*.
      rawEdgeUrl = rawUrl;
    }

    this.apiToken = opts.apiToken ?? process.env.MABOX_CONTROL_API_TOKEN;
    this.tenant = opts.tenant ?? process.env.MABOX_TENANT ?? 'computesdk-bench';
    this.imageRef = opts.imageRef ?? process.env.MABOX_IMAGE_REF ?? '/mnt/mabox/artifacts/dev-rootfs.ext4';
    const rawProfile = opts.profile !== undefined ? opts.profile : (process.env.MABOX_PROFILE ?? 'default');
    this.profile = rawProfile.trim() ? rawProfile.trim() : undefined;

    const envNodes = (process.env.MABOX_NODE_IDS ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    this.nodeIds = opts.nodeIds ?? envNodes;
    this.defaultVcpu = opts.defaultVcpu ?? Number(process.env.MABOX_DEFAULT_VCPU ?? '2');
    this.defaultMemMib = opts.defaultMemMib ?? Number(process.env.MABOX_DEFAULT_MEM_MIB ?? '2048');
    this.waitSnapshotDurable =
      opts.waitSnapshotDurable ??
      (process.env.MABOX_WAIT_SNAPSHOT_DURABLE ?? '').toLowerCase() === 'true';

    const caFile = opts.caFile ?? process.env.MABOX_TLS_CA_FILE;
    const certFile = opts.clientCertFile ?? process.env.MABOX_TLS_CLIENT_CERT_FILE;
    const keyFile = opts.clientKeyFile ?? process.env.MABOX_TLS_CLIENT_KEY_FILE;
    const tlsOpts: https.AgentOptions = {
      keepAlive: true,
      maxSockets: 256,
      maxFreeSockets: 128,
      ca: caFile ? fs.readFileSync(caFile) : undefined,
      cert: certFile ? fs.readFileSync(certFile) : undefined,
      key: keyFile ? fs.readFileSync(keyFile) : undefined,
    };

    if (this.baseUrl.protocol === 'https:') {
      this.agent = new https.Agent(tlsOpts);
    } else {
      this.agent = new http.Agent({ keepAlive: true, maxSockets: 256, maxFreeSockets: 128 });
    }

    if (rawEdgeUrl) {
      this.edgeBaseUrl = new URL(rawEdgeUrl);
      this.edgeAgent =
        this.edgeBaseUrl.protocol === 'https:'
          ? new https.Agent(tlsOpts)
          : new http.Agent({ keepAlive: true, maxSockets: 256, maxFreeSockets: 128 });
    }
  }

  get hasEdgeDataPlane(): boolean {
    return this.edgeBaseUrl !== undefined;
  }

  pickNodeId(): string | undefined {
    if (this.nodeIds.length === 0) return undefined;
    const node = this.nodeIds[this.rrCounter % this.nodeIds.length];
    this.rrCounter += 1;
    return node;
  }

  req<T = any>(method: string, reqPath: string, body?: unknown, timeoutMs = 180_000): Promise<T> {
    return this.requestOn(this.baseUrl, this.agent, method, reqPath, body, timeoutMs);
  }

  edgeReq<T = any>(method: string, reqPath: string, body?: unknown, timeoutMs = 180_000): Promise<T> {
    if (!this.edgeBaseUrl || !this.edgeAgent) {
      throw new Error('MABOX_EDGE_URL is not configured');
    }
    return this.requestOn(this.edgeBaseUrl, this.edgeAgent, method, reqPath, body, timeoutMs);
  }

  private requestOn<T = any>(
    targetBase: URL,
    targetAgent: http.Agent | https.Agent,
    method: string,
    reqPath: string,
    body?: unknown,
    timeoutMs = 180_000,
  ): Promise<T> {
    return new Promise((resolve, reject) => {
      const payload = body !== undefined ? Buffer.from(JSON.stringify(body), 'utf8') : undefined;
      const headers: Record<string, string | number> = { Accept: 'application/json' };
      if (payload) {
        headers['Content-Type'] = 'application/json';
        headers['Content-Length'] = payload.length;
      }
      if (this.apiToken) {
        headers['Authorization'] = `Bearer ${this.apiToken}`;
      }
      const isHttps = targetBase.protocol === 'https:';
      const mod = isHttps ? https : http;
      const request = mod.request(
        {
          hostname: targetBase.hostname,
          port: targetBase.port || (isHttps ? 443 : 80),
          path: reqPath,
          method,
          headers,
          agent: targetAgent,
          timeout: timeoutMs,
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            const raw = Buffer.concat(chunks).toString('utf8');
            const code = res.statusCode ?? 0;
            if (code >= 200 && code < 300) {
              try {
                resolve((raw.trim() ? JSON.parse(raw) : {}) as T);
              } catch {
                reject(new Error(`Invalid JSON from ${method} ${reqPath}: ${raw.slice(0, 200)}`));
              }
            } else {
              const err = new Error(`HTTP ${code} ${method} ${reqPath}: ${raw.slice(0, 500)}`) as Error & {
                statusCode?: number;
              };
              err.statusCode = code;
              reject(err);
            }
          });
        },
      );
      request.on('timeout', () => {
        request.destroy(new Error(`Timeout after ${timeoutMs}ms on ${method} ${reqPath}`));
      });
      request.on('error', reject);
      if (payload) request.write(payload);
      request.end();
    });
  }

  /** O(1) sandbox lookup via `POST /v1/command {op: "get"}` (never dumps full cluster `/v1/state`). */
  async getSandbox(sbId: string): Promise<any | undefined> {
    try {
      return await this.req<any>('POST', '/v1/command', {
        op: 'get',
        tenant: this.tenant,
        sandbox: sbId,
      });
    } catch (err: any) {
      if (err?.statusCode === 404 || String(err?.message ?? '').includes('HTTP 404')) {
        return undefined;
      }
      throw err;
    }
  }

  async waitOperation(opId: string, timeoutMs = 180_000): Promise<any> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const remaining = deadline - Date.now();
      const pollWait = Math.min(10_000, Math.max(500, remaining));
      const st = await this.req<any>(
        'GET',
        `/v1/operation/${encodeURIComponent(opId)}?wait_ms=${pollWait}`,
        undefined,
        pollWait + 10_000,
      );
      const phase = st?.operation?.phase;
      if (phase === 'Succeeded') return st;
      if (phase === 'Failed') {
        throw new Error(`Operation ${opId} failed: ${st?.operation?.error ?? JSON.stringify(st)}`);
      }
    }
    throw new Error(`Timed out waiting for operation ${opId}`);
  }

  async waitObserved(sbId: string, expected: string, timeoutMs = 180_000): Promise<any> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const rec = await this.getSandbox(sbId);
      if (rec) {
        if (rec.observed === expected) return rec;
        if (rec.observed === 'Failed' && expected !== 'Failed') {
          throw new Error(`Sandbox ${sbId} entered Failed while waiting for ${expected}: ${JSON.stringify(rec)}`);
        }
      }
      await new Promise((r) => setTimeout(r, 15));
    }
    throw new Error(`Timed out waiting for ${sbId} -> ${expected}`);
  }

  /** Wait until background async object-store upload marks the checkpoint `Durable`. */
  async waitCheckpointDurable(sbId: string, ckptId: string, timeoutMs = 180_000): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    const qs = `?tenant=${encodeURIComponent(this.tenant)}`;
    const path = `/v1/sandboxes/${encodeURIComponent(sbId)}/checkpoints/${encodeURIComponent(ckptId)}${qs}`;
    while (Date.now() < deadline) {
      try {
        const rec = await this.req<any>('GET', path);
        const rs = rec?.remote_state;
        // `CheckpointRecord::remote_state` uses `skip_serializing_if = "CheckpointRemoteState::is_durable"`,
        // so omitted or `{ state: "durable" }` means remote S3/GCS durability is confirmed.
        if (rs === undefined || rs === null || rs?.state === 'durable') {
          return;
        }
        if (rs?.state === 'failed') {
          throw new Error(`Checkpoint ${ckptId} remote upload failed: ${rs.reason ?? 'unknown'}`);
        }
        if (rs?.state === 'local_only') {
          throw new Error(`Checkpoint ${ckptId} is local_only (not durable to remote object store)`);
        }
      } catch (err: any) {
        if (err?.statusCode !== 404) {
          throw err;
        }
      }
      await new Promise((r) => setTimeout(r, 50));
    }
    throw new Error(`Timed out waiting for checkpoint ${ckptId} on ${sbId} to become durable`);
  }
}

function makeSandboxHandle(client: MaboxHttpClient, sbId: string, assignedNodeId?: string) {
  let execSeq = 1;

  const runCommand = async (
    command: string,
    optsOrArgs?: string[] | { timeout?: number; cwd?: string; env?: Record<string, string> },
    maybeOpts?: { timeout?: number; cwd?: string; env?: Record<string, string> },
  ): Promise<{ exitCode: number; stdout: string; stderr: string }> => {
    let fullCommand = command;
    let opts: { timeout?: number; cwd?: string; env?: Record<string, string> } | undefined;
    if (Array.isArray(optsOrArgs)) {
      const escaped = optsOrArgs.map((a) => `'${String(a).replace(/'/g, `'\\''`)}'`).join(' ');
      fullCommand = escaped ? `${command} ${escaped}` : command;
      opts = maybeOpts;
    } else {
      opts = optsOrArgs;
    }
    if (opts?.cwd) {
      fullCommand = `cd ${JSON.stringify(opts.cwd)} && ${fullCommand}`;
    }
    if (opts?.env && Object.keys(opts.env).length > 0) {
      const envPrefix = Object.entries(opts.env)
        .map(([k, v]) => `${k}='${String(v).replace(/'/g, `'\\''`)}'`)
        .join(' ');
      fullCommand = `${envPrefix} ${fullCommand}`;
    }
    const startMs = Date.now();
    const timeoutMs = opts?.timeout ?? 300_000;
    const deadline = startMs + timeoutMs;

    // Fast path: zero-DB Edge Data Plane (`/_mabox/agent/{sandbox}/exec`)
    if (client.hasEdgeDataPlane) {
      while (Date.now() < deadline) {
        const reqId = execSeq++;
        try {
          const r = await client.edgeReq<any>(
            'POST',
            `/_mabox/agent/${encodeURIComponent(sbId)}/exec`,
            {
              program: '/bin/sh',
              args: ['-c', fullCommand],
              timeout_ms: timeoutMs,
              request_id: reqId,
            },
            timeoutMs + 10_000,
          );
          if (r.error && String(r.error).length > 0 && Number(r.exit_code ?? -1) === -1) {
            throw new Error(`edge exec ${sbId} error: ${r.error}`);
          }
          const stdout =
            typeof r.stdout_text === 'string'
              ? r.stdout_text
              : Buffer.from(r.stdout ?? []).toString('utf8');
          const stderr =
            typeof r.stderr_text === 'string'
              ? r.stderr_text
              : Buffer.from(r.stderr ?? []).toString('utf8');
          return { exitCode: Number(r.exit_code ?? 0), stdout, stderr };
        } catch (err: any) {
          const msg = String(err?.message ?? err);
          const transient =
            msg.includes('HTTP 502') ||
            msg.includes('HTTP 503') ||
            msg.includes('HTTP 504') ||
            msg.includes('vsock') ||
            msg.includes('Broken pipe') ||
            msg.includes('Connection reset') ||
            msg.includes('ECONNRESET') ||
            msg.includes('socket hang up');
          if (transient && Date.now() - startMs < 20_000) {
            await new Promise((r) => setTimeout(r, 40));
            continue;
          }
          throw err;
        }
      }
      throw new Error(`edge exec ${sbId} timed out after ${timeoutMs}ms`);
    }

    let attempt = 0;
    while (Date.now() < deadline) {
      attempt += 1;
      const rec = await client.getSandbox(sbId);
      if (!rec) throw new Error(`Sandbox ${sbId} not found`);
      const reqId = execSeq++;
      const op = await client.req<{ operation_id: string }>('POST', '/v1/exec', {
        tenant: client.tenant,
        sandbox: sbId,
        expected_revision: rec.revision,
        idempotency_key: `exec-${sbId}-${reqId}-${attempt}-${Date.now()}`,
        request_id: reqId,
        program: '/bin/sh',
        args: ['-c', fullCommand],
      });
      let retryVsock = false;
      while (Date.now() < deadline) {
        const pollWait = Math.min(10_000, Math.max(500, deadline - Date.now()));
        const st = await client.req<any>(
          'GET',
          `/v1/exec/${op.operation_id}?wait_ms=${pollWait}`,
          undefined,
          pollWait + 10_000,
        );
        if (st.phase === 'Succeeded') {
          const r = st.result ?? {};
          const stdout = Buffer.from(r.stdout ?? []).toString('utf8');
          const stderr = Buffer.from(r.stderr ?? []).toString('utf8');
          return { exitCode: Number(r.exit_code ?? 0), stdout, stderr };
        }
        if (st.phase === 'Failed') {
          const errStr = String(st.error ?? '');
          if (
            (errStr.includes('vsock handshake') ||
              errStr.includes('Broken pipe') ||
              errStr.includes('Connection reset') ||
              errStr.includes('guest-agent I/O failed')) &&
            Date.now() - startMs < 20_000
          ) {
            retryVsock = true;
            await new Promise((r) => setTimeout(r, 50));
            break;
          }
          throw new Error(`exec ${sbId} failed: ${JSON.stringify(st)}`);
        }
      }
      if (!retryVsock) break;
    }
    throw new Error(`exec ${sbId} timed out after ${timeoutMs}ms`);
  };

  const pauseAndWait = async () => {
    const rec = await client.getSandbox(sbId);
    if (!rec) throw new Error(`Sandbox ${sbId} not found`);
    const ckptId = `ckpt-${sbId}-${Date.now()}`;
    const op = await client.req<any>('POST', '/v1/command', {
      op: 'pause',
      tenant: client.tenant,
      sandbox: sbId,
      expected_revision: rec.revision,
      idempotency_key: `pause-${ckptId}`,
      checkpoint_id: ckptId,
    });
    if (op?.operation_id) {
      await client.waitOperation(op.operation_id, 180_000);
    } else {
      await client.waitObserved(sbId, 'Paused', 180_000);
    }
    return ckptId;
  };

  const resumeAndWait = async () => {
    const rec = await client.getSandbox(sbId);
    if (!rec) throw new Error(`Sandbox ${sbId} not found`);
    const op = await client.req<any>('POST', '/v1/command', {
      op: 'resume',
      tenant: client.tenant,
      sandbox: sbId,
      expected_revision: rec.revision,
      idempotency_key: `resume-${sbId}-${Date.now()}`,
    });
    if (op?.operation_id) {
      await client.waitOperation(op.operation_id, 180_000);
    } else {
      await client.waitObserved(sbId, 'Running', 180_000);
    }
  };

  const destroy = async () => {
    const rec = await client.getSandbox(sbId);
    if (!rec || rec.observed === 'Stopped' || rec.observed === 'Destroyed') return;
    const op = await client.req<any>('POST', '/v1/command', {
      op: 'destroy',
      tenant: client.tenant,
      sandbox: sbId,
      expected_revision: rec.revision,
      idempotency_key: `destroy-${sbId}-${Date.now()}`,
    });
    if (op?.operation_id) {
      await client.waitOperation(op.operation_id, 30_000).catch(() => {});
    } else {
      await client.waitObserved(sbId, 'Stopped', 30_000).catch(() => {});
    }
  };

  const filesystem = {
    async writeFile(filePath: string, content: string): Promise<void> {
      if (client.hasEdgeDataPlane) {
        const startMs = Date.now();
        while (true) {
          try {
            await client.edgeReq('POST', `/_mabox/agent/${encodeURIComponent(sbId)}/fs/write`, {
              path: filePath,
              content,
              create_parents: true,
            });
            return;
          } catch (err: any) {
            const msg = String(err?.message ?? err);
            if ((msg.includes('HTTP 502') || msg.includes('HTTP 503')) && Date.now() - startMs < 20_000) {
              await new Promise((r) => setTimeout(r, 40));
              continue;
            }
            throw err;
          }
        }
      }
      const b64 = Buffer.from(content, 'utf8').toString('base64');
      const res = await runCommand(
        `mkdir -p "$(dirname ${JSON.stringify(filePath)})" && printf '%s' '${b64}' | base64 -d > ${JSON.stringify(filePath)}`,
      );
      if (res.exitCode !== 0) throw new Error(`writeFile ${filePath} failed: ${res.stderr}`);
    },
    async readFile(filePath: string): Promise<string> {
      if (client.hasEdgeDataPlane) {
        const res = await client.edgeReq<any>(
          'POST',
          `/_mabox/agent/${encodeURIComponent(sbId)}/fs/read`,
          { path: filePath },
        );
        return typeof res.text === 'string' ? res.text : Buffer.from(res.data ?? []).toString('utf8');
      }
      const res = await runCommand(`cat ${JSON.stringify(filePath)}`);
      if (res.exitCode !== 0) throw new Error(`readFile ${filePath} failed: ${res.stderr}`);
      return res.stdout;
    },
    async mkdir(dirPath: string): Promise<void> {
      const res = await runCommand(`mkdir -p ${JSON.stringify(dirPath)}`);
      if (res.exitCode !== 0) throw new Error(`mkdir ${dirPath} failed: ${res.stderr}`);
    },
    async exists(targetPath: string): Promise<boolean> {
      if (client.hasEdgeDataPlane) {
        const res = await client.edgeReq<any>(
          'POST',
          `/_mabox/agent/${encodeURIComponent(sbId)}/fs/stat`,
          { path: targetPath },
        );
        return Boolean(res.exists);
      }
      const res = await runCommand(`[ -e ${JSON.stringify(targetPath)} ] && echo 1 || echo 0`);
      return res.stdout.trim() === '1';
    },
    async remove(targetPath: string): Promise<void> {
      await runCommand(`rm -rf ${JSON.stringify(targetPath)}`);
    },
  };

  const native = {
    sandboxId: sbId,
    nodeId: assignedNodeId,
    pause: pauseAndWait,
    pauseAndWait,
    resume: resumeAndWait,
    resumeAndWait,
  };

  return {
    sandboxId: sbId,
    provider: 'mabox',
    runCommand,
    filesystem,
    destroy,
    getInstance: () => native,
    async getInfo() {
      const rec = await client.getSandbox(sbId);
      return { id: sbId, status: String(rec?.observed ?? 'unknown').toLowerCase() };
    },
  };
}

export function mabox(opts: MaboxProviderOptions = {}) {
  const client = new MaboxHttpClient(opts);

  return {
    sandbox: {
      async create(createOpts: Record<string, any> = {}) {
        const sbId = `csdk-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
        const vcpu = Number(createOpts?.vcpus ?? createOpts?.resources?.vcpus ?? client.defaultVcpu);
        const memMib = Number(createOpts?.memoryMiB ?? createOpts?.resources?.memoryMiB ?? client.defaultMemMib);
        const nodeId = createOpts?.nodeId ?? client.pickNodeId();
        const nowMs = Date.now();

        if (createOpts?.snapshotId) {
          const fk = await client.req<any>('POST', '/v1/command', {
            op: 'fork',
            source_tenant: client.tenant,
            source_sandbox: createOpts.snapshotId,
            child_tenant: client.tenant,
            child_sandbox: sbId,
            idempotency_key: `fork-${sbId}-${nowMs}`,
            now_unix_ms: nowMs,
          });
          let assignedOpId: string | undefined;
          if (nodeId) {
            const assigned = await client.req<any>('POST', '/v1/command', {
              op: 'assign',
              tenant: client.tenant,
              sandbox: sbId,
              node_id: nodeId,
              expected_revision: fk.sandbox.revision,
              idempotency_key: `assign-${sbId}-${nowMs}`,
            });
            assignedOpId = assigned?.operation_id;
          }
          if (assignedOpId) {
            await client.waitOperation(assignedOpId, 180_000);
          } else {
            await client.waitObserved(sbId, 'Running', 180_000);
          }
          return makeSandboxHandle(client, sbId, nodeId);
        }

        const rawVolumes = Array.isArray(createOpts?.volumes) ? createOpts.volumes : [];
        const volumeMounts = rawVolumes.map((entry: any, idx: number) => {
          const volumeId =
            typeof entry?.volume === 'string'
              ? entry.volume
              : (entry?.volume?.id ?? entry?.volume?.name ?? entry?.volumeId ?? entry?.id);
          if (!volumeId || typeof volumeId !== 'string') {
            throw new Error(`Invalid volume mount entry at index ${idx}: missing volume id`);
          }
          const mountPath = entry?.mountPath ?? entry?.path ?? '/mnt/bench-volume';
          const readOnly = Boolean(entry?.readOnly);
          return {
            name: `vol-${idx}`,
            kind: 'volume',
            source: volumeId,
            mount_path: mountPath,
            read_only: readOnly,
            write_mode: readOnly ? 'read_only' : 'read_write',
            volume: {
              volume_id: volumeId,
              driver: 'block_ublk',
              size_mib: 1024,
            },
          };
        });

        const createPayload: Record<string, any> = {
          op: 'create',
          tenant: client.tenant,
          sandbox: sbId,
          spec: {
            image_ref: client.imageRef,
            vcpu_count: vcpu,
            memory_mib: memMib,
            hard_ttl_ms: 3_600_000,
            lease_ttl_ms: 600_000,
            renewal_window_ms: 30_000,
          },
          policy: {
            autopause: { enabled: false, idle_ttl_ms: 600_000, grace_period_ms: 30_000 },
            network: { default_ingress: 'Deny', default_egress: 'Allow', mode: 'tap', rules: [] },
            vaults: [],
            mounts: volumeMounts,
          },
          idempotency_key: `create-${sbId}-${nowMs}`,
          now_unix_ms: nowMs,
        };
        // Apply Golden Snapshot profile only when shape matches the baked default profile
        // and no extra persistent volumes are attached (multi-drive VMs boot cold).
        if (
          volumeMounts.length === 0 &&
          client.profile &&
          vcpu === client.defaultVcpu &&
          memMib === client.defaultMemMib
        ) {
          createPayload.profile = client.profile;
        }

        const created = await client.req<any>('POST', '/v1/command', createPayload);

        let assignedOpId: string | undefined;
        // When volumes are attached without an explicit caller nodeId, pass `"auto"` so
        // control-plane volume placement affinity lands reattaches on the volume's owner_node.
        const assignNodeId =
          volumeMounts.length > 0 && !createOpts?.nodeId ? 'auto' : nodeId;
        if (assignNodeId) {
          const assigned = await client.req<any>('POST', '/v1/command', {
            op: 'assign',
            tenant: client.tenant,
            sandbox: sbId,
            node_id: assignNodeId,
            expected_revision: created.sandbox.revision,
            idempotency_key: `assign-${sbId}-${nowMs}`,
          });
          assignedOpId = assigned?.operation_id;
        }
        if (assignedOpId) {
          await client.waitOperation(assignedOpId, 180_000);
        } else {
          await client.waitObserved(sbId, 'Running', 180_000);
        }
        return makeSandboxHandle(client, sbId, assignNodeId === 'auto' ? undefined : assignNodeId);
      },
      async destroy(sbId: string) {
        await makeSandboxHandle(client, sbId).destroy();
      },
    },
    volume: {
      async create(volOpts: { name: string; sizeGiB?: number; sizeMib?: number; driver?: string }) {
        const sizeMib =
          volOpts?.sizeMib ??
          (volOpts?.sizeGiB ? Math.round(volOpts.sizeGiB * 1024) : 2048);
        const res = await client.req<any>('POST', '/v1/volumes', {
          tenant: client.tenant,
          volume_id: volOpts.name,
          driver: volOpts.driver ?? 'block_ublk',
          size_mib: sizeMib,
        });
        const rec = res?.volume ?? res;
        return {
          id: rec?.volume_id ?? volOpts.name,
          name: rec?.volume_id ?? volOpts.name,
          sizeMib: rec?.size_mib ?? sizeMib,
          native: rec,
        };
      },
      async get(idOrName: string) {
        const res = await client.req<any>(
          'GET',
          `/v1/volumes/${encodeURIComponent(idOrName)}?tenant=${encodeURIComponent(client.tenant)}`,
        );
        const rec = res?.volume ?? res;
        return {
          id: rec?.volume_id ?? idOrName,
          name: rec?.volume_id ?? idOrName,
          native: rec,
        };
      },
      async list() {
        const res = await client.req<any>(
          'GET',
          `/v1/volumes?tenant=${encodeURIComponent(client.tenant)}`,
        );
        const vols = Array.isArray(res?.volumes) ? res.volumes : [];
        return vols.map((rec: any) => ({
          id: rec.volume_id,
          name: rec.volume_id,
          native: rec,
        }));
      },
      async delete(idOrName: string) {
        await client.req<any>(
          'DELETE',
          `/v1/volumes/${encodeURIComponent(idOrName)}?tenant=${encodeURIComponent(client.tenant)}`,
        );
      },
    },
    snapshot: {
      async create(sbId: string) {
        const handle = makeSandboxHandle(client, sbId);
        const ckptId = await handle.getInstance().pauseAndWait();
        if (client.waitSnapshotDurable) {
          await client.waitCheckpointDurable(sbId, ckptId, 180_000);
        }
        return { id: sbId, checkpointId: ckptId };
      },
      async delete(_id: string) {},
    },
  };
}
