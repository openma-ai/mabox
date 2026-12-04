/**
 * ComputeSDK-compatible Mabox provider adapter for running official
 * `computesdk/benchmarks` suites (`tti.bench.ts`, `dax.bench.ts`, `cpu.bench.ts`,
 * `sandbox-fs-io.bench.ts`, `sandbox-pause-resume.bench.ts`, etc.) directly
 * against a live Mabox control plane over HTTPS + rustls mTLS + Bearer Token.
 *
 * Environment variables:
 *   MABOX_CONTROL_URL          e.g. https://172.31.0.198:8443
 *   MABOX_CONTROL_API_TOKEN    Bearer API token
 *   MABOX_TLS_CA_FILE          CA certificate PEM path
 *   MABOX_TLS_CLIENT_CERT_FILE Client certificate PEM path (mTLS)
 *   MABOX_TLS_CLIENT_KEY_FILE  Client private key PEM path (mTLS)
 *   MABOX_IMAGE_REF            Rootfs image ref (e.g. /mnt/mabox/images/ubuntu2404-prod-8g.ext4)
 *   MABOX_NODE_IDS             Comma-separated worker node IDs for placement (optional)
 *   MABOX_TENANT               Tenant name (default: computesdk-bench)
 *   MABOX_DEFAULT_VCPU         Default vCPUs (default: 2)
 *   MABOX_DEFAULT_MEM_MIB      Default memory MiB (default: 2048)
 */

import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import crypto from 'node:crypto';

export interface MaboxProviderOptions {
  controlUrl?: string;
  apiToken?: string;
  caFile?: string;
  clientCertFile?: string;
  clientKeyFile?: string;
  imageRef?: string;
  nodeIds?: string[];
  tenant?: string;
  defaultVcpu?: number;
  defaultMemMib?: number;
}

class MaboxHttpClient {
  private readonly baseUrl: URL;
  private readonly apiToken?: string;
  private readonly agent: http.Agent | https.Agent;
  readonly tenant: string;
  readonly imageRef: string;
  readonly nodeIds: string[];
  readonly defaultVcpu: number;
  readonly defaultMemMib: number;
  private rrCounter = 0;

  constructor(opts: MaboxProviderOptions = {}) {
    const rawUrl = (opts.controlUrl ?? process.env.MABOX_CONTROL_URL ?? '').replace(/\/+$/, '');
    if (!rawUrl) {
      throw new Error('MABOX_CONTROL_URL is required');
    }
    this.baseUrl = new URL(rawUrl);
    this.apiToken = opts.apiToken ?? process.env.MABOX_CONTROL_API_TOKEN;
    this.tenant = opts.tenant ?? process.env.MABOX_TENANT ?? 'computesdk-bench';
    this.imageRef = opts.imageRef ?? process.env.MABOX_IMAGE_REF ?? '/rootfs.ext4';
    const envNodes = (process.env.MABOX_NODE_IDS ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    this.nodeIds = opts.nodeIds ?? envNodes;
    this.defaultVcpu = opts.defaultVcpu ?? Number(process.env.MABOX_DEFAULT_VCPU ?? '2');
    this.defaultMemMib = opts.defaultMemMib ?? Number(process.env.MABOX_DEFAULT_MEM_MIB ?? '2048');

    const caFile = opts.caFile ?? process.env.MABOX_TLS_CA_FILE;
    const certFile = opts.clientCertFile ?? process.env.MABOX_TLS_CLIENT_CERT_FILE;
    const keyFile = opts.clientKeyFile ?? process.env.MABOX_TLS_CLIENT_KEY_FILE;

    if (this.baseUrl.protocol === 'https:') {
      this.agent = new https.Agent({
        keepAlive: true,
        maxSockets: 64,
        ca: caFile ? fs.readFileSync(caFile) : undefined,
        cert: certFile ? fs.readFileSync(certFile) : undefined,
        key: keyFile ? fs.readFileSync(keyFile) : undefined,
      });
    } else {
      this.agent = new http.Agent({ keepAlive: true, maxSockets: 64 });
    }
  }

  pickNodeId(): string | undefined {
    if (this.nodeIds.length === 0) return undefined;
    const node = this.nodeIds[this.rrCounter % this.nodeIds.length];
    this.rrCounter += 1;
    return node;
  }

  req<T = any>(method: string, reqPath: string, body?: unknown, timeoutMs = 180_000): Promise<T> {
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
      const isHttps = this.baseUrl.protocol === 'https:';
      const mod = isHttps ? https : http;
      const request = mod.request(
        {
          hostname: this.baseUrl.hostname,
          port: this.baseUrl.port || (isHttps ? 443 : 80),
          path: reqPath,
          method,
          headers,
          agent: this.agent,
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
              } catch (err) {
                reject(new Error(`Invalid JSON from ${method} ${reqPath}: ${raw.slice(0, 200)}`));
              }
            } else {
              reject(new Error(`HTTP ${code} ${method} ${reqPath}: ${raw.slice(0, 500)}`));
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

  async getSandbox(sbId: string): Promise<any | undefined> {
    const st = await this.req<{ sandboxes?: any[] }>('GET', '/v1/state');
    return (st.sandboxes ?? []).find((s) => s.sandbox === sbId && s.tenant === this.tenant);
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
      await new Promise((r) => setTimeout(r, 10));
    }
    throw new Error(`Timed out waiting for ${sbId} -> ${expected}`);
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
        const st = await client.req<any>('GET', `/v1/exec/${op.operation_id}?wait_ms=${pollWait}`, undefined, pollWait + 10_000);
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
    await client.req('POST', '/v1/command', {
      op: 'pause',
      tenant: client.tenant,
      sandbox: sbId,
      expected_revision: rec.revision,
      idempotency_key: `pause-${ckptId}`,
      checkpoint_id: ckptId,
    });
    await client.waitObserved(sbId, 'Paused', 180_000);
    return ckptId;
  };

  const resumeAndWait = async () => {
    const rec = await client.getSandbox(sbId);
    if (!rec) throw new Error(`Sandbox ${sbId} not found`);
    await client.req('POST', '/v1/command', {
      op: 'resume',
      tenant: client.tenant,
      sandbox: sbId,
      expected_revision: rec.revision,
      idempotency_key: `resume-${sbId}-${Date.now()}`,
    });
    await client.waitObserved(sbId, 'Running', 180_000);
  };

  const destroy = async () => {
    const rec = await client.getSandbox(sbId);
    if (!rec || rec.observed === 'Stopped' || rec.observed === 'Destroyed') return;
    await client.req('POST', '/v1/command', {
      op: 'destroy',
      tenant: client.tenant,
      sandbox: sbId,
      expected_revision: rec.revision,
      idempotency_key: `destroy-${sbId}-${Date.now()}`,
    });
    await client.waitObserved(sbId, 'Stopped', 30_000).catch(() => {});
  };

  const filesystem = {
    async writeFile(filePath: string, content: string): Promise<void> {
      const b64 = Buffer.from(content, 'utf8').toString('base64');
      const res = await runCommand(
        `mkdir -p "$(dirname ${JSON.stringify(filePath)})" && printf '%s' '${b64}' | base64 -d > ${JSON.stringify(filePath)}`,
      );
      if (res.exitCode !== 0) throw new Error(`writeFile ${filePath} failed: ${res.stderr}`);
    },
    async readFile(filePath: string): Promise<string> {
      const res = await runCommand(`cat ${JSON.stringify(filePath)}`);
      if (res.exitCode !== 0) throw new Error(`readFile ${filePath} failed: ${res.stderr}`);
      return res.stdout;
    },
    async mkdir(dirPath: string): Promise<void> {
      const res = await runCommand(`mkdir -p ${JSON.stringify(dirPath)}`);
      if (res.exitCode !== 0) throw new Error(`mkdir ${dirPath} failed: ${res.stderr}`);
    },
    async exists(targetPath: string): Promise<boolean> {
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
          if (nodeId) {
            await client.req('POST', '/v1/command', {
              op: 'assign',
              tenant: client.tenant,
              sandbox: sbId,
              node_id: nodeId,
              expected_revision: fk.sandbox.revision,
              idempotency_key: `assign-${sbId}-${nowMs}`,
            });
          }
          await client.waitObserved(sbId, 'Running', 180_000);
          return makeSandboxHandle(client, sbId, nodeId);
        }

        const created = await client.req<any>('POST', '/v1/command', {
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
            mounts: [],
          },
          idempotency_key: `create-${sbId}-${nowMs}`,
          now_unix_ms: nowMs,
        });

        if (nodeId) {
          await client.req('POST', '/v1/command', {
            op: 'assign',
            tenant: client.tenant,
            sandbox: sbId,
            node_id: nodeId,
            expected_revision: created.sandbox.revision,
            idempotency_key: `assign-${sbId}-${nowMs}`,
          });
        }
        await client.waitObserved(sbId, 'Running', 180_000);
        return makeSandboxHandle(client, sbId, nodeId);
      },
      async destroy(sbId: string) {
        await makeSandboxHandle(client, sbId).destroy();
      },
    },
    snapshot: {
      async create(sbId: string) {
        const handle = makeSandboxHandle(client, sbId);
        await handle.getInstance().pauseAndWait();
        return { id: sbId };
      },
      async delete(_id: string) {},
    },
  };
}
