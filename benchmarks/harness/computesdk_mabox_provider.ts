/**
 * ComputeSDK-compatible Mabox provider adapter for running ALL 18 official
 * `computesdk/benchmarks` sandbox suites (`tti`, `dax`, `cpu`, `sandbox-fs-io`,
 * `sandbox-pause-resume`, `sandbox-snapshot`, `sandbox-snapshot-fanout`,
 * `volumes`, `filesystem-snapshot`, `os-capabilities`, `sandbox-burst-survival`,
 * `sandbox-cpu-burst`, `sandbox-fidelity`, `sandbox-fs-api`, `rootfs`,
 * `sandbox-soak`, `oci-tti`, `sandbox-ci-capabilities`) directly against a live
 * Mabox public HTTPS Edge + Control Plane front-door.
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
 *   MABOX_DAX_PROFILE             Optional explicit 8C/16G golden profile (e.g. "ci-runner")
 *   MABOX_PROFILES_JSON           Optional RuntimeProfile[] overlay JSON or {"2x2048":"default","8x16384":"ci-runner"} map
 *   MABOX_PROFILE_MAP             Optional shorthand shape map (e.g. "2x2048=default,8x16384=ci-runner")
 *   MABOX_OCI_MODE                "template" (default: auto-materialize via /v1/templates + Golden Snapshot)
 *                                 or "direct" (pass image_ref: "oci://<image>" directly to Firecracker)
 *   MABOX_SNAPSHOT_MODE           "live_disk" (default: zero-freeze LiveDiskSnapshot + RestoreMode::Disk)
 *                                 or "pause" (legacy pause-based full snapshot)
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
import path from 'node:path';

export interface MaboxProviderOptions {
  controlUrl?: string;
  edgeUrl?: string;
  apiToken?: string;
  caFile?: string;
  clientCertFile?: string;
  clientKeyFile?: string;
  imageRef?: string;
  profile?: string;
  daxProfile?: string;
  profilesJson?: string;
  profileMap?: Record<string, string>;
  ociMode?: 'template' | 'direct';
  snapshotMode?: 'live_disk' | 'pause';
  nodeIds?: string[];
  tenant?: string;
  defaultVcpu?: number;
  defaultMemMib?: number;
  waitSnapshotDurable?: boolean;
}

const SNAPSHOT_ID_SEPARATOR = '::';
const EDGE_INLINE_WRITE_MAX_BYTES = 256 * 1024;
const EDGE_ARCHIVE_MAX_BYTES = 250 * 1024 * 1024;
const EDGE_READ_PAGE_BYTES = 512 * 1024;
const SHELL_CHUNK_RAW_BYTES = 48 * 1024;
const DEFAULT_HARD_TTL_MS = 3_600_000;
const MAX_LIFETIME_MS = 24 * 3_600_000;

const SIZE_CLASS_SHAPES: Record<string, { vcpu: number; memMib: number }> = {
  xs: { vcpu: 1, memMib: 1024 },
  sm: { vcpu: 1, memMib: 2048 },
  small: { vcpu: 1, memMib: 2048 },
  md: { vcpu: 2, memMib: 4096 },
  medium: { vcpu: 2, memMib: 4096 },
  lg: { vcpu: 4, memMib: 8192 },
  large: { vcpu: 4, memMib: 8192 },
  xl: { vcpu: 8, memMib: 16384 },
  xlarge: { vcpu: 8, memMib: 16384 },
};

export function encodeSnapshotId(sourceSandbox: string, checkpointId: string): string {
  return `${sourceSandbox}${SNAPSHOT_ID_SEPARATOR}${checkpointId}`;
}

export function decodeSnapshotId(snapshotId: string): {
  sourceSandbox: string;
  checkpointId?: string;
} {
  const idx = snapshotId.indexOf(SNAPSHOT_ID_SEPARATOR);
  if (idx > 0) {
    const sourceSandbox = snapshotId.slice(0, idx);
    const checkpointId = snapshotId.slice(idx + SNAPSHOT_ID_SEPARATOR.length);
    if (sourceSandbox && checkpointId) {
      return { sourceSandbox, checkpointId };
    }
  }
  return { sourceSandbox: snapshotId };
}

export function normalizeShapeKey(rawKey: string): string | undefined {
  const trimmed = rawKey.trim().toLowerCase();
  const xMatch = /^(\d+)\s*x\s*(\d+)$/.exec(trimmed);
  if (xMatch) {
    return `${Number(xMatch[1])}x${Number(xMatch[2])}`;
  }
  const cgMatch = /^(\d+)c\s*\/?\s*(\d+)(g|gb|gib|m|mb|mib)$/.exec(trimmed);
  if (cgMatch) {
    const vcpu = Number(cgMatch[1]);
    const val = Number(cgMatch[2]);
    const unit = cgMatch[3];
    const memMib = unit.startsWith('g') ? val * 1024 : val;
    return `${vcpu}x${memMib}`;
  }
  return undefined;
}

export function parseProfileShapeMap(
  profilesJson?: string,
  profileMapRaw?: string,
  explicitMap?: Record<string, string>,
): Map<string, string> {
  const out = new Map<string, string>();
  if (profilesJson && profilesJson.trim()) {
    try {
      const parsed = JSON.parse(profilesJson);
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          if (!item || typeof item !== 'object') continue;
          const name = typeof item.name === 'string' ? item.name.trim() : '';
          const vcpu = Number(item.default_vcpu_count ?? item.vcpu_count);
          const memMib = Number(item.default_memory_mib ?? item.memory_mib);
          if (name && Number.isFinite(vcpu) && vcpu > 0 && Number.isFinite(memMib) && memMib > 0) {
            const key = `${vcpu}x${memMib}`;
            // Prefer entries that actually carry a golden_snapshot.
            if (!out.has(key) || item.golden_snapshot) {
              out.set(key, name);
            }
          }
        }
      } else if (parsed && typeof parsed === 'object') {
        for (const [k, v] of Object.entries(parsed)) {
          const norm = normalizeShapeKey(k);
          if (norm && typeof v === 'string' && v.trim()) {
            out.set(norm, v.trim());
          }
        }
      }
    } catch {
      // Ignore malformed env overlay; callers can rely on live /v1/profiles discovery.
    }
  }
  if (profileMapRaw && profileMapRaw.trim()) {
    for (const pair of profileMapRaw.split(',')) {
      const eq = pair.indexOf('=');
      if (eq <= 0) continue;
      const norm = normalizeShapeKey(pair.slice(0, eq));
      const prof = pair.slice(eq + 1).trim();
      if (norm && prof) {
        out.set(norm, prof);
      }
    }
  }
  if (explicitMap) {
    for (const [k, v] of Object.entries(explicitMap)) {
      const norm = normalizeShapeKey(k);
      if (norm && v.trim()) {
        out.set(norm, v.trim());
      }
    }
  }
  return out;
}

export function deriveOciTemplateId(imageRef: string, vcpu: number, memMib: number): string {
  const normalized = imageRef.trim().replace(/^oci:\/\//i, '');
  const slug = normalized
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 24);
  const hash = crypto.createHash('sha256').update(normalized).digest('hex').slice(0, 8);
  return `oci-${slug || 'img'}-${hash}-${vcpu}c-${memMib}m`;
}

/** Build a POSIX USTAR 512-byte header for a single regular file entry. */
export function buildSingleFileTarHeader(fileName: string, fileSize: number, mode = 0o644): Buffer {
  const nameBytes = Buffer.from(fileName, 'utf8');
  if (nameBytes.length === 0 || nameBytes.length > 100) {
    throw new Error(`USTAR tar filename length ${nameBytes.length} out of bounds (1..100): ${fileName}`);
  }
  const header = Buffer.alloc(512, 0);
  nameBytes.copy(header, 0);
  header.write(`${mode.toString(8).padStart(7, '0')}\0`, 100, 8, 'ascii');
  header.write('0000000\0', 108, 8, 'ascii'); // uid
  header.write('0000000\0', 116, 8, 'ascii'); // gid
  header.write(`${fileSize.toString(8).padStart(11, '0')}\0`, 124, 12, 'ascii');
  const mtime = Math.floor(Date.now() / 1000);
  header.write(`${mtime.toString(8).padStart(11, '0')}\0`, 136, 12, 'ascii');
  // Checksum field filled with spaces during checksum calculation.
  header.fill(0x20, 148, 156);
  header[156] = 0x30; // '0' = regular file
  header.write('ustar\0', 257, 6, 'ascii');
  header.write('00', 263, 2, 'ascii');
  let sum = 0;
  for (let i = 0; i < 512; i += 1) {
    sum += header[i];
  }
  header.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');
  return header;
}

/** Extract the first regular file payload from an uncompressed POSIX/GNU/PAX tar buffer. */
export function extractSingleFileFromTar(tarBuf: Buffer): Buffer {
  let offset = 0;
  let paxSize: number | undefined;
  while (offset + 512 <= tarBuf.length) {
    const header = tarBuf.subarray(offset, offset + 512);
    let allZero = true;
    for (let i = 0; i < 512; i += 1) {
      if (header[i] !== 0) {
        allZero = false;
        break;
      }
    }
    if (allZero) break;

    const typeFlag = String.fromCharCode(header[156]);
    const sizeRaw = header.subarray(124, 136).toString('ascii').replace(/\0.*$/, '').trim();
    const headerSize = sizeRaw ? parseInt(sizeRaw, 8) : 0;
    const dataStart = offset + 512;
    const entrySize = Number.isFinite(headerSize) && headerSize >= 0 ? headerSize : 0;
    const paddedSize = Math.ceil(entrySize / 512) * 512;

    if (typeFlag === 'x' || typeFlag === 'g') {
      // Parse PAX extended header records (`<len> <key>=<value>\n`) for `size`.
      const paxText = tarBuf.subarray(dataStart, dataStart + entrySize).toString('utf8');
      for (const line of paxText.split('\n')) {
        const sp = line.indexOf(' ');
        if (sp <= 0) continue;
        const kv = line.slice(sp + 1);
        if (kv.startsWith('size=')) {
          const parsed = Number(kv.slice(5));
          if (Number.isFinite(parsed) && parsed >= 0) paxSize = parsed;
        }
      }
      offset = dataStart + paddedSize;
      continue;
    }
    if (typeFlag === 'L' || typeFlag === 'K') {
      offset = dataStart + paddedSize;
      continue;
    }
    if (typeFlag === '0' || typeFlag === '\0') {
      const finalSize = paxSize ?? entrySize;
      if (dataStart + finalSize > tarBuf.length) {
        throw new Error(`Truncated tar entry: expected ${finalSize} bytes, have ${tarBuf.length - dataStart}`);
      }
      return tarBuf.subarray(dataStart, dataStart + finalSize);
    }
    offset = dataStart + paddedSize;
  }
  throw new Error('No regular file entry found in downloaded tar archive');
}

function isTransientTransportError(err: unknown): boolean {
  const msg = String((err as any)?.message ?? err);
  if (msg.includes('exec_timed_out')) return false;
  return (
    msg.includes('HTTP 502') ||
    msg.includes('HTTP 503') ||
    msg.includes('HTTP 504') ||
    msg.includes('vsock') ||
    msg.includes('Broken pipe') ||
    msg.includes('Connection reset') ||
    msg.includes('ECONNRESET') ||
    msg.includes('socket hang up')
  );
}

function resolveCreateResources(
  createOpts: Record<string, any>,
  defaultVcpu: number,
  defaultMemMib: number,
): { vcpu: number; memMib: number } {
  const sizeClassRaw = String(createOpts?.sizeClass ?? createOpts?.size ?? '').trim().toLowerCase();
  const preset = SIZE_CLASS_SHAPES[sizeClassRaw];

  const rawVcpu =
    createOpts?.vcpus ??
    createOpts?.cpus ??
    createOpts?.cpu ??
    createOpts?.resources?.vcpus ??
    createOpts?.resources?.cpu ??
    preset?.vcpu ??
    defaultVcpu;

  let rawMemMib =
    createOpts?.memoryMiB ??
    createOpts?.memoryMib ??
    createOpts?.memoryMb ??
    createOpts?.memoryMB ??
    createOpts?.memory ??
    createOpts?.resources?.memoryMiB ??
    createOpts?.resources?.memoryMb;
  if (rawMemMib === undefined && createOpts?.resources?.memoryGB !== undefined) {
    rawMemMib = Number(createOpts.resources.memoryGB) * 1024;
  }
  if (rawMemMib === undefined) {
    rawMemMib = preset?.memMib ?? defaultMemMib;
  }

  const vcpu = Math.max(1, Math.round(Number(rawVcpu) || defaultVcpu));
  const memMib = Math.max(128, Math.round(Number(rawMemMib) || defaultMemMib));
  return { vcpu, memMib };
}

function extractRequestedImage(createOpts: Record<string, any>): string | undefined {
  const raw = createOpts?.image;
  if (typeof raw === 'string' && raw.trim()) return raw.trim();
  if (raw && typeof raw === 'object') {
    const candidate = raw.ref ?? raw.image ?? raw.name;
    if (typeof candidate === 'string' && candidate.trim()) return candidate.trim();
  }
  return undefined;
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
  readonly cpuBurstVcpus?: number;
  readonly waitSnapshotDurable: boolean;
  readonly ociMode: 'template' | 'direct';
  readonly snapshotMode: 'live_disk' | 'pause';
  private readonly shapeProfileMap: Map<string, string>;
  private discoveredProfilesPromise?: Promise<void>;
  private readonly ociTemplateInFlight = new Map<string, Promise<string>>();
  private readonly ociTemplateReadyCache = new Set<string>();
  private readonly ociTemplateBakeTriggered = new Set<string>();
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
    const rawBurstVcpus = Number(process.env.MABOX_CPU_BURST_VCPUS ?? '');
    this.cpuBurstVcpus =
      Number.isFinite(rawBurstVcpus) && rawBurstVcpus >= 1 ? Math.round(rawBurstVcpus) : undefined;
    this.waitSnapshotDurable =
      opts.waitSnapshotDurable ??
      (process.env.MABOX_WAIT_SNAPSHOT_DURABLE ?? '').toLowerCase() === 'true';

    const rawOciMode = (opts.ociMode ?? process.env.MABOX_OCI_MODE ?? 'template').trim().toLowerCase();
    this.ociMode = rawOciMode === 'direct' ? 'direct' : 'template';

    const rawSnapMode = (opts.snapshotMode ?? process.env.MABOX_SNAPSHOT_MODE ?? 'live_disk')
      .trim()
      .toLowerCase();
    this.snapshotMode = rawSnapMode === 'pause' ? 'pause' : 'live_disk';

    this.shapeProfileMap = parseProfileShapeMap(
      opts.profilesJson ?? process.env.MABOX_PROFILES_JSON,
      process.env.MABOX_PROFILE_MAP,
      opts.profileMap,
    );
    const defaultShapeKey = `${this.defaultVcpu}x${this.defaultMemMib}`;
    if (this.profile && !this.shapeProfileMap.has(defaultShapeKey)) {
      this.shapeProfileMap.set(defaultShapeKey, this.profile);
    }
    const daxProfile = (opts.daxProfile ?? process.env.MABOX_DAX_PROFILE ?? '').trim();
    if (daxProfile) {
      this.shapeProfileMap.set('8x16384', daxProfile);
    }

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

  /** Lazily discover golden-snapshot-backed shapes from live `/v1/profiles` once per client. */
  async resolveProfileForShape(vcpu: number, memMib: number): Promise<string | undefined> {
    const key = `${vcpu}x${memMib}`;
    const localHit = this.shapeProfileMap.get(key);
    if (localHit) return localHit;

    if (!this.discoveredProfilesPromise) {
      this.discoveredProfilesPromise = (async () => {
        try {
          const resp = await this.req<any>('GET', '/v1/profiles', undefined, 10_000);
          const list = Array.isArray(resp?.profiles) ? resp.profiles : [];
          // Prefer `default`, then `ci-runner`, then remaining golden profiles.
          const ordered = [...list].sort((a, b) => {
            const rank = (name: string) => (name === 'default' ? 0 : name === 'ci-runner' ? 1 : 2);
            return rank(String(a?.name ?? '')) - rank(String(b?.name ?? ''));
          });
          for (const prof of ordered) {
            if (!prof || typeof prof !== 'object' || !prof.golden_snapshot) continue;
            const name = typeof prof.name === 'string' ? prof.name.trim() : '';
            const pv = Number(prof.default_vcpu_count);
            const pm = Number(prof.default_memory_mib);
            if (!name || !Number.isFinite(pv) || !Number.isFinite(pm)) continue;
            const profRootfs = typeof prof.rootfs_ref === 'string' ? prof.rootfs_ref.trim() : '';
            if (profRootfs && profRootfs !== this.imageRef) continue;
            const pkey = `${pv}x${pm}`;
            if (!this.shapeProfileMap.has(pkey)) {
              this.shapeProfileMap.set(pkey, name);
            }
          }
        } catch {
          // Best-effort discovery; unconfigured clusters simply fall back to cold boot.
        }
      })();
    }
    await this.discoveredProfilesPromise;
    return this.shapeProfileMap.get(key);
  }

  /**
   * Non-blocking check for whether an OCI image already has a Ready Golden Snapshot
   * template on the cluster. Caches confirmed Ready IDs in-memory to skip redundant
   * `GET /v1/templates/{id}` RTTs on subsequent warm creates.
   */
  async checkOciTemplateReady(imageRef: string, vcpu: number, memMib: number): Promise<string | undefined> {
    const baseImage = imageRef.trim().replace(/^oci:\/\//i, '');
    const templateId = deriveOciTemplateId(baseImage, vcpu, memMib);
    if (this.ociTemplateReadyCache.has(templateId)) {
      return templateId;
    }
    const qs = `?tenant=${encodeURIComponent(this.tenant)}`;
    const getPath = `/v1/templates/${encodeURIComponent(templateId)}${qs}`;
    try {
      const current = await this.req<any>('GET', getPath, undefined, 10_000);
      if (current?.status === 'ready') {
        this.ociTemplateReadyCache.add(templateId);
        return templateId;
      }
    } catch (err: any) {
      if (err?.statusCode !== 404 && !String(err?.message ?? '').includes('HTTP 404')) {
        // Best-effort lookup; fall back cleanly to direct OCI boot on transient errors.
      }
    }
    return undefined;
  }

  /**
   * Fire-and-forget single-flight trigger to bake a Golden Snapshot template for an
   * OCI image in the background so subsequent creates restore in ~140 ms without
   * blocking the first cold sandbox boot.
   */
  triggerBackgroundOciTemplateBake(imageRef: string, vcpu: number, memMib: number): void {
    const baseImage = imageRef.trim().replace(/^oci:\/\//i, '');
    const templateId = deriveOciTemplateId(baseImage, vcpu, memMib);
    if (this.ociTemplateReadyCache.has(templateId) || this.ociTemplateBakeTriggered.has(templateId)) {
      return;
    }
    this.ociTemplateBakeTriggered.add(templateId);
    void this.req<any>(
      'POST',
      '/v1/templates',
      {
        tenant: this.tenant,
        template_id: templateId,
        spec: {
          base_image: baseImage,
          vcpu_count: vcpu,
          memory_mib: memMib,
          bake_snapshot: true,
          auto_prewarm: true,
        },
        build: true,
      },
      60_000,
    )
      .then((res) => {
        if (res?.status === 'ready') {
          this.ociTemplateReadyCache.add(templateId);
        }
      })
      .catch(() => {
        this.ociTemplateBakeTriggered.delete(templateId);
      });
  }

  /** Ensure an OCI image is materialized into a Ready template (with Golden Snapshot) on the cluster. */
  async ensureOciTemplateReady(imageRef: string, vcpu: number, memMib: number): Promise<string> {
    const baseImage = imageRef.trim().replace(/^oci:\/\//i, '');
    const templateId = deriveOciTemplateId(baseImage, vcpu, memMib);
    const existingPromise = this.ociTemplateInFlight.get(templateId);
    if (existingPromise) return existingPromise;

    const task = (async () => {
      const qs = `?tenant=${encodeURIComponent(this.tenant)}`;
      const getPath = `/v1/templates/${encodeURIComponent(templateId)}${qs}`;

      let current: any | undefined;
      try {
        current = await this.req<any>('GET', getPath, undefined, 20_000);
      } catch (err: any) {
        if (err?.statusCode !== 404 && !String(err?.message ?? '').includes('HTTP 404')) {
          throw err;
        }
      }

      if (current?.status === 'ready') {
        return templateId;
      }

      if (!current || current.status === 'failed') {
        current = await this.req<any>(
          'POST',
          '/v1/templates?wait_ms=30000',
          {
            tenant: this.tenant,
            template_id: templateId,
            spec: {
              base_image: baseImage,
              vcpu_count: vcpu,
              memory_mib: memMib,
              bake_snapshot: true,
              auto_prewarm: true,
            },
            build: true,
          },
          60_000,
        );
        if (current?.status === 'ready') {
          return templateId;
        }
      }

      const deadline = Date.now() + 300_000;
      while (Date.now() < deadline) {
        const remaining = deadline - Date.now();
        const waitMs = Math.min(10_000, Math.max(500, remaining));
        const st = await this.req<any>(
          'GET',
          `${getPath}&wait_ms=${waitMs}`,
          undefined,
          waitMs + 15_000,
        );
        if (st?.status === 'ready') {
          return templateId;
        }
        if (st?.status === 'failed') {
          const logsTail = Array.isArray(st?.build_logs) ? st.build_logs.slice(-6).join(' | ') : '';
          throw new Error(
            `OCI template ${templateId} (${baseImage}) build failed: ${st?.error ?? 'unknown'}${logsTail ? ` [${logsTail}]` : ''}`,
          );
        }
      }
      throw new Error(`Timed out waiting for OCI template ${templateId} (${baseImage}) to become ready`);
    })();

    this.ociTemplateInFlight.set(templateId, task);
    try {
      return await task;
    } finally {
      this.ociTemplateInFlight.delete(templateId);
    }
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

  /** Stream raw binary chunks (e.g. single-file USTAR tar) directly to an Edge endpoint. */
  edgeStreamUpload(
    method: string,
    reqPath: string,
    chunks: Buffer[],
    contentType = 'application/x-tar',
    timeoutMs = 300_000,
  ): Promise<any> {
    if (!this.edgeBaseUrl || !this.edgeAgent) {
      throw new Error('MABOX_EDGE_URL is not configured');
    }
    const targetBase = this.edgeBaseUrl;
    const targetAgent = this.edgeAgent;
    const totalLength = chunks.reduce((acc, c) => acc + c.length, 0);

    return new Promise((resolve, reject) => {
      const headers: Record<string, string | number> = {
        Accept: 'application/json',
        'Content-Type': contentType,
        'Content-Length': totalLength,
      };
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
          const respChunks: Buffer[] = [];
          res.on('data', (c) => respChunks.push(c));
          res.on('end', () => {
            const raw = Buffer.concat(respChunks).toString('utf8');
            const code = res.statusCode ?? 0;
            if (code >= 200 && code < 300) {
              try {
                resolve(raw.trim() ? JSON.parse(raw) : {});
              } catch {
                resolve({ raw });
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
      for (const chunk of chunks) {
        if (chunk.length > 0) request.write(chunk);
      }
      request.end();
    });
  }

  /**
   * Downloads a single byte range `[start, endInclusive]` directly into `target`
   * at offset `start` with zero intermediate concatenation.
   */
  private edgeDownloadRangeInto(
    reqPath: string,
    target: Buffer,
    start: number,
    endInclusive: number,
    timeoutMs: number,
  ): Promise<void> {
    if (!this.edgeBaseUrl || !this.edgeAgent) {
      return Promise.reject(new Error('MABOX_EDGE_URL is not configured'));
    }
    const targetBase = this.edgeBaseUrl;
    const targetAgent = this.edgeAgent;
    const expectedLen = endInclusive - start + 1;

    return new Promise((resolve, reject) => {
      const headers: Record<string, string | number> = {
        Accept: 'application/octet-stream, */*',
        Range: `bytes=${start}-${endInclusive}`,
      };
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
          method: 'GET',
          headers,
          agent: targetAgent,
          timeout: timeoutMs,
        },
        (res) => {
          const code = res.statusCode ?? 0;
          if (code !== 206) {
            const errChunks: Buffer[] = [];
            res.on('data', (c: Buffer) => errChunks.push(c));
            res.on('end', () => {
              const err = new Error(
                `HTTP ${code} Range GET ${reqPath} (${start}-${endInclusive}): ${Buffer.concat(errChunks).toString('utf8').slice(0, 300)}`,
              ) as Error & { statusCode?: number };
              err.statusCode = code;
              reject(err);
            });
            return;
          }
          let copied = 0;
          res.on('data', (c: Buffer) => {
            if (copied + c.length > expectedLen) {
              request.destroy(
                new Error(
                  `Range GET ${reqPath} (${start}-${endInclusive}) overflowed expected ${expectedLen} bytes`,
                ),
              );
              return;
            }
            c.copy(target, start + copied);
            copied += c.length;
          });
          res.on('end', () => {
            if (copied !== expectedLen) {
              reject(
                new Error(
                  `Range GET ${reqPath} (${start}-${endInclusive}) truncated: got ${copied}/${expectedLen} bytes`,
                ),
              );
              return;
            }
            resolve();
          });
          res.on('error', reject);
        },
      );
      request.on('timeout', () => {
        request.destroy(
          new Error(`Timeout after ${timeoutMs}ms on Range GET ${reqPath} (${start}-${endInclusive})`),
        );
      });
      request.on('error', reject);
      request.end();
    });
  }

  /**
   * Zero-HEAD striped raw binary file download using RFC 9110 `Range` requests:
   * - Files <= 4 MiB (or older Edge binaries ignoring `Range`) complete in 1 RTT.
   * - Files > 4 MiB learn `totalSize` from the initial `206 Content-Range` header
   *   and immediately fan out up to 4 parallel `Range` streams directly into a
   *   single preallocated `Buffer`.
   */
  edgeDownloadRawFileStriped(reqPath: string, timeoutMs = 300_000): Promise<Buffer> {
    if (!this.edgeBaseUrl || !this.edgeAgent) {
      return Promise.reject(new Error('MABOX_EDGE_URL is not configured'));
    }
    const INITIAL_SLICE_BYTES = 4 * 1024 * 1024;
    const MAX_PARALLEL_REMAINDER = 4;
    const MIN_SLICE_BYTES = 2 * 1024 * 1024;
    const targetBase = this.edgeBaseUrl;
    const targetAgent = this.edgeAgent;

    return new Promise((resolve, reject) => {
      const headers: Record<string, string | number> = {
        Accept: 'application/octet-stream, */*',
        Range: `bytes=0-${INITIAL_SLICE_BYTES - 1}`,
      };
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
          method: 'GET',
          headers,
          agent: targetAgent,
          timeout: timeoutMs,
        },
        (res) => {
          const code = res.statusCode ?? 0;
          const contentRange = String(res.headers['content-range'] ?? '');

          // RFC 9110: empty (0-byte) files reply 416 with `Content-Range: bytes */0`.
          if (code === 416 && /^bytes\s+\*\/0$/i.test(contentRange.trim())) {
            res.resume();
            res.on('end', () => resolve(Buffer.alloc(0)));
            res.on('error', reject);
            return;
          }

          if (code === 206) {
            const m = /^bytes\s+0-(\d+)\/(\d+)$/i.exec(contentRange.trim());
            if (m) {
              const firstEnd = Number(m[1]);
              const totalSize = Number(m[2]);
              const firstLen = firstEnd + 1;
              if (
                Number.isSafeInteger(totalSize) &&
                totalSize > 0 &&
                totalSize <= EDGE_ARCHIVE_MAX_BYTES &&
                firstLen > 0 &&
                firstLen <= totalSize
              ) {
                const out = Buffer.allocUnsafe(totalSize);
                let firstCopied = 0;

                const remainderPromises: Promise<void>[] = [];
                if (firstLen < totalSize) {
                  const remaining = totalSize - firstLen;
                  const stripeCount = Math.min(
                    MAX_PARALLEL_REMAINDER,
                    Math.max(1, Math.ceil(remaining / MIN_SLICE_BYTES)),
                  );
                  const baseSlice = Math.floor(remaining / stripeCount);
                  let cursor = firstLen;
                  for (let i = 0; i < stripeCount; i += 1) {
                    const endInclusive =
                      i === stripeCount - 1 ? totalSize - 1 : cursor + baseSlice - 1;
                    remainderPromises.push(
                      this.edgeDownloadRangeInto(reqPath, out, cursor, endInclusive, timeoutMs),
                    );
                    cursor = endInclusive + 1;
                  }
                }

                const firstDone = new Promise<void>((resFirst, rejFirst) => {
                  res.on('data', (c: Buffer) => {
                    if (firstCopied + c.length > firstLen) {
                      request.destroy(
                        new Error(
                          `Initial Range GET ${reqPath} overflowed expected ${firstLen} bytes`,
                        ),
                      );
                      return;
                    }
                    c.copy(out, firstCopied);
                    firstCopied += c.length;
                  });
                  res.on('end', () => {
                    if (firstCopied !== firstLen) {
                      rejFirst(
                        new Error(
                          `Initial Range GET ${reqPath} truncated: got ${firstCopied}/${firstLen} bytes`,
                        ),
                      );
                      return;
                    }
                    resFirst();
                  });
                  res.on('error', rejFirst);
                });

                Promise.all([firstDone, ...remainderPromises])
                  .then(() => resolve(out))
                  .catch(reject);
                return;
              }
            }
          }

          // 200 OK (full file or legacy proxy) or error path.
          const clHeader = res.headers['content-length'];
          const expectedLen =
            code >= 200 && code < 300 && typeof clHeader === 'string' && /^\d+$/.test(clHeader)
              ? Number(clHeader)
              : -1;
          let prealloc: Buffer | undefined =
            expectedLen > 0 && expectedLen <= EDGE_ARCHIVE_MAX_BYTES
              ? Buffer.allocUnsafe(expectedLen)
              : undefined;
          let preallocOffset = 0;
          const respChunks: Buffer[] = [];
          res.on('data', (c: Buffer) => {
            if (prealloc) {
              if (preallocOffset + c.length <= prealloc.length) {
                c.copy(prealloc, preallocOffset);
                preallocOffset += c.length;
                return;
              }
              if (preallocOffset > 0) {
                respChunks.push(prealloc.subarray(0, preallocOffset));
              }
              prealloc = undefined;
            }
            respChunks.push(c);
          });
          res.on('end', () => {
            const buf =
              prealloc && preallocOffset === prealloc.length
                ? prealloc
                : prealloc && preallocOffset > 0
                  ? prealloc.subarray(0, preallocOffset)
                  : Buffer.concat(respChunks);
            if (code >= 200 && code < 300) {
              resolve(buf);
            } else {
              const err = new Error(
                `HTTP ${code} GET ${reqPath}: ${buf.toString('utf8').slice(0, 500)}`,
              ) as Error & { statusCode?: number };
              err.statusCode = code;
              reject(err);
            }
          });
          res.on('error', reject);
        },
      );
      request.on('timeout', () => {
        request.destroy(new Error(`Timeout after ${timeoutMs}ms on GET ${reqPath}`));
      });
      request.on('error', reject);
      request.end();
    });
  }

  /** Download raw binary response body (e.g. streaming tar archive) from an Edge endpoint. */
  edgeDownloadBytes(reqPath: string, timeoutMs = 300_000): Promise<Buffer> {
    if (!this.edgeBaseUrl || !this.edgeAgent) {
      throw new Error('MABOX_EDGE_URL is not configured');
    }
    const targetBase = this.edgeBaseUrl;
    const targetAgent = this.edgeAgent;

    return new Promise((resolve, reject) => {
      const headers: Record<string, string | number> = {
        Accept: 'application/x-tar, application/octet-stream, */*',
      };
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
          method: 'GET',
          headers,
          agent: targetAgent,
          timeout: timeoutMs,
        },
        (res) => {
          const code = res.statusCode ?? 0;
          const clHeader = res.headers['content-length'];
          const expectedLen =
            code >= 200 && code < 300 && typeof clHeader === 'string' && /^\d+$/.test(clHeader)
              ? Number(clHeader)
              : -1;
          let prealloc: Buffer | undefined =
            expectedLen > 0 && expectedLen <= EDGE_ARCHIVE_MAX_BYTES
              ? Buffer.allocUnsafe(expectedLen)
              : undefined;
          let preallocOffset = 0;
          const respChunks: Buffer[] = [];
          res.on('data', (c: Buffer) => {
            if (prealloc) {
              if (preallocOffset + c.length <= prealloc.length) {
                c.copy(prealloc, preallocOffset);
                preallocOffset += c.length;
                return;
              }
              if (preallocOffset > 0) {
                respChunks.push(prealloc.subarray(0, preallocOffset));
              }
              prealloc = undefined;
            }
            respChunks.push(c);
          });
          res.on('end', () => {
            const buf =
              prealloc && preallocOffset === prealloc.length
                ? prealloc
                : prealloc && preallocOffset > 0
                  ? prealloc.subarray(0, preallocOffset)
                  : Buffer.concat(respChunks);
            if (code >= 200 && code < 300) {
              resolve(buf);
            } else {
              const err = new Error(
                `HTTP ${code} GET ${reqPath}: ${buf.toString('utf8').slice(0, 500)}`,
              ) as Error & { statusCode?: number };
              err.statusCode = code;
              reject(err);
            }
          });
        },
      );
      request.on('timeout', () => {
        request.destroy(new Error(`Timeout after ${timeoutMs}ms on GET ${reqPath}`));
      });
      request.on('error', reject);
      request.end();
    });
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
    const reqPath = `/v1/sandboxes/${encodeURIComponent(sbId)}/checkpoints/${encodeURIComponent(ckptId)}${qs}`;
    while (Date.now() < deadline) {
      try {
        const rec = await this.req<any>('GET', reqPath);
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
  let cachedWorkdir: string | undefined;
  let workdirPromise: Promise<string> | undefined;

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

    const startMs = Date.now();
    const timeoutMs = opts?.timeout ?? 300_000;
    const deadline = startMs + timeoutMs;

    // Fast path: zero-DB Edge Data Plane (`/_mabox/agent/{sandbox}/exec`)
    if (client.hasEdgeDataPlane) {
      while (Date.now() < deadline) {
        const reqId = execSeq++;
        try {
          const payload: Record<string, any> = {
            program: '/bin/sh',
            args: ['-c', fullCommand],
            timeout_ms: timeoutMs,
            request_id: reqId,
          };
          if (opts?.cwd) payload.cwd = opts.cwd;
          if (opts?.env && Object.keys(opts.env).length > 0) payload.env = opts.env;
          const r = await client.edgeReq<any>(
            'POST',
            `/_mabox/agent/${encodeURIComponent(sbId)}/exec`,
            payload,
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
          if (isTransientTransportError(err) && Date.now() - startMs < 20_000) {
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
      const execBody: Record<string, any> = {
        tenant: client.tenant,
        sandbox: sbId,
        expected_revision: rec.revision,
        idempotency_key: `exec-${sbId}-${reqId}-${attempt}-${Date.now()}`,
        request_id: reqId,
        program: '/bin/sh',
        args: ['-c', fullCommand],
        timeout_ms: timeoutMs,
      };
      if (opts?.cwd) execBody.cwd = opts.cwd;
      if (opts?.env && Object.keys(opts.env).length > 0) execBody.env = opts.env;
      const op = await client.req<{ operation_id: string }>('POST', '/v1/exec', execBody);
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

  /** Resolve relative paths against the sandbox's default `pwd` (cached once per handle). */
  const resolveAbsPath = async (rawPath: string): Promise<string> => {
    const trimmed = String(rawPath ?? '');
    if (!trimmed) {
      throw new Error('Filesystem path must not be empty');
    }
    if (trimmed.startsWith('/')) {
      return path.posix.normalize(trimmed);
    }
    if (!cachedWorkdir) {
      if (!workdirPromise) {
        workdirPromise = runCommand('pwd', { timeout: 15_000 })
          .then((res) => {
            const first = (res.stdout ?? '').trim().split('\n')[0]?.trim() ?? '';
            cachedWorkdir = first.startsWith('/') ? first : '/root';
            return cachedWorkdir;
          })
          .catch(() => {
            cachedWorkdir = '/root';
            return '/root';
          });
      }
      await workdirPromise;
    }
    return path.posix.resolve(cachedWorkdir || '/root', trimmed);
  };

  const withTransientEdgeRetry = async <T>(fn: () => Promise<T>): Promise<T> => {
    const startMs = Date.now();
    while (true) {
      try {
        return await fn();
      } catch (err: any) {
        if (isTransientTransportError(err) && Date.now() - startMs < 20_000) {
          await new Promise((r) => setTimeout(r, 40));
          continue;
        }
        throw err;
      }
    }
  };

  const writeBufferViaShell = async (absPath: string, buf: Buffer): Promise<void> => {
    const parentDir = path.posix.dirname(absPath);
    if (buf.length === 0) {
      const res = await runCommand(
        `mkdir -p ${JSON.stringify(parentDir)} && : > ${JSON.stringify(absPath)}`,
      );
      if (res.exitCode !== 0) throw new Error(`writeFile ${absPath} failed: ${res.stderr}`);
      return;
    }
    for (let offset = 0; offset < buf.length; offset += SHELL_CHUNK_RAW_BYTES) {
      const slice = buf.subarray(offset, Math.min(buf.length, offset + SHELL_CHUNK_RAW_BYTES));
      const b64 = slice.toString('base64');
      const redir = offset === 0 ? '>' : '>>';
      const prefix = offset === 0 ? `mkdir -p ${JSON.stringify(parentDir)} && ` : '';
      const res = await runCommand(
        `${prefix}printf '%s' '${b64}' | base64 -d ${redir} ${JSON.stringify(absPath)}`,
      );
      if (res.exitCode !== 0) throw new Error(`writeFile ${absPath} failed: ${res.stderr}`);
    }
  };

  const readFileBuffer = async (absPath: string): Promise<Buffer> => {
    if (client.hasEdgeDataPlane) {
      // Fast path: raw unframed binary passthrough (`GET /fs/raw` with RFC 9110 Range striping).
      try {
        return await withTransientEdgeRetry(() =>
          client.edgeDownloadRawFileStriped(
            `/_mabox/agent/${encodeURIComponent(sbId)}/fs/raw?path=${encodeURIComponent(absPath)}`,
            300_000,
          ),
        );
      } catch (err: any) {
        const code = err?.statusCode;
        if (code !== 404 && code !== 405 && code !== 501) {
          throw err;
        }
      }

      // Compatibility fallback for older Edge binaries lacking `/fs/raw`: binary `/archive`.
      try {
        const tarBuf = await withTransientEdgeRetry(() =>
          client.edgeDownloadBytes(
            `/_mabox/agent/${encodeURIComponent(sbId)}/archive?path=${encodeURIComponent(absPath)}`,
            300_000,
          ),
        );
        return extractSingleFileFromTar(tarBuf);
      } catch {
        // Fall through to offset-paginated ReadFile loop if archive route is unavailable
        // or the file exceeds the 256 MiB archive cap.
      }

      const chunks: Buffer[] = [];
      let offset = 0;
      while (true) {
        const page = await withTransientEdgeRetry(() =>
          client.edgeReq<any>('POST', `/_mabox/agent/${encodeURIComponent(sbId)}/fs/read`, {
            path: absPath,
            offset,
            max_bytes: EDGE_READ_PAGE_BYTES,
          }),
        );
        const pageBuf =
          typeof page?.data_base64 === 'string'
            ? Buffer.from(page.data_base64, 'base64')
            : Array.isArray(page?.data)
              ? Buffer.from(page.data)
              : Buffer.from(String(page?.text ?? ''), 'utf8');
        if (pageBuf.length > 0) {
          chunks.push(pageBuf);
          offset += pageBuf.length;
        }
        if (!page?.truncated || pageBuf.length === 0) break;
      }
      return Buffer.concat(chunks);
    }

    const res = await runCommand(`base64 ${JSON.stringify(absPath)} | tr -d '\\n'`);
    if (res.exitCode !== 0) throw new Error(`readFile ${absPath} failed: ${res.stderr}`);
    return Buffer.from(res.stdout.trim(), 'base64');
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
    async writeFile(filePath: string, content: string | Uint8Array | Buffer): Promise<void> {
      const absPath = await resolveAbsPath(filePath);
      const buf = Buffer.isBuffer(content)
        ? content
        : content instanceof Uint8Array
          ? Buffer.from(content.buffer, content.byteOffset, content.byteLength)
          : Buffer.from(String(content), 'utf8');

      if (client.hasEdgeDataPlane) {
        if (buf.length <= EDGE_ARCHIVE_MAX_BYTES) {
          try {
            await withTransientEdgeRetry(() =>
              client.edgeStreamUpload(
                'PUT',
                `/_mabox/agent/${encodeURIComponent(sbId)}/fs/raw?path=${encodeURIComponent(absPath)}&create_parents=true`,
                [buf],
                'application/octet-stream',
                300_000,
              ),
            );
            return;
          } catch (err: any) {
            const code = err?.statusCode;
            if (code !== 404 && code !== 405 && code !== 501) {
              throw err;
            }
          }
        }

        if (buf.length <= EDGE_INLINE_WRITE_MAX_BYTES) {
          await withTransientEdgeRetry(() =>
            client.edgeReq('POST', `/_mabox/agent/${encodeURIComponent(sbId)}/fs/write`, {
              path: absPath,
              data_base64: buf.toString('base64'),
              create_parents: true,
            }),
          );
          return;
        }

        const parentDir = path.posix.dirname(absPath);
        const fileName = path.posix.basename(absPath);
        const fileNameBytes = Buffer.byteLength(fileName, 'utf8');
        if (buf.length <= EDGE_ARCHIVE_MAX_BYTES && fileNameBytes >= 1 && fileNameBytes <= 100) {
          const header = buildSingleFileTarHeader(fileName, buf.length, 0o644);
          const rem = buf.length % 512;
          const pad = rem === 0 ? Buffer.alloc(0) : Buffer.alloc(512 - rem, 0);
          const trailer = Buffer.alloc(1024, 0);
          try {
            await withTransientEdgeRetry(() =>
              client.edgeStreamUpload(
                'PUT',
                `/_mabox/agent/${encodeURIComponent(sbId)}/archive?path=${encodeURIComponent(parentDir)}&create_parents=true`,
                [header, buf, pad, trailer],
                'application/x-tar',
                300_000,
              ),
            );
            return;
          } catch (err: any) {
            // Gracefully fall back if hitting an older Edge binary capped at 4 MiB on /archive.
            if (err?.statusCode !== 413 && !String(err?.message ?? '').includes('HTTP 413')) {
              throw err;
            }
          }
        }
      }
      await writeBufferViaShell(absPath, buf);
    },

    async readFile(
      filePath: string,
      opts?: { encoding?: 'utf8' | 'utf-8' | 'binary' | null; binary?: boolean },
    ): Promise<any> {
      const absPath = await resolveAbsPath(filePath);
      const buf = await readFileBuffer(absPath);
      if (opts?.binary === true || opts?.encoding === 'binary' || opts?.encoding === null) {
        return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
      }
      return buf.toString('utf8');
    },

    async readFileBytes(filePath: string): Promise<Uint8Array> {
      const absPath = await resolveAbsPath(filePath);
      const buf = await readFileBuffer(absPath);
      return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    },

    async mkdir(dirPath: string): Promise<void> {
      const absPath = await resolveAbsPath(dirPath);
      const res = await runCommand(`mkdir -p ${JSON.stringify(absPath)}`);
      if (res.exitCode !== 0) throw new Error(`mkdir ${absPath} failed: ${res.stderr}`);
    },

    async exists(targetPath: string): Promise<boolean> {
      const absPath = await resolveAbsPath(targetPath);
      if (client.hasEdgeDataPlane) {
        const res = await withTransientEdgeRetry(() =>
          client.edgeReq<any>('POST', `/_mabox/agent/${encodeURIComponent(sbId)}/fs/stat`, {
            path: absPath,
          }),
        );
        return Boolean(res.exists);
      }
      const res = await runCommand(`[ -e ${JSON.stringify(absPath)} ] && echo 1 || echo 0`);
      return res.stdout.trim() === '1';
    },

    async remove(targetPath: string): Promise<void> {
      const absPath = await resolveAbsPath(targetPath);
      if (client.hasEdgeDataPlane) {
        try {
          await withTransientEdgeRetry(() =>
            client.edgeReq('POST', `/_mabox/agent/${encodeURIComponent(sbId)}/fs/remove`, {
              path: absPath,
              recursive: true,
            }),
          );
          return;
        } catch (err: any) {
          const code = err?.statusCode;
          if (code !== 404 && code !== 405 && code !== 501) {
            throw err;
          }
        }
      }
      const res = await runCommand(`rm -rf ${JSON.stringify(absPath)}`);
      if (res.exitCode !== 0) throw new Error(`remove ${absPath} failed: ${res.stderr}`);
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
    pause: pauseAndWait,
    resume: resumeAndWait,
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
      lifetime: {
        defaultMs: DEFAULT_HARD_TTL_MS,
        maxMs: MAX_LIFETIME_MS,
        extendable: true,
      },
      async getById(sbId: string) {
        const rec = await client.getSandbox(sbId);
        if (!rec) return null;
        const obs = String(rec.observed ?? '').toLowerCase();
        if (obs === 'stopped' || obs === 'destroyed' || obs === 'failed') {
          return null;
        }
        return makeSandboxHandle(client, sbId, rec.assigned_node ?? undefined);
      },
      async create(createOpts: Record<string, any> = {}) {
        const sbId = `csdk-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
        const { vcpu, memMib } = resolveCreateResources(
          createOpts,
          client.defaultVcpu,
          client.defaultMemMib,
        );
        const nodeId = createOpts?.nodeId ?? client.pickNodeId();
        const nowMs = Date.now();
        const requestedTimeout = Number(createOpts?.timeout);
        const hardTtlMs =
          Number.isFinite(requestedTimeout) && requestedTimeout > 0
            ? Math.max(5_000, Math.round(requestedTimeout))
            : DEFAULT_HARD_TTL_MS;
        const leaseTtlMs = hardTtlMs;
        const renewalWindowMs = Math.min(30_000, Math.max(1_000, Math.floor(hardTtlMs / 10)));

        if (createOpts?.snapshotId) {
          const { sourceSandbox, checkpointId } = decodeSnapshotId(String(createOpts.snapshotId));
          const forkBody: Record<string, any> = {
            op: 'fork',
            source_tenant: client.tenant,
            source_sandbox: sourceSandbox,
            child_tenant: client.tenant,
            child_sandbox: sbId,
            idempotency_key: `fork-${sbId}-${nowMs}`,
            now_unix_ms: nowMs,
          };
          if (checkpointId) {
            forkBody.checkpoint_id = checkpointId;
            if (client.snapshotMode !== 'pause') {
              forkBody.restore_mode = 'disk';
            }
          }
          const fk = await client.req<any>('POST', '/v1/command', forkBody);
          const assignNodeId = createOpts?.nodeId ?? (checkpointId ? 'auto' : nodeId);
          let assignedOpId: string | undefined;
          if (assignNodeId) {
            const assigned = await client.req<any>('POST', '/v1/command', {
              op: 'assign',
              tenant: client.tenant,
              sandbox: sbId,
              node_id: assignNodeId,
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
          return makeSandboxHandle(client, sbId, assignNodeId === 'auto' ? undefined : assignNodeId);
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
          const volSizeMib = Number(
            entry?.volume?.sizeMib ?? entry?.volume?.native?.size_mib ?? entry?.sizeMib ?? 2048,
          );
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
              size_mib: Number.isFinite(volSizeMib) && volSizeMib > 0 ? Math.round(volSizeMib) : 2048,
            },
          };
        });

        const requestedImage = extractRequestedImage(createOpts);
        const requestedTemplateRaw = createOpts?.templateId ?? createOpts?.template;
        let resolvedTemplate =
          typeof requestedTemplateRaw === 'string' && requestedTemplateRaw.trim()
            ? requestedTemplateRaw.trim()
            : undefined;
        let effectiveImageRef = client.imageRef;
        let useAutoPlacement = volumeMounts.length > 0 && !createOpts?.nodeId;
        let triggerAsyncOciBake = false;

        if (requestedImage && !resolvedTemplate) {
          if (client.ociMode === 'direct') {
            effectiveImageRef = requestedImage.startsWith('oci://')
              ? requestedImage
              : `oci://${requestedImage}`;
          } else {
            const readyTpl = await client.checkOciTemplateReady(requestedImage, vcpu, memMib);
            if (readyTpl) {
              resolvedTemplate = readyTpl;
              effectiveImageRef = '';
              if (!createOpts?.nodeId) useAutoPlacement = true;
            } else {
              // Cold OCI miss: boot immediately via direct `oci://` (avoiding synchronous
              // Golden Snapshot bake latency) and kick off single-flight background Golden
              // Snapshot baking once the direct sandbox is running (reusing the cached ext4).
              effectiveImageRef = requestedImage.startsWith('oci://')
                ? requestedImage
                : `oci://${requestedImage}`;
              triggerAsyncOciBake = true;
            }
          }
        } else if (resolvedTemplate) {
          effectiveImageRef = '';
          if (!createOpts?.nodeId) useAutoPlacement = true;
        }

        const createPayload: Record<string, any> = {
          op: 'create',
          tenant: client.tenant,
          sandbox: sbId,
          spec: {
            image_ref: effectiveImageRef,
            vcpu_count: vcpu,
            memory_mib: memMib,
            hard_ttl_ms: hardTtlMs,
            lease_ttl_ms: leaseTtlMs,
            renewal_window_ms: renewalWindowMs,
          },
          policy: {
            autopause: { enabled: false, idle_ttl_ms: Math.max(600_000, hardTtlMs), grace_period_ms: 30_000 },
            network: { default_ingress: 'Deny', default_egress: 'Allow', mode: 'tap', rules: [] },
            vaults: [],
            mounts: volumeMounts,
            ...(client.cpuBurstVcpus && client.cpuBurstVcpus > vcpu
              ? { cpu_burst_vcpus: client.cpuBurstVcpus }
              : {}),
          },
          idempotency_key: `create-${sbId}-${nowMs}`,
          now_unix_ms: nowMs,
        };

        if (resolvedTemplate) {
          createPayload.template = resolvedTemplate;
        } else if (volumeMounts.length === 0 && !requestedImage) {
          // Match multi-shape Golden Snapshot profile (e.g. 2C/2G `default`, 8C/16G `ci-runner`).
          const matchedProfile = await client.resolveProfileForShape(vcpu, memMib);
          if (matchedProfile) {
            createPayload.profile = matchedProfile;
          }
        }

        const created = await client.req<any>('POST', '/v1/command', createPayload);

        let assignedOpId: string | undefined;
        // Use `"auto"` when volumes or templates are attached without an explicit caller nodeId
        // so control-plane affinity lands on the volume owner or warm template builder node.
        const assignNodeId = useAutoPlacement ? 'auto' : nodeId;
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
        if (triggerAsyncOciBake && requestedImage) {
          client.triggerBackgroundOciTemplateBake(requestedImage, vcpu, memMib);
        }
        return makeSandboxHandle(client, sbId, assignNodeId === 'auto' ? undefined : assignNodeId);
      },
      async destroy(sbId: string) {
        await makeSandboxHandle(client, sbId).destroy();
      },
    },
    volume: {
      async create(volOpts: {
        name: string;
        sizeBytes?: number;
        sizeGiB?: number;
        sizeMib?: number;
        driver?: string;
      }) {
        const sizeMib =
          volOpts?.sizeMib ??
          (volOpts?.sizeBytes
            ? Math.max(64, Math.ceil(volOpts.sizeBytes / (1024 * 1024)))
            : volOpts?.sizeGiB
              ? Math.round(volOpts.sizeGiB * 1024)
              : 2048);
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
          sizeMib: rec?.size_mib,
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
          sizeMib: rec.size_mib,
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
      capabilities: {
        scope: 'rootfs' as const,
        memory: client.snapshotMode === 'pause',
        destroysSource: client.snapshotMode === 'pause',
        source: (client.snapshotMode === 'pause' ? 'stopped' : 'kept') as 'kept' | 'stopped',
        fork: true,
        readiness: 'immediate' as const,
      },
      async list(listOpts?: { instanceId?: string }) {
        if (!listOpts?.instanceId) return [];
        const res = await client.req<any>(
          'GET',
          `/v1/sandboxes/${encodeURIComponent(listOpts.instanceId)}/checkpoints?tenant=${encodeURIComponent(client.tenant)}`,
        );
        const rows = Array.isArray(res?.checkpoints) ? res.checkpoints : [];
        return rows.map((row: any) => ({
          id: encodeSnapshotId(listOpts.instanceId!, String(row.checkpoint_id ?? row.id ?? '')),
          checkpointId: row.checkpoint_id ?? row.id,
          sourceSandboxId: listOpts.instanceId,
        }));
      },
      async create(
        sbId: string,
        snapOpts?: { name?: string; scope?: string; metadata?: Record<string, string> },
      ) {
        const handle = makeSandboxHandle(client, sbId);
        if (client.snapshotMode === 'pause') {
          const ckptId = await handle.getInstance().pauseAndWait();
          if (client.waitSnapshotDurable) {
            await client.waitCheckpointDurable(sbId, ckptId, 180_000);
          }
          return { id: encodeSnapshotId(sbId, ckptId), checkpointId: ckptId, sourceSandboxId: sbId };
        }

        // Flush guest ext4 dirty page cache to virtio-blk before zero-freeze LiveDiskSnapshot.
        const syncRes = await handle.runCommand('sync', { timeout: 30_000 });
        if (syncRes.exitCode !== 0) {
          throw new Error(`guest sync before live disk snapshot failed: ${syncRes.stderr}`);
        }
        const ckptId = `snap-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
        const op = await client.req<any>(
          'POST',
          `/v1/sandboxes/${encodeURIComponent(sbId)}/live-disk-snapshots`,
          {
            tenant: client.tenant,
            checkpoint_id: ckptId,
            idempotency_key: `lds-${sbId}-${ckptId}`,
            metadata: snapOpts?.metadata ?? (snapOpts?.name ? { name: snapOpts.name } : {}),
          },
        );
        if (op?.operation_id) {
          await client.waitOperation(op.operation_id, 180_000);
        }
        if (client.waitSnapshotDurable) {
          await client.waitCheckpointDurable(sbId, ckptId, 180_000);
        }
        return {
          id: encodeSnapshotId(sbId, ckptId),
          checkpointId: ckptId,
          sourceSandboxId: sbId,
        };
      },
      async delete(snapshotId: string) {
        const { sourceSandbox, checkpointId } = decodeSnapshotId(snapshotId);
        if (!checkpointId) return;
        try {
          await client.req<any>(
            'DELETE',
            `/v1/sandboxes/${encodeURIComponent(sourceSandbox)}/checkpoints/${encodeURIComponent(checkpointId)}?tenant=${encodeURIComponent(client.tenant)}&wait_ms=10000`,
            undefined,
            30_000,
          );
        } catch (err: any) {
          if (err?.statusCode !== 404 && !String(err?.message ?? '').includes('HTTP 404')) {
            throw err;
          }
        }
      },
    },
  };
}
