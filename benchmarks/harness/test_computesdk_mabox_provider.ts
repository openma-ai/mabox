/**
 * Self-contained smoke & unit test suite for `computesdk_mabox_provider.ts`.
 *
 * Run with:
 *   node --experimental-strip-types benchmarks/harness/test_computesdk_mabox_provider.ts
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import path from 'node:path';

import {
  buildSingleFileTarHeader,
  decodeSnapshotId,
  deriveOciTemplateId,
  encodeSnapshotId,
  extractSingleFileFromTar,
  mabox,
  normalizeShapeKey,
  parseProfileShapeMap,
} from './computesdk_mabox_provider.ts';

interface RecordedRequest {
  method: string;
  url: string;
  body?: any;
}

function buildSingleFileTarBuffer(fileName: string, content: Buffer): Buffer {
  const header = buildSingleFileTarHeader(fileName, content.length, 0o644);
  const rem = content.length % 512;
  const pad = rem === 0 ? Buffer.alloc(0) : Buffer.alloc(512 - rem, 0);
  const trailer = Buffer.alloc(1024, 0);
  return Buffer.concat([header, content, pad, trailer]);
}

function testPureHelpers(): void {
  // Snapshot ID encoding/decoding
  const encoded = encodeSnapshotId('sb-123', 'snap-456');
  assert.equal(encoded, 'sb-123::snap-456');
  assert.notEqual(encoded, 'sb-123');
  assert.deepEqual(decodeSnapshotId(encoded), {
    sourceSandbox: 'sb-123',
    checkpointId: 'snap-456',
  });
  assert.deepEqual(decodeSnapshotId('legacy-sb'), { sourceSandbox: 'legacy-sb' });

  // Shape key normalization & multi-shape profile map parsing
  assert.equal(normalizeShapeKey('8x16384'), '8x16384');
  assert.equal(normalizeShapeKey('8C/16G'), '8x16384');
  assert.equal(normalizeShapeKey('2c/2048m'), '2x2048');
  assert.equal(normalizeShapeKey('invalid'), undefined);

  const fromArray = parseProfileShapeMap(
    JSON.stringify([
      {
        name: 'default',
        default_vcpu_count: 2,
        default_memory_mib: 2048,
        golden_snapshot: { snapshot_blob_digest: 'sha256:aaa' },
      },
      {
        name: 'ci-runner',
        default_vcpu_count: 8,
        default_memory_mib: 16384,
        golden_snapshot: { snapshot_blob_digest: 'sha256:bbb' },
      },
    ]),
  );
  assert.equal(fromArray.get('2x2048'), 'default');
  assert.equal(fromArray.get('8x16384'), 'ci-runner');

  const fromMapAndShorthand = parseProfileShapeMap(
    JSON.stringify({ '2C/2G': 'default' }),
    '8C/16G=ci-runner,4x8192=mid-golden',
  );
  assert.equal(fromMapAndShorthand.get('2x2048'), 'default');
  assert.equal(fromMapAndShorthand.get('8x16384'), 'ci-runner');
  assert.equal(fromMapAndShorthand.get('4x8192'), 'mid-golden');

  // OCI template ID derivation (strips oci:// prefix, deterministic)
  const tid1 = deriveOciTemplateId('ubuntu:24.04', 2, 2048);
  const tid2 = deriveOciTemplateId('oci://ubuntu:24.04', 2, 2048);
  assert.equal(tid1, tid2);
  assert.match(tid1, /^oci-ubuntu-24-04-[0-9a-f]{8}-2c-2048m$/);

  // USTAR single-file tar round-trip with binary bytes (0x00..0xFF)
  const binary = Buffer.alloc(4097);
  for (let i = 0; i < binary.length; i += 1) {
    binary[i] = i & 0xff;
  }
  const tar = buildSingleFileTarBuffer('blob.bin', binary);
  const extracted = extractSingleFileFromTar(tar);
  assert.deepEqual(extracted, binary);

  // PAX extended size header parsing
  const paxLine = `size=${binary.length}\n`;
  const paxRec = `${Buffer.byteLength(paxLine) + 3} ${paxLine}`;
  const paxPayload = Buffer.from(paxRec, 'utf8');
  const paxHeader = buildSingleFileTarHeader('PaxHeader/blob.bin', paxPayload.length, 0o644);
  paxHeader[156] = 'x'.charCodeAt(0);
  paxHeader.fill(0x20, 148, 156);
  let sum = 0;
  for (let i = 0; i < 512; i += 1) sum += paxHeader[i];
  paxHeader.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');
  const paxPad = Buffer.alloc((512 - (paxPayload.length % 512)) % 512, 0);
  const fileHeader = buildSingleFileTarHeader('blob.bin', 0, 0o644);
  const filePad = Buffer.alloc((512 - (binary.length % 512)) % 512, 0);
  const paxTar = Buffer.concat([paxHeader, paxPayload, paxPad, fileHeader, binary, filePad, Buffer.alloc(1024, 0)]);
  assert.deepEqual(extractSingleFileFromTar(paxTar), binary);
}

async function startMockServer() {
  const requests: RecordedRequest[] = [];
  const sandboxes = new Map<string, { revision: number; observed: string; assigned_node?: string }>();
  const checkpoints = new Map<string, string[]>();
  const templates = new Map<string, { status: string; polls: number }>();
  const volumes = new Map<string, { volume_id: string; size_mib: number; driver: string }>();
  const files = new Map<string, Map<string, Buffer>>();
  let rawFsDisabled = false;
  let archiveUploadFail413 = false;
  let archiveDownloadFail500 = false;
  let templateBuildCount = 0;
  let pwdExecCount = 0;

  const getSbFiles = (sbId: string) => {
    let m = files.get(sbId);
    if (!m) {
      m = new Map<string, Buffer>();
      files.set(sbId, m);
    }
    return m;
  };

  const server = http.createServer((req, res) => {
    const method = req.method ?? 'GET';
    const rawUrl = req.url ?? '/';
    const parsedUrl = new URL(rawUrl, 'http://127.0.0.1');
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks);
      const isJson = (req.headers['content-type'] ?? '').includes('application/json');
      let jsonBody: any;
      if (isJson && rawBody.length > 0) {
        jsonBody = JSON.parse(rawBody.toString('utf8'));
      }
      requests.push({ method, url: rawUrl, body: jsonBody });

      const sendJson = (code: number, obj: any) => {
        const buf = Buffer.from(JSON.stringify(obj), 'utf8');
        res.writeHead(code, { 'Content-Type': 'application/json', 'Content-Length': buf.length });
        res.end(buf);
      };

      // GET /v1/profiles
      if (method === 'GET' && parsedUrl.pathname === '/v1/profiles') {
        return sendJson(200, {
          profiles: [
            {
              name: 'default',
              default_vcpu_count: 2,
              default_memory_mib: 2048,
              rootfs_ref: '/mnt/mabox/artifacts/dev-rootfs.ext4',
              golden_snapshot: { snapshot_blob_digest: 'sha256:g2c' },
            },
            {
              name: 'ci-runner',
              default_vcpu_count: 8,
              default_memory_mib: 16384,
              rootfs_ref: '/mnt/mabox/artifacts/dev-rootfs.ext4',
              golden_snapshot: { snapshot_blob_digest: 'sha256:g8c' },
            },
          ],
        });
      }

      // POST /v1/templates & GET /v1/templates/{id}
      if (method === 'POST' && parsedUrl.pathname === '/v1/templates') {
        const tid = jsonBody.template_id;
        templateBuildCount += 1;
        templates.set(tid, { status: 'building', polls: 0 });
        return sendJson(202, { template_id: tid, status: 'building' });
      }
      const tplMatch = /^\/v1\/templates\/([^/]+)$/.exec(parsedUrl.pathname);
      if (method === 'GET' && tplMatch) {
        const tid = decodeURIComponent(tplMatch[1]);
        const entry = templates.get(tid);
        if (!entry) return sendJson(404, { error: 'not found' });
        entry.polls += 1;
        if (entry.polls >= 1) entry.status = 'ready';
        return sendJson(200, { template_id: tid, status: entry.status });
      }

      // POST /v1/command
      if (method === 'POST' && parsedUrl.pathname === '/v1/command') {
        const op = jsonBody?.op;
        if (op === 'create') {
          const sb = { revision: 1, observed: 'Pending' };
          sandboxes.set(jsonBody.sandbox, sb);
          return sendJson(200, { sandbox: { id: jsonBody.sandbox, revision: 1, observed: 'Pending' } });
        }
        if (op === 'fork') {
          const sb = { revision: 1, observed: 'Pending' };
          sandboxes.set(jsonBody.child_sandbox, sb);
          return sendJson(200, { sandbox: { id: jsonBody.child_sandbox, revision: 1, observed: 'Pending' } });
        }
        if (op === 'assign') {
          const sb = sandboxes.get(jsonBody.sandbox);
          if (!sb) return sendJson(404, { error: 'missing sandbox' });
          sb.revision += 1;
          sb.observed = 'Running';
          sb.assigned_node = jsonBody.node_id;
          return sendJson(200, { operation_id: `op-assign-${jsonBody.sandbox}` });
        }
        if (op === 'get') {
          const sb = sandboxes.get(jsonBody.sandbox);
          if (!sb) return sendJson(404, { error: 'not found' });
          return sendJson(200, { id: jsonBody.sandbox, ...sb });
        }
        if (op === 'pause') {
          const sb = sandboxes.get(jsonBody.sandbox);
          if (!sb) return sendJson(404, { error: 'not found' });
          sb.revision += 1;
          sb.observed = 'Paused';
          return sendJson(200, { operation_id: `op-pause-${jsonBody.sandbox}` });
        }
        if (op === 'resume') {
          const sb = sandboxes.get(jsonBody.sandbox);
          if (!sb) return sendJson(404, { error: 'not found' });
          sb.revision += 1;
          sb.observed = 'Running';
          return sendJson(200, { operation_id: `op-resume-${jsonBody.sandbox}` });
        }
        if (op === 'destroy') {
          const sb = sandboxes.get(jsonBody.sandbox);
          if (sb) {
            sb.revision += 1;
            sb.observed = 'Stopped';
          }
          return sendJson(200, { operation_id: `op-destroy-${jsonBody.sandbox}` });
        }
      }

      // GET /v1/operation/{id}
      if (method === 'GET' && parsedUrl.pathname.startsWith('/v1/operation/')) {
        return sendJson(200, { operation: { phase: 'Succeeded' } });
      }

      // POST /v1/sandboxes/{id}/live-disk-snapshots
      const ldsMatch = /^\/v1\/sandboxes\/([^/]+)\/live-disk-snapshots$/.exec(parsedUrl.pathname);
      if (method === 'POST' && ldsMatch) {
        const sbId = decodeURIComponent(ldsMatch[1]);
        const list = checkpoints.get(sbId) ?? [];
        list.push(jsonBody.checkpoint_id);
        checkpoints.set(sbId, list);
        return sendJson(200, { operation_id: `op-lds-${jsonBody.checkpoint_id}` });
      }

      // GET /v1/sandboxes/{id}/checkpoints & DELETE /v1/sandboxes/{id}/checkpoints/{ckpt}
      const ckptListMatch = /^\/v1\/sandboxes\/([^/]+)\/checkpoints$/.exec(parsedUrl.pathname);
      if (method === 'GET' && ckptListMatch) {
        const sbId = decodeURIComponent(ckptListMatch[1]);
        const list = (checkpoints.get(sbId) ?? []).map((id) => ({ checkpoint_id: id }));
        return sendJson(200, { checkpoints: list });
      }
      const ckptDelMatch = /^\/v1\/sandboxes\/([^/]+)\/checkpoints\/([^/]+)$/.exec(parsedUrl.pathname);
      if (method === 'DELETE' && ckptDelMatch) {
        const sbId = decodeURIComponent(ckptDelMatch[1]);
        const ckptId = decodeURIComponent(ckptDelMatch[2]);
        const list = (checkpoints.get(sbId) ?? []).filter((id) => id !== ckptId);
        checkpoints.set(sbId, list);
        return sendJson(200, { deleted: true });
      }

      // Volumes CRUD
      if (method === 'POST' && parsedUrl.pathname === '/v1/volumes') {
        const rec = {
          volume_id: jsonBody.volume_id,
          size_mib: jsonBody.size_mib,
          driver: jsonBody.driver,
        };
        volumes.set(rec.volume_id, rec);
        return sendJson(200, { volume: rec });
      }
      if (method === 'GET' && parsedUrl.pathname === '/v1/volumes') {
        return sendJson(200, { volumes: [...volumes.values()] });
      }
      const volMatch = /^\/v1\/volumes\/([^/]+)$/.exec(parsedUrl.pathname);
      if (volMatch) {
        const vid = decodeURIComponent(volMatch[1]);
        if (method === 'GET') {
          const rec = volumes.get(vid);
          return rec ? sendJson(200, { volume: rec }) : sendJson(404, { error: 'not found' });
        }
        if (method === 'DELETE') {
          volumes.delete(vid);
          return sendJson(200, { deleted: true });
        }
      }

      // Edge Agent endpoints
      const edgeMatch = /^\/_mabox\/agent\/([^/]+)\/(.+)$/.exec(parsedUrl.pathname);
      if (edgeMatch) {
        const sbId = decodeURIComponent(edgeMatch[1]);
        const sub = edgeMatch[2];
        const sbFiles = getSbFiles(sbId);

        if (method === 'POST' && sub === 'exec') {
          const cmd = String(jsonBody?.args?.[1] ?? '');
          if (cmd === 'pwd') {
            pwdExecCount += 1;
            return sendJson(200, { exit_code: 0, stdout_text: '/workspace\n', stderr_text: '' });
          }
          if (cmd === 'sync') {
            return sendJson(200, { exit_code: 0, stdout_text: '', stderr_text: '' });
          }
          if (cmd.includes('base64 -d')) {
            const b64Match = /printf '%s' '([^']+)' \| base64 -d (>>?) "([^"]+)"/.exec(cmd);
            if (b64Match) {
              const chunk = Buffer.from(b64Match[1], 'base64');
              const redir = b64Match[2];
              const fpath = b64Match[3];
              const existing = redir === '>>' ? (sbFiles.get(fpath) ?? Buffer.alloc(0)) : Buffer.alloc(0);
              sbFiles.set(fpath, Buffer.concat([existing, chunk]));
              return sendJson(200, { exit_code: 0, stdout_text: '', stderr_text: '' });
            }
          }
          if (cmd.startsWith('mkdir -p ')) {
            return sendJson(200, { exit_code: 0, stdout_text: '', stderr_text: '' });
          }
          if (cmd.startsWith('rm -rf ')) {
            const target = cmd.slice('rm -rf '.length).replace(/^"|"$/g, '');
            sbFiles.delete(target);
            return sendJson(200, { exit_code: 0, stdout_text: '', stderr_text: '' });
          }
          return sendJson(200, {
            exit_code: 0,
            stdout_text: `cwd=${jsonBody?.cwd ?? ''}|env=${JSON.stringify(jsonBody?.env ?? {})}|cmd=${cmd}`,
            stderr_text: '',
          });
        }

        if (method === 'POST' && sub === 'fs/write') {
          sbFiles.set(jsonBody.path, Buffer.from(jsonBody.data_base64, 'base64'));
          return sendJson(200, { bytes_written: sbFiles.get(jsonBody.path)!.length });
        }

        if (method === 'POST' && sub === 'fs/read') {
          const buf = sbFiles.get(jsonBody.path);
          if (!buf) return sendJson(404, { error: 'ENOENT' });
          const offset = Number(jsonBody.offset ?? 0);
          const maxBytes = Math.min(Number(jsonBody.max_bytes ?? 524288), 524288);
          const slice = buf.subarray(offset, Math.min(buf.length, offset + maxBytes));
          return sendJson(200, {
            data_base64: slice.toString('base64'),
            truncated: offset + slice.length < buf.length,
            total_size_bytes: buf.length,
          });
        }

        if (method === 'POST' && sub === 'fs/stat') {
          return sendJson(200, { exists: sbFiles.has(jsonBody.path) });
        }

        if (method === 'POST' && sub === 'fs/remove') {
          if (rawFsDisabled) {
            return sendJson(404, { error: 'unknown edge agent route' });
          }
          const removed = sbFiles.delete(jsonBody.path);
          return sendJson(200, { removed });
        }

        if (method === 'PUT' && sub === 'fs/raw') {
          if (rawFsDisabled) {
            return sendJson(404, { error: 'unknown edge agent route' });
          }
          const targetPath = parsedUrl.searchParams.get('path') ?? '';
          sbFiles.set(targetPath, Buffer.from(rawBody));
          return sendJson(200, { bytes: rawBody.length });
        }

        if (method === 'GET' && sub === 'fs/raw') {
          if (rawFsDisabled) {
            return sendJson(404, { error: 'unknown edge agent route' });
          }
          const targetPath = parsedUrl.searchParams.get('path') ?? '';
          const buf = sbFiles.get(targetPath);
          if (!buf) return sendJson(400, { code: 'fs_error', error: 'ENOENT' });
          res.writeHead(200, {
            'Content-Type': 'application/octet-stream',
            'Content-Length': buf.length,
          });
          res.end(buf);
          return;
        }

        if (method === 'PUT' && sub === 'archive') {
          if (archiveUploadFail413) {
            return sendJson(413, { error: 'payload too large' });
          }
          const dir = parsedUrl.searchParams.get('path') ?? '/';
          const fileName = rawBody.subarray(0, 100).toString('utf8').replace(/\0.*$/, '');
          const payload = extractSingleFileFromTar(rawBody);
          sbFiles.set(path.posix.join(dir, fileName), Buffer.from(payload));
          return sendJson(200, { bytes_extracted: payload.length });
        }

        if (method === 'GET' && sub === 'archive') {
          if (archiveDownloadFail500) {
            return sendJson(500, { error: 'archive disabled' });
          }
          const targetPath = parsedUrl.searchParams.get('path') ?? '';
          const buf = sbFiles.get(targetPath);
          if (!buf) return sendJson(404, { error: 'ENOENT' });
          const tar = buildSingleFileTarBuffer(path.posix.basename(targetPath), buf);
          res.writeHead(200, { 'Content-Type': 'application/x-tar', 'Content-Length': tar.length });
          res.end(tar);
          return;
        }
      }

      sendJson(404, { error: `unhandled ${method} ${rawUrl}` });
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  return {
    baseUrl,
    requests,
    setRawFsDisabled: (v: boolean) => {
      rawFsDisabled = v;
    },
    setArchiveUploadFail413: (v: boolean) => {
      archiveUploadFail413 = v;
    },
    setArchiveDownloadFail500: (v: boolean) => {
      archiveDownloadFail500 = v;
    },
    getTemplateBuildCount: () => templateBuildCount,
    getPwdExecCount: () => pwdExecCount,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

async function runIntegrationTests(): Promise<void> {
  const mock = await startMockServer();
  try {
    const compute = mabox({
      controlUrl: mock.baseUrl,
      edgeUrl: mock.baseUrl,
      apiToken: 'test-token',
      tenant: 'test-tenant',
      imageRef: '/mnt/mabox/artifacts/dev-rootfs.ext4',
      nodeIds: ['node-a'],
    });

    // 1. Multi-shape Golden Snapshot resolution (2C/2G default + 8C/16G auto-discovered ci-runner + 4C/8G non-golden)
    const sb2c = await compute.sandbox.create();
    const create2c = mock.requests.find((r) => r.url === '/v1/command' && r.body?.sandbox === sb2c.sandboxId && r.body?.op === 'create');
    assert.equal(create2c?.body?.profile, 'default');
    assert.equal(create2c?.body?.spec?.vcpu_count, 2);
    assert.equal(create2c?.body?.spec?.memory_mib, 2048);

    const sb8c = await compute.sandbox.create({ sizeClass: 'xl', timeout: 900_000 });
    const create8c = mock.requests.find((r) => r.url === '/v1/command' && r.body?.sandbox === sb8c.sandboxId && r.body?.op === 'create');
    assert.equal(create8c?.body?.profile, 'ci-runner');
    assert.equal(create8c?.body?.spec?.vcpu_count, 8);
    assert.equal(create8c?.body?.spec?.memory_mib, 16384);
    assert.equal(create8c?.body?.spec?.hard_ttl_ms, 900_000);
    assert.equal(create8c?.body?.spec?.lease_ttl_ms, 900_000);

    const sb4c = await compute.sandbox.create({ vcpus: 4, memoryMiB: 8192 });
    const create4c = mock.requests.find((r) => r.url === '/v1/command' && r.body?.sandbox === sb4c.sandboxId && r.body?.op === 'create');
    assert.equal(create4c?.body?.profile, undefined);

    // 2. OCI Boot: cold miss boots immediately via direct oci:// and triggers single-flight
    //    background Golden Snapshot bake; subsequent creates auto-promote to Ready template
    //    and hit in-memory ready cache without redundant GET /v1/templates RTTs.
    const [ociA, ociB] = await Promise.all([
      compute.sandbox.create({ image: 'ubuntu:24.04' }),
      compute.sandbox.create({ image: 'ubuntu:24.04' }),
    ]);
    // Give the fire-and-forget POST /v1/templates a tick to land on the mock server.
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(mock.getTemplateBuildCount(), 1, 'concurrent identical OCI cold boots must coalesce background bake');
    const createOciCold = mock.requests.find((r) => r.url === '/v1/command' && r.body?.sandbox === ociA.sandboxId && r.body?.op === 'create');
    assert.equal(createOciCold?.body?.spec?.image_ref, 'oci://ubuntu:24.04');
    assert.equal(createOciCold?.body?.template, undefined);
    assert.equal(createOciCold?.body?.profile, undefined);

    // Next create discovers the Ready template and restores from Golden Snapshot with auto placement.
    const ociWarm1 = await compute.sandbox.create({ image: 'ubuntu:24.04' });
    const createOciWarm1 = mock.requests.find((r) => r.url === '/v1/command' && r.body?.sandbox === ociWarm1.sandboxId && r.body?.op === 'create');
    assert.equal(createOciWarm1?.body?.template, deriveOciTemplateId('ubuntu:24.04', 2, 2048));
    assert.equal(createOciWarm1?.body?.spec?.image_ref, '');
    assert.equal(createOciWarm1?.body?.profile, undefined);
    const assignOciWarm1 = mock.requests.find((r) => r.url === '/v1/command' && r.body?.sandbox === ociWarm1.sandboxId && r.body?.op === 'assign');
    assert.equal(assignOciWarm1?.body?.node_id, 'auto');

    // Subsequent create hits in-memory ready cache (zero additional GET /v1/templates RTT).
    const tplGetsBefore = mock.requests.filter((r) => r.method === 'GET' && r.url.startsWith('/v1/templates/')).length;
    const ociWarm2 = await compute.sandbox.create({ image: 'ubuntu:24.04' });
    const tplGetsAfter = mock.requests.filter((r) => r.method === 'GET' && r.url.startsWith('/v1/templates/')).length;
    assert.equal(tplGetsAfter, tplGetsBefore, 'warm OCI create must use in-memory ready cache');
    const createOciWarm2 = mock.requests.find((r) => r.url === '/v1/command' && r.body?.sandbox === ociWarm2.sandboxId && r.body?.op === 'create');
    assert.equal(createOciWarm2?.body?.template, deriveOciTemplateId('ubuntu:24.04', 2, 2048));
    assert.ok(ociB.sandboxId);

    // Direct OCI mode (`oci://...` passthrough)
    const directCompute = mabox({
      controlUrl: mock.baseUrl,
      edgeUrl: mock.baseUrl,
      apiToken: 'test-token',
      ociMode: 'direct',
      nodeIds: ['node-a'],
    });
    const directOci = await directCompute.sandbox.create({ image: 'python:3.12-slim' });
    const createDirect = mock.requests.find((r) => r.url === '/v1/command' && r.body?.sandbox === directOci.sandboxId && r.body?.op === 'create');
    assert.equal(createDirect?.body?.spec?.image_ref, 'oci://python:3.12-slim');
    assert.equal(createDirect?.body?.template, undefined);
    assert.equal(createDirect?.body?.profile, undefined);

    // 3. LiveDiskSnapshot lifecycle (zero-freeze, non-box-identity ID, disk restore, list, delete)
    assert.equal(compute.snapshot.capabilities.scope, 'rootfs');
    assert.equal(compute.snapshot.capabilities.source, 'kept');
    assert.equal(compute.snapshot.capabilities.destroysSource, false);
    assert.equal(compute.snapshot.capabilities.memory, false);
    assert.equal(compute.snapshot.capabilities.fork, true);

    const snap = await compute.snapshot.create(sb2c.sandboxId, { name: 'fs-snap-1' });
    assert.notEqual(snap.id, sb2c.sandboxId);
    assert.ok(snap.id.startsWith(`${sb2c.sandboxId}::snap-`));
    const ldsReq = mock.requests.find((r) => r.url.endsWith(`/v1/sandboxes/${sb2c.sandboxId}/live-disk-snapshots`));
    assert.ok(ldsReq, 'expected POST /live-disk-snapshots');
    const sourceInfo = await sb2c.getInfo();
    assert.equal(sourceInfo.status, 'running', 'source sandbox must stay Running after LiveDiskSnapshot');

    const listed = await compute.snapshot.list({ instanceId: sb2c.sandboxId });
    assert.equal(listed.length, 1);
    assert.equal(listed[0].id, snap.id);

    const restored = await compute.sandbox.create({ snapshotId: snap.id });
    const forkReq = mock.requests.find((r) => r.url === '/v1/command' && r.body?.child_sandbox === restored.sandboxId && r.body?.op === 'fork');
    assert.equal(forkReq?.body?.source_sandbox, sb2c.sandboxId);
    assert.equal(forkReq?.body?.checkpoint_id, snap.checkpointId);
    assert.equal(forkReq?.body?.restore_mode, 'disk');
    await compute.snapshot.delete(snap.id);
    assert.equal((await compute.snapshot.list({ instanceId: sb2c.sandboxId })).length, 0);

    // 4. Hardened binary & large-file FS API + relative paths + concurrency + fallback
    const smallUtf8 = 'hello-mabox-utf8-λ-🚀';
    await sb2c.filesystem.mkdir('bench/fs-mabox');
    await sb2c.filesystem.writeFile('bench/fs-mabox/hello.txt', smallUtf8);
    assert.equal(await sb2c.filesystem.exists('bench/fs-mabox/hello.txt'), true);
    assert.equal(await sb2c.filesystem.readFile('bench/fs-mabox/hello.txt'), smallUtf8);

    const smallBin = new Uint8Array(512);
    for (let i = 0; i < smallBin.length; i += 1) smallBin[i] = (i * 7) & 0xff;
    await sb2c.filesystem.writeFile('bench/fs-mabox/small.bin', smallBin);
    const readSmallBin = await sb2c.filesystem.readFile('bench/fs-mabox/small.bin', { encoding: 'binary' });
    assert.ok(readSmallBin instanceof Uint8Array);
    assert.deepEqual(Buffer.from(readSmallBin), Buffer.from(smallBin));

    // Large 1.2 MiB binary file -> streams via raw unframed PUT /fs/raw and GET /fs/raw
    const largeBin = crypto.randomBytes(1200 * 1024);
    await sb2c.filesystem.writeFile('bench/fs-mabox/large.bin', largeBin);
    assert.ok(
      mock.requests.some((r) => r.method === 'PUT' && r.url.includes(`/_mabox/agent/${sb2c.sandboxId}/fs/raw`)),
      'expected large file to stream via PUT /fs/raw',
    );
    const readLarge = await sb2c.filesystem.readFileBytes('bench/fs-mabox/large.bin');
    assert.equal(readLarge.length, largeBin.length);
    assert.ok(Buffer.from(readLarge).equals(largeBin), 'large binary payload must match byte-for-byte');
    assert.ok(
      mock.requests.some((r) => r.method === 'GET' && r.url.includes(`/_mabox/agent/${sb2c.sandboxId}/fs/raw`)),
      'expected large file download via GET /fs/raw',
    );

    // Compatibility fallback test when /fs/raw & /fs/remove return 404 (older Edge binary):
    // 1) falls back to PUT /archive and GET /archive
    mock.setRawFsDisabled(true);
    const legacyArchiveBin = crypto.randomBytes(600 * 1024);
    await sb2c.filesystem.writeFile('/workspace/legacy-archive.bin', legacyArchiveBin);
    assert.ok(
      mock.requests.some((r) => r.method === 'PUT' && r.url.includes(`/_mabox/agent/${sb2c.sandboxId}/archive`)),
      'expected fallback to PUT /archive when /fs/raw returns 404',
    );
    const readLegacyArchive = await sb2c.filesystem.readFileBytes('/workspace/legacy-archive.bin');
    assert.ok(Buffer.from(readLegacyArchive).equals(legacyArchiveBin), 'legacy archive round-trip must match');
    assert.ok(
      mock.requests.some((r) => r.method === 'GET' && r.url.includes(`/_mabox/agent/${sb2c.sandboxId}/archive`)),
      'expected fallback to GET /archive when /fs/raw returns 404',
    );

    // 2) Fallback when /archive ALSO returns 413 (PUT) and 500 (GET) -> shell chunk write + paginated fs/read
    mock.setArchiveUploadFail413(true);
    mock.setArchiveDownloadFail500(true);
    const fallbackBin = crypto.randomBytes(600 * 1024);
    await sb2c.filesystem.writeFile('/workspace/fallback.bin', fallbackBin);
    const readFallback = await sb2c.filesystem.readFileBytes('/workspace/fallback.bin');
    assert.ok(Buffer.from(readFallback).equals(fallbackBin), 'fallback write+paginated read must match byte-for-byte');
    mock.setArchiveUploadFail413(false);
    mock.setArchiveDownloadFail500(false);
    mock.setRawFsDisabled(false);

    // Concurrent relative writes + reads (verifies cached pwd = 1 exec only)
    const concurrentPayloads = Array.from({ length: 8 }, (_, i) => `concurrent-payload-${i}-${'x'.repeat(1024)}`);
    await Promise.all(
      concurrentPayloads.map((data, i) => sb2c.filesystem.writeFile(`bench/fs-mabox/conc-${i}.txt`, data)),
    );
    const concurrentReads = await Promise.all(
      concurrentPayloads.map((_, i) => sb2c.filesystem.readFile(`bench/fs-mabox/conc-${i}.txt`)),
    );
    assert.deepEqual(concurrentReads, concurrentPayloads);
    assert.equal(mock.getPwdExecCount(), 1, 'relative path workdir resolution must be cached once per handle');

    await sb2c.filesystem.remove('bench/fs-mabox/hello.txt');
    assert.equal(await sb2c.filesystem.exists('bench/fs-mabox/hello.txt'), false);
    assert.ok(
      mock.requests.some((r) => r.method === 'POST' && r.url.includes(`/_mabox/agent/${sb2c.sandboxId}/fs/remove`)),
      'expected native POST /fs/remove',
    );

    // 5. Volumes + getById + pause/resume + runCommand env/cwd
    const vol = await compute.volume.create({ name: 'vol-bench-1', sizeBytes: 512 * 1024 * 1024 });
    assert.equal(vol.id, 'vol-bench-1');
    assert.equal(vol.sizeMib, 512);
    const volSb = await compute.sandbox.create({
      volumes: [{ volume: vol, mountPath: '/mnt/bench-volume' }],
    });
    const createVolSb = mock.requests.find((r) => r.url === '/v1/command' && r.body?.sandbox === volSb.sandboxId && r.body?.op === 'create');
    assert.equal(createVolSb?.body?.profile, undefined);
    assert.equal(createVolSb?.body?.policy?.mounts?.[0]?.kind, 'volume');
    assert.equal(createVolSb?.body?.policy?.mounts?.[0]?.volume?.volume_id, 'vol-bench-1');
    assert.equal(createVolSb?.body?.policy?.mounts?.[0]?.volume?.size_mib, 512);
    await compute.volume.delete(vol.id);

    const execRes = await sb2c.runCommand('echo hi', { cwd: '/workspace', env: { FOO: 'bar' } });
    assert.equal(execRes.exitCode, 0);
    assert.ok(execRes.stdout.includes('cwd=/workspace'));
    assert.ok(execRes.stdout.includes('"FOO":"bar"'));

    await sb2c.pause();
    assert.equal((await sb2c.getInfo()).status, 'paused');
    await sb2c.resume();
    assert.equal((await sb2c.getInfo()).status, 'running');

    const reattached = await compute.sandbox.getById(sb2c.sandboxId);
    assert.ok(reattached !== null);
    await sb2c.destroy();
    const afterDestroy = await compute.sandbox.getById(sb2c.sandboxId);
    assert.equal(afterDestroy, null);

    // Declared soak lifetime metadata
    assert.equal(compute.sandbox.lifetime.maxMs, 24 * 3_600_000);
    assert.equal(compute.sandbox.lifetime.extendable, true);
  } finally {
    await mock.close();
  }
}

testPureHelpers();
await runIntegrationTests();
console.log('OK: computesdk_mabox_provider.ts unit & mock integration tests passed');
