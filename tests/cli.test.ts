import { execFile, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { jcsCanonicalize } from '../packages/verifier/src/jcs';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');
const CLI_BIN = path.join(ROOT, 'packages', 'ecosign-cli', 'dist', 'ecosign.mjs');

async function runCli(args: string[], env?: NodeJS.ProcessEnv): Promise<{
  status: number;
  stdout: string;
  stderr: string;
}> {
  try {
    const res = await execFileAsync(process.execPath, [CLI_BIN, ...args], {
      cwd: ROOT,
      env: env ?? process.env,
      timeout: 30_000,
    });
    return { status: 0, stdout: (res.stdout ?? '').trim(), stderr: (res.stderr ?? '').trim() };
  } catch (err: any) {
    return {
      status: typeof err?.code === 'number' ? err.code : 1,
      stdout: String(err?.stdout ?? '').trim(),
      stderr: String(err?.stderr ?? '').trim(),
    };
  }
}

function makeSignedEco(sourceHash: string) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spki = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const rawPub = spki.subarray(spki.length - 32);

  const unsignedEco: Record<string, unknown> = {
    format: 'eco',
    format_version: '2.0',
    version: 'eco.v2',
    issued_at: '2026-12-08T12:00:00.000Z',
    document: {
      id: '00000000-0000-4000-8000-000000000002',
      name: 'agreement.pdf',
      mime: 'application/pdf',
      source_hash: sourceHash,
      witness_hash: sourceHash,
    },
    proofs: [],
    system: {
      schema: 'eco.canonical.certificate.v1',
      source: 'canonical_builder',
    },
  };
  const ecoHashBuf = crypto.createHash('sha256').update(jcsCanonicalize(unsignedEco), 'utf8').digest();
  const sig = crypto.sign(null, ecoHashBuf, privateKey);
  return {
    ...unsignedEco,
    ecosign_signature: {
      version: 'ecosign.signature.v1',
      alg: 'ed25519',
      public_key_id: 'k1-cli-test',
      public_key_b64: rawPub.toString('base64'),
      eco_hash: ecoHashBuf.toString('hex'),
      signature_b64: sig.toString('base64'),
      signed_at: '2026-12-08T12:00:00.000Z',
    },
  };
}

describe('@ecosign/cli — Offline verification and scoped API commands', () => {
  let tmpDir: string;
  let docPath: string;
  let wrongDocPath: string;
  let ecoPath: string;
  let tamperedEcoPath: string;
  let docHash: string;
  let mockServer: http.Server;
  let mockBaseUrl: string;
  let capturedCertifyBodies: Array<Record<string, unknown>> = [];
  const TEST_KEY = `es_test_${'b'.repeat(64)}`;

  beforeAll(async () => {
    tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'ecosign-pub-cli-'));
    await execFileAsync(process.execPath, [path.join(ROOT, 'packages/ecosign-cli/scripts/build.mjs')]);

    docPath = path.join(tmpDir, 'agreement.pdf');
    wrongDocPath = path.join(tmpDir, 'wrong.pdf');
    ecoPath = path.join(tmpDir, 'agreement.eco');
    tamperedEcoPath = path.join(tmpDir, 'tampered.eco');

    const content = 'CONFIDENTIAL_LOCAL_ONLY_CONTRACT';
    await fs.writeFile(docPath, content, 'utf8');
    await fs.writeFile(wrongDocPath, 'MODIFIED_BYTES', 'utf8');
    docHash = crypto.createHash('sha256').update(content).digest('hex');

    const signedEco = makeSignedEco(docHash);
    await fs.writeFile(ecoPath, JSON.stringify(signedEco, null, 2), 'utf8');

    const tampered = structuredClone(signedEco) as any;
    tampered.document.name = 'forged.pdf';
    await fs.writeFile(tamperedEcoPath, JSON.stringify(tampered, null, 2), 'utf8');

    mockServer = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.from(c));
      const body = chunks.length > 0 ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
      if (req.headers['x-ecosign-api-key'] !== TEST_KEY) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'invalid_api_key' }));
        return;
      }
      if (req.url === '/agent-whoami') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            workspace_id: 'ws-public-test',
            key: { id: 'k1', name: 'Test CLI', key_prefix: TEST_KEY.slice(0, 16), scopes: ['certify:write', 'workflow:read'], actor_type: 'cli' },
            credits: { plan_code: 'pro', agreements_remaining: 15 },
          }),
        );
        return;
      }
      if (req.url === '/agent-certify') {
        capturedCertifyBodies.push(body);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            document_entity_id: 'ent-1',
            document_hash: body.document_hash,
            issued_at: '2026-12-08T12:00:00.000Z',
            institutionally_signed: true,
            eco: makeSignedEco(body.document_hash),
          }),
        );
        return;
      }
      if (req.url === '/agent-workflow-status') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, workspace_id: 'ws-public-test', workflows: [] }));
        return;
      }
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'not_found' }));
    });
    await new Promise<void>((resolve) => mockServer.listen(0, '127.0.0.1', () => resolve()));
    mockBaseUrl = `http://127.0.0.1:${(mockServer.address() as { port: number }).port}`;
  });

  afterAll(async () => {
    if (mockServer) {
      mockServer.closeAllConnections();
      await new Promise<void>((resolve) => mockServer.close(() => resolve()));
    }
    if (tmpDir) await fs.rm(tmpDir, { recursive: true, force: true });
  });

  it('runs hash, inspect, and offline verify with semantic exit codes (2 caveats, 3 invalid)', async () => {
    const hashOut = await runCli(['hash', docPath, '--json']);
    expect(hashOut.status).toBe(0);
    expect(JSON.parse(hashOut.stdout).sha256).toBe(docHash);

    const inspectOut = await runCli(['inspect', ecoPath, '--json']);
    expect(inspectOut.status).toBe(0);
    expect(JSON.parse(inspectOut.stdout).document.source_hash).toBe(docHash);

    const verifyOk = await runCli(['verify', ecoPath, '--file', docPath, '--json']);
    expect(verifyOk.status).toBe(2); // Intact, caveats because unsigned root/no external proofs
    expect(verifyOk.stderr).toBe('');
    const okJson = JSON.parse(verifyOk.stdout);
    expect(okJson.verdict).toBe('verified_with_caveats');
    expect(okJson.file_check.matches).toBe(true);

    const verifyMismatch = await runCli(['verify', ecoPath, '--file', wrongDocPath, '--json']);
    expect(verifyMismatch.status).toBe(3);
    expect(JSON.parse(verifyMismatch.stdout).verdict).toBe('invalid');

    const verifyTampered = await runCli(['verify', tamperedEcoPath, '--file', docPath, '--json']);
    expect(verifyTampered.status).toBe(3);
    expect(JSON.parse(verifyTampered.stdout).verdict).toBe('invalid');
  });

  it('supports login (0600), whoami, hash-only certify, status, and logout without uploading file bytes', async () => {
    const configDir = path.join(tmpDir, 'cfg');
    const env = { ...process.env, ECOSIGN_CONFIG_DIR: configDir, ECOSIGN_API_KEY: '', ECOSIGN_API_URL: '' };

    const login = await runCli(['login', '--api-key', TEST_KEY, '--api-url', mockBaseUrl, '--json'], env);
    expect(login.status).toBe(0);
    expect(login.stdout).not.toContain(TEST_KEY);

    const stat = await fs.stat(path.join(configDir, 'credentials.json'));
    expect(stat.mode & 0o777).toBe(0o600);

    const whoami = await runCli(['whoami', '--json'], env);
    expect(whoami.status).toBe(0);
    expect(JSON.parse(whoami.stdout).workspace_id).toBe('ws-public-test');

    const outEco = path.join(tmpDir, 'certified.eco');
    capturedCertifyBodies = [];
    const cert = await runCli(
      ['certify', docPath, '--out', outEco, '--idempotency-key', 'pub-idem-1', '--json'],
      env,
    );
    expect(cert.status).toBe(0);
    expect(capturedCertifyBodies.length).toBe(1);
    expect(JSON.stringify(capturedCertifyBodies[0])).not.toContain('CONFIDENTIAL_LOCAL_ONLY_CONTRACT');
    expect(capturedCertifyBodies[0].document_hash).toBe(docHash);

    const verifyCert = await runCli(['verify', outEco, '--file', docPath, '--json'], env);
    expect(verifyCert.status).toBe(2);
    expect(JSON.parse(verifyCert.stdout).file_check.matches).toBe(true);

    const status = await runCli(['status', '--json'], env);
    expect(status.status).toBe(0);

    const logout = await runCli(['logout', '--json'], env);
    expect(logout.status).toBe(0);
    expect(JSON.parse(logout.stdout).removed).toBe(true);
  });
});
