import { execFile, spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { jcsCanonicalize } from '../packages/verifier/src/jcs';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');
const MCP_BIN = path.join(ROOT, 'packages', 'ecosign-mcp', 'dist', 'ecosign-mcp.mjs');

type JsonRpcResp = {
  jsonrpc: '2.0';
  id: number | string | null;
  result?: any;
  error?: { code: number; message: string };
};

class StdioClient {
  private proc: ChildProcessWithoutNullStreams;
  private pending = new Map<number, (r: JsonRpcResp) => void>();
  private nextId = 1;

  constructor(bin: string) {
    this.proc = spawn(process.execPath, [bin], { stdio: ['pipe', 'pipe', 'pipe'] });
    const rl = readline.createInterface({ input: this.proc.stdout });
    rl.on('line', (line) => {
      if (!line.trim()) return;
      const msg = JSON.parse(line) as JsonRpcResp;
      if (typeof msg.id === 'number' && this.pending.has(msg.id)) {
        const resolve = this.pending.get(msg.id)!;
        this.pending.delete(msg.id);
        resolve(msg);
      }
    });
  }

  request(method: string, params?: Record<string, unknown>): Promise<JsonRpcResp> {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error(`Timeout: ${method}`)), 8000);
      this.pending.set(id, (resp) => {
        clearTimeout(t);
        resolve(resp);
      });
      this.proc.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    });
  }

  async close() {
    this.proc.stdin.end();
    this.proc.kill('SIGTERM');
    await new Promise<void>((resolve) => {
      this.proc.once('exit', () => resolve());
      setTimeout(() => resolve(), 500);
    });
  }
}

describe('@ecosign/mcp — Official stdio MCP server', () => {
  let tmpDir: string;
  let client: StdioClient;
  let docPath: string;
  let ecoPath: string;
  let docHash: string;

  beforeAll(async () => {
    tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'ecosign-pub-mcp-'));
    await execFileAsync(process.execPath, [path.join(ROOT, 'packages/ecosign-mcp/scripts/build.mjs')]);

    docPath = path.join(tmpDir, 'doc.pdf');
    ecoPath = path.join(tmpDir, 'doc.eco');
    await fs.writeFile(docPath, 'MCP_OFFLINE_DOC', 'utf8');
    docHash = crypto.createHash('sha256').update('MCP_OFFLINE_DOC').digest('hex');

    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const rawPub = (publicKey.export({ type: 'spki', format: 'der' }) as Buffer).subarray(-32);
    const unsignedEco: Record<string, unknown> = {
      format: 'eco',
      format_version: '2.0',
      version: 'eco.v2',
      issued_at: '2026-12-08T12:00:00.000Z',
      document: {
        id: '00000000-0000-4000-8000-000000000003',
        name: 'doc.pdf',
        mime: 'application/pdf',
        source_hash: docHash,
        witness_hash: docHash,
      },
      proofs: [],
      system: { schema: 'eco.canonical.certificate.v1', source: 'canonical_builder' },
    };
    const ecoHash = crypto.createHash('sha256').update(jcsCanonicalize(unsignedEco), 'utf8').digest();
    const sig = crypto.sign(null, ecoHash, privateKey);
    await fs.writeFile(
      ecoPath,
      JSON.stringify(
        {
          ...unsignedEco,
          ecosign_signature: {
            version: 'ecosign.signature.v1',
            alg: 'ed25519',
            public_key_id: 'k1-mcp',
            public_key_b64: rawPub.toString('base64'),
            eco_hash: ecoHash.toString('hex'),
            signature_b64: sig.toString('base64'),
            signed_at: '2026-12-08T12:00:00.000Z',
          },
        },
        null,
        2,
      ),
      'utf8',
    );

    client = new StdioClient(MCP_BIN);
  });

  afterAll(async () => {
    if (client) await client.close();
    if (tmpDir) await fs.rm(tmpDir, { recursive: true, force: true });
  });

  it('serves initialize, tools/list, MCP App resource, and offline verification tools', async () => {
    const init = await client.request('initialize', { protocolVersion: '2025-06-18' });
    expect(init.result.serverInfo.name).toBe('ecosign-mcp');

    const tools = await client.request('tools/list');
    expect(tools.result.tools.map((t: any) => t.name)).toEqual([
      'verify_eco',
      'hash_file',
      'inspect_eco',
      'certify_file',
      'get_workflow_status',
      'whoami',
    ]);

    const ui = await client.request('resources/read', { uri: 'ui://ecosign/verify-viewer.html' });
    expect(ui.result.contents[0].mimeType).toBe('text/html;profile=mcp-app');

    const hash = await client.request('tools/call', { name: 'hash_file', arguments: { file_path: docPath } });
    expect(hash.result.structuredContent.sha256).toBe(docHash);

    const verify = await client.request('tools/call', {
      name: 'verify_eco',
      arguments: { eco_path: ecoPath, file_path: docPath },
    });
    expect(verify.result.structuredContent.file_check.matches).toBe(true);
    expect(verify.result.structuredContent.verdict).toBe('verified_with_caveats');
  });
});
