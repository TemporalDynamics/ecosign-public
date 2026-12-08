/**
 * Scoped API Key client & credential store for `@ecosign/cli` and `@ecosign/mcp`.
 *
 * Security invariants:
 * - Credentials stored in `~/.config/ecosign/credentials.json` (or `$ECOSIGN_CONFIG_DIR`) with `0600` perms.
 * - Never prints or returns raw API keys in error messages or summaries.
 * - `certify` is strictly hash-only: file bytes are hashed locally and NEVER leave the machine.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { hashFileSha256 } from './verifyEngine';

export const DEFAULT_ECOSIGN_API_URL = 'https://uiyojopjbhooxrmamaiw.supabase.co/functions/v1';

const API_KEY_PATTERN = /^es_(live|test)_[0-9a-f]{64}$/;

export type StoredCredentials = {
  api_key: string;
  api_url?: string;
  saved_at: string;
};

export type ResolvedApiConfig = {
  apiKey: string;
  apiUrl: string;
  source: 'flag' | 'env' | 'credentials_file';
};

export function getConfigDir(): string {
  const override = (process.env.ECOSIGN_CONFIG_DIR ?? '').trim();
  if (override) return path.resolve(override);
  return path.join(os.homedir(), '.config', 'ecosign');
}

export function getCredentialsPath(): string {
  return path.join(getConfigDir(), 'credentials.json');
}

export function maskApiKey(rawKey: string): string {
  if (!rawKey) return '(empty)';
  return rawKey.length > 16 ? `${rawKey.slice(0, 16)}...` : `${rawKey.slice(0, 8)}...`;
}

export function isValidApiKeyFormat(rawKey: string): boolean {
  return API_KEY_PATTERN.test(rawKey.trim());
}

export function normalizeApiUrl(rawUrl: string): string {
  return rawUrl.trim().replace(/\/+$/, '');
}

export function loadCredentials(): StoredCredentials | null {
  const credPath = getCredentialsPath();
  if (!fs.existsSync(credPath)) return null;
  try {
    const raw = fs.readFileSync(credPath, 'utf8');
    const parsed = JSON.parse(raw) as Partial<StoredCredentials>;
    if (typeof parsed.api_key !== 'string' || !parsed.api_key.trim()) return null;
    return {
      api_key: parsed.api_key.trim(),
      api_url: typeof parsed.api_url === 'string' && parsed.api_url.trim()
        ? normalizeApiUrl(parsed.api_url)
        : undefined,
      saved_at: typeof parsed.saved_at === 'string' ? parsed.saved_at : '',
    };
  } catch {
    return null;
  }
}

export function saveCredentials(params: { apiKey: string; apiUrl?: string }): {
  path: string;
  key_prefix: string;
  api_url: string;
} {
  const cleanedKey = params.apiKey.trim();
  if (!isValidApiKeyFormat(cleanedKey)) {
    throw new Error('Invalid API key format (expected es_live_<64 hex> or es_test_<64 hex>).');
  }
  const apiUrl = normalizeApiUrl(params.apiUrl || DEFAULT_ECOSIGN_API_URL);
  const dir = getConfigDir();
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const credPath = getCredentialsPath();
  const payload: StoredCredentials = {
    api_key: cleanedKey,
    api_url: apiUrl,
    saved_at: new Date().toISOString(),
  };
  fs.writeFileSync(credPath, `${JSON.stringify(payload, null, 2)}\n`, { mode: 0o600 });
  try {
    fs.chmodSync(credPath, 0o600);
  } catch {
    /* best-effort on non-POSIX filesystems */
  }
  return {
    path: credPath,
    key_prefix: cleanedKey.slice(0, 16),
    api_url: apiUrl,
  };
}

export function clearCredentials(): { removed: boolean; path: string } {
  const credPath = getCredentialsPath();
  if (!fs.existsSync(credPath)) {
    return { removed: false, path: credPath };
  }
  fs.unlinkSync(credPath);
  return { removed: true, path: credPath };
}

export function resolveApiConfig(overrides?: {
  apiKey?: string;
  apiUrl?: string;
}): ResolvedApiConfig {
  const stored = loadCredentials();
  const flagKey = (overrides?.apiKey ?? '').trim();
  const envKey = (process.env.ECOSIGN_API_KEY ?? '').trim();
  const storedKey = stored?.api_key ?? '';

  let apiKey = '';
  let source: ResolvedApiConfig['source'] = 'credentials_file';
  if (flagKey) {
    apiKey = flagKey;
    source = 'flag';
  } else if (envKey) {
    apiKey = envKey;
    source = 'env';
  } else if (storedKey) {
    apiKey = storedKey;
    source = 'credentials_file';
  }

  if (!apiKey) {
    throw new Error(
      'Not authenticated. Run `ecosign login --api-key <es_live_...>` or set ECOSIGN_API_KEY.',
    );
  }

  const apiUrl = normalizeApiUrl(
    overrides?.apiUrl ||
      process.env.ECOSIGN_API_URL ||
      stored?.api_url ||
      DEFAULT_ECOSIGN_API_URL,
  );

  return { apiKey, apiUrl, source };
}

function guessMimeFromPath(filePath: string): string {
  const ext = path.extname(filePath).toLowerCase();
  const map: Record<string, string> = {
    '.pdf': 'application/pdf',
    '.txt': 'text/plain',
    '.md': 'text/plain',
    '.csv': 'text/csv',
    '.json': 'application/json',
    '.xml': 'application/xml',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.webp': 'image/webp',
    '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    '.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    '.pptx': 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  };
  return map[ext] ?? 'application/octet-stream';
}

async function postAgentEndpoint(
  config: ResolvedApiConfig,
  endpoint: string,
  body: Record<string, unknown>,
  extraHeaders?: Record<string, string>,
): Promise<{ status: number; data: Record<string, unknown> }> {
  const url = `${config.apiUrl}/${endpoint}`;
  const resp = await fetch(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-ecosign-api-key': config.apiKey,
      ...(extraHeaders ?? {}),
    },
    body: JSON.stringify(body),
  });
  const text = await resp.text();
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(text) as Record<string, unknown>;
  } catch {
    parsed = { ok: false, error: 'invalid_response', raw_status: resp.status };
  }
  return { status: resp.status, data: parsed };
}

export async function apiWhoami(config: ResolvedApiConfig): Promise<{
  status: number;
  data: Record<string, unknown>;
}> {
  return await postAgentEndpoint(config, 'agent-whoami', {});
}

export async function apiCertifyFile(
  config: ResolvedApiConfig,
  params: {
    filePath: string;
    outPath?: string;
    documentName?: string;
    documentMime?: string;
    idempotencyKey?: string;
  },
): Promise<{
  status: number;
  data: Record<string, unknown>;
  eco_written_to: string | null;
  local_file: { path: string; sha256: string; size_bytes: number };
}> {
  const localFile = await hashFileSha256(params.filePath);
  const documentName = (params.documentName ?? path.basename(localFile.path)).trim();
  const documentMime = (params.documentMime ?? guessMimeFromPath(localFile.path)).trim();

  const headers: Record<string, string> = {};
  if (params.idempotencyKey && params.idempotencyKey.trim()) {
    headers['Idempotency-Key'] = params.idempotencyKey.trim();
  }

  const { status, data } = await postAgentEndpoint(
    config,
    'agent-certify',
    {
      document_hash: localFile.sha256,
      document_name: documentName,
      document_mime: documentMime,
      document_size: localFile.size_bytes,
    },
    headers,
  );

  let ecoWrittenTo: string | null = null;
  if (status >= 200 && status < 300 && data.ok === true && data.eco && typeof data.eco === 'object') {
    if (params.outPath !== '') {
      const targetOut = params.outPath ? path.resolve(params.outPath) : `${localFile.path}.eco`;
      fs.mkdirSync(path.dirname(targetOut), { recursive: true });
      fs.writeFileSync(targetOut, `${JSON.stringify(data.eco, null, 2)}\n`, 'utf8');
      ecoWrittenTo = targetOut;
    }
  }

  return {
    status,
    data,
    eco_written_to: ecoWrittenTo,
    local_file: localFile,
  };
}

export async function apiWorkflowStatus(
  config: ResolvedApiConfig,
  params?: { workflowId?: string; limit?: number },
): Promise<{
  status: number;
  data: Record<string, unknown>;
}> {
  const payload: Record<string, unknown> = {};
  if (params?.workflowId) payload.workflow_id = params.workflowId;
  if (typeof params?.limit === 'number') payload.limit = params.limit;
  return await postAgentEndpoint(config, 'agent-workflow-status', payload);
}
