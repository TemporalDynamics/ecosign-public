/**
 * `@ecosign/mcp` — Official offline-first MCP stdio server for EcoSign.
 *
 * Transport: JSON-RPC 2.0 over newline-delimited stdio (stdout strictly reserved for JSON-RPC frames).
 * Reuses EcoSign's canonical verification engine (`packages/ecosign-cli/src/verifyEngine.ts`)
 * and scoped API client (`packages/ecosign-cli/src/apiClient.ts`) with zero duplicated crypto.
 */

import readline from 'node:readline';
import {
  hashFileSha256,
  inspectEcoObject,
  loadEcoJsonFromFile,
  verifyEcoOffline,
  type OfflineVerificationOutput,
} from '../../ecosign-cli/src/verifyEngine';
import {
  apiCertifyFile,
  apiWhoami,
  apiWorkflowStatus,
  resolveApiConfig,
} from '../../ecosign-cli/src/apiClient';
import { VERIFY_VIEWER_HTML, VERIFY_VIEWER_RESOURCE_URI } from './viewerHtml';

const SERVER_NAME = 'ecosign-mcp';
const SERVER_VERSION = '0.1.0';
const DEFAULT_PROTOCOL_VERSION = '2025-06-18';

type JsonRpcId = string | number | null;

type JsonRpcRequest = {
  jsonrpc?: string;
  id?: JsonRpcId;
  method: string;
  params?: Record<string, unknown>;
};

type JsonRpcResponse = {
  jsonrpc: '2.0';
  id: JsonRpcId;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
};

export const MCP_TOOLS = [
  {
    name: 'verify_eco',
    title: 'Verify EcoSign .eco Artifact (Offline)',
    description:
      'Cryptographically verifies an EcoSign .eco evidence certificate 100% offline (zero network, zero file upload). Optionally checks a local original document SHA-256 and a TSA CA PEM bundle. Returns an honest 3-tier verdict: verified_full, verified_with_caveats, or invalid.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['eco_path'],
      properties: {
        eco_path: {
          type: 'string',
          description: 'Absolute or relative path to the .eco JSON certificate file on disk.',
        },
        file_path: {
          type: 'string',
          description: 'Optional path to the local original document to compare SHA-256 against the .eco commitments.',
        },
        trusted_roots_path: {
          type: 'string',
          description: 'Optional path to a PEM bundle of trusted TSA CA root certificates for offline RFC 3161 chain verification.',
        },
      },
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      openWorldHint: false,
    },
    _meta: {
      ui: {
        resourceUri: VERIFY_VIEWER_RESOURCE_URI,
      },
    },
  },
  {
    name: 'hash_file',
    title: 'Hash Local File (SHA-256, Offline)',
    description:
      'Computes the deterministic streaming SHA-256 hex digest and byte size of any local file 100% offline without uploading its contents.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['file_path'],
      properties: {
        file_path: {
          type: 'string',
          description: 'Path to the local file to hash.',
        },
      },
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: 'inspect_eco',
    title: 'Inspect .eco Metadata (Offline)',
    description:
      'Inspects an EcoSign .eco certificate offline and summarizes its format version, issuance timestamp, document hashes, institutional signature algorithm, declared external proofs, and signers count.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['eco_path'],
      properties: {
        eco_path: {
          type: 'string',
          description: 'Path to the .eco certificate file on disk.',
        },
      },
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: 'certify_file',
    title: 'Certify Local File (Hash-Only)',
    description:
      'Certifies a local file with EcoSign in hash-only mode: computes SHA-256 locally so file bytes NEVER leave the machine, consumes 1 workspace agreement credit (enforcing plan/billing limits), supports Idempotency-Key retries, and saves the signed .eco certificate to disk. Requires a scoped workspace API key with certify:write.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['file_path'],
      properties: {
        file_path: {
          type: 'string',
          description: 'Path to the local file to certify (hashed locally; never uploaded).',
        },
        out_path: {
          type: 'string',
          description: 'Optional destination path for the generated .eco file (defaults to <file_path>.eco).',
        },
        document_name: {
          type: 'string',
          description: 'Optional display name recorded in the certificate (defaults to file basename).',
        },
        document_mime: {
          type: 'string',
          description: 'Optional MIME type (auto-detected from file extension when omitted).',
        },
        idempotency_key: {
          type: 'string',
          description: 'Recommended unique Idempotency-Key to make retries safe against double-billing.',
        },
      },
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
  },
  {
    name: 'get_workflow_status',
    title: 'Get Signature Workflow Status',
    description:
      'Lists recent signature workflows in the authenticated workspace or inspects a specific workflow and its signers (sanitized: never exposes access tokens or wrapped keys). Requires a scoped workspace API key with workflow:read.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        workflow_id: {
          type: 'string',
          description: 'Optional UUID of a specific workflow to inspect with its signer progress.',
        },
        limit: {
          type: 'number',
          description: 'Optional max workflows to list when workflow_id is omitted (1–50, default 20).',
        },
      },
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      openWorldHint: true,
    },
  },
  {
    name: 'whoami',
    title: 'Inspect Active EcoSign API Key & Credits',
    description:
      'Verifies the configured EcoSign scoped API key (from ECOSIGN_API_KEY or ~/.config/ecosign/credentials.json) and returns workspace ID, key prefix, scopes, actor type, and workspace credit balance.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {},
    },
    annotations: {
      readOnlyHint: true,
      idempotentHint: true,
      openWorldHint: true,
    },
  },
] as const;

export const MCP_RESOURCES = [
  {
    uri: VERIFY_VIEWER_RESOURCE_URI,
    name: 'EcoSign Verification Viewer',
    description: 'Interactive offline .eco verification verdict card (MCP App UI).',
    mimeType: 'text/html;profile=mcp-app',
    _meta: {
      ui: {
        prefersBorder: false,
      },
    },
  },
] as const;

function okToolResult(structured: Record<string, unknown>, textSummary?: string) {
  return {
    content: [
      {
        type: 'text',
        text: textSummary ?? JSON.stringify(structured, null, 2),
      },
    ],
    structuredContent: structured,
  };
}

function errToolResult(error: string, details?: Record<string, unknown>) {
  const payload = { ok: false, error, ...(details ?? {}) };
  return {
    isError: true,
    content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
    structuredContent: payload,
  };
}

async function callTool(name: string, args: Record<string, unknown>) {
  try {
    if (name === 'hash_file') {
      const filePath = typeof args.file_path === 'string' ? args.file_path.trim() : '';
      if (!filePath) return errToolResult('file_path is required');
      const res = await hashFileSha256(filePath);
      return okToolResult({ ok: true, ...res });
    }

    if (name === 'inspect_eco') {
      const ecoPath = typeof args.eco_path === 'string' ? args.eco_path.trim() : '';
      if (!ecoPath) return errToolResult('eco_path is required');
      const eco = loadEcoJsonFromFile(ecoPath);
      const summary = inspectEcoObject(eco, ecoPath);
      return okToolResult({ ok: true, ...summary });
    }

    if (name === 'verify_eco') {
      const ecoPath = typeof args.eco_path === 'string' ? args.eco_path.trim() : '';
      if (!ecoPath) return errToolResult('eco_path is required');
      const eco = loadEcoJsonFromFile(ecoPath);
      const filePath =
        typeof args.file_path === 'string' && args.file_path.trim()
          ? args.file_path.trim()
          : undefined;
      const trustedRootsPath =
        typeof args.trusted_roots_path === 'string' && args.trusted_roots_path.trim()
          ? args.trusted_roots_path.trim()
          : undefined;

      // Never allow console.warn to write non-JSON-RPC noise to stdout/stderr unexpectedly
      const origWarn = console.warn;
      console.warn = () => {};
      let result: OfflineVerificationOutput;
      try {
        result = await verifyEcoOffline({
          eco,
          ecoPath,
          originalFilePath: filePath,
          trustedRootsPath,
        });
      } finally {
        console.warn = origWarn;
      }

      const structured = result as unknown as Record<string, unknown>;
      return okToolResult(structured);
    }

    if (name === 'whoami') {
      const config = resolveApiConfig();
      const res = await apiWhoami(config);
      if (res.status < 200 || res.status >= 300 || !res.data.ok) {
        return errToolResult(String(res.data.error ?? 'whoami_failed'), {
          status: res.status,
          ...res.data,
        });
      }
      return okToolResult({ ...res.data, auth_source: config.source });
    }

    if (name === 'certify_file') {
      const filePath = typeof args.file_path === 'string' ? args.file_path.trim() : '';
      if (!filePath) return errToolResult('file_path is required');
      const config = resolveApiConfig();
      const res = await apiCertifyFile(config, {
        filePath,
        outPath: typeof args.out_path === 'string' ? args.out_path.trim() : undefined,
        documentName:
          typeof args.document_name === 'string' ? args.document_name.trim() : undefined,
        documentMime:
          typeof args.document_mime === 'string' ? args.document_mime.trim() : undefined,
        idempotencyKey:
          typeof args.idempotency_key === 'string' ? args.idempotency_key.trim() : undefined,
      });
      if (res.status < 200 || res.status >= 300 || !res.data.ok) {
        return errToolResult(String(res.data.error ?? 'certify_failed'), {
          status: res.status,
          ...res.data,
        });
      }
      return okToolResult({
        ...res.data,
        eco_path: res.eco_written_to,
        local_file: res.local_file,
      });
    }

    if (name === 'get_workflow_status') {
      const config = resolveApiConfig();
      const workflowId =
        typeof args.workflow_id === 'string' && args.workflow_id.trim()
          ? args.workflow_id.trim()
          : undefined;
      const limit = typeof args.limit === 'number' && Number.isFinite(args.limit) ? args.limit : undefined;
      const res = await apiWorkflowStatus(config, { workflowId, limit });
      if (res.status < 200 || res.status >= 300 || !res.data.ok) {
        return errToolResult(String(res.data.error ?? 'workflow_status_failed'), {
          status: res.status,
          ...res.data,
        });
      }
      return okToolResult(res.data);
    }

    return errToolResult(`Unknown tool: ${name}`);
  } catch (err) {
    return errToolResult(err instanceof Error ? err.message : String(err));
  }
}

export async function handleJsonRpcRequest(
  req: JsonRpcRequest,
): Promise<JsonRpcResponse | null> {
  const isNotification = req.id === undefined;
  const id: JsonRpcId = req.id ?? null;

  if (req.method === 'notifications/initialized' || req.method === 'notifications/cancelled') {
    return null;
  }

  if (req.method === 'initialize') {
    const requestedVersion =
      typeof req.params?.protocolVersion === 'string' && req.params.protocolVersion.trim()
        ? req.params.protocolVersion.trim()
        : DEFAULT_PROTOCOL_VERSION;
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: requestedVersion,
        capabilities: {
          tools: { listChanged: false },
          resources: { subscribe: false, listChanged: false },
        },
        serverInfo: {
          name: SERVER_NAME,
          version: SERVER_VERSION,
        },
      },
    };
  }

  if (req.method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (req.method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: MCP_TOOLS } };
  }

  if (req.method === 'tools/call') {
    const toolName = typeof req.params?.name === 'string' ? req.params.name : '';
    const toolArgs =
      req.params?.arguments && typeof req.params.arguments === 'object'
        ? (req.params.arguments as Record<string, unknown>)
        : {};
    if (!toolName) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32602, message: 'Invalid params: tool name is required' },
      };
    }
    const result = await callTool(toolName, toolArgs);
    return { jsonrpc: '2.0', id, result };
  }

  if (req.method === 'resources/list') {
    return { jsonrpc: '2.0', id, result: { resources: MCP_RESOURCES } };
  }

  if (req.method === 'resources/read') {
    const uri = typeof req.params?.uri === 'string' ? req.params.uri : '';
    if (uri === VERIFY_VIEWER_RESOURCE_URI) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          contents: [
            {
              uri: VERIFY_VIEWER_RESOURCE_URI,
              mimeType: 'text/html;profile=mcp-app',
              text: VERIFY_VIEWER_HTML,
            },
          ],
        },
      };
    }
    return {
      jsonrpc: '2.0',
      id,
      error: { code: -32002, message: `Resource not found: ${uri}` },
    };
  }

  if (isNotification) return null;
  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${req.method}` },
  };
}

export function startStdioServer(): void {
  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  rl.on('line', (rawLine) => {
    const line = rawLine.trim();
    if (!line) return;
    let parsed: JsonRpcRequest;
    try {
      parsed = JSON.parse(line) as JsonRpcRequest;
    } catch {
      const parseErr: JsonRpcResponse = {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error: invalid JSON' },
      };
      process.stdout.write(`${JSON.stringify(parseErr)}\n`);
      return;
    }

    handleJsonRpcRequest(parsed)
      .then((response) => {
        if (response !== null) {
          process.stdout.write(`${JSON.stringify(response)}\n`);
        }
      })
      .catch((err) => {
        if (parsed.id !== undefined) {
          const internalErr: JsonRpcResponse = {
            jsonrpc: '2.0',
            id: parsed.id,
            error: {
              code: -32603,
              message: err instanceof Error ? err.message : String(err),
            },
          };
          process.stdout.write(`${JSON.stringify(internalErr)}\n`);
        }
      });
  });
}

const isDirectExecution =
  typeof process !== 'undefined' &&
  Array.isArray(process.argv) &&
  process.argv[1] &&
  (process.argv[1].endsWith('ecosign-mcp.mjs') || process.argv[1].endsWith('server.ts'));

if (isDirectExecution) {
  startStdioServer();
}
