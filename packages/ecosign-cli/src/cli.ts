/**
 * `@ecosign/cli` — Agentic, offline-first CLI entrypoint.
 *
 * Agentic design principles:
 * - `--json` outputs strictly machine-readable JSON on stdout (zero ANSI, zero spinners).
 * - Semantic exit codes: 0 = verified_full / OK, 2 = verified_with_caveats, 3 = invalid, 1 = error.
 * - Offline commands (`verify`, `hash`, `inspect`) never make network calls and never upload files.
 */

import {
  CLI_EXIT_CODES,
  hashFileSha256,
  inspectEcoObject,
  loadEcoJsonFromFile,
  verifyEcoOffline,
  type OfflineVerificationOutput,
} from './verifyEngine';
import {
  apiCertifyFile,
  apiWhoami,
  apiWorkflowStatus,
  clearCredentials,
  DEFAULT_ECOSIGN_API_URL,
  isValidApiKeyFormat,
  maskApiKey,
  normalizeApiUrl,
  resolveApiConfig,
  saveCredentials,
} from './apiClient';

const CLI_VERSION = '0.2.0';

type ParsedArgs = {
  command: string | null;
  positionals: string[];
  flags: Record<string, string | boolean>;
};

export function parseCliArgs(argv: string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--json' || arg === '-j') {
      flags.json = true;
    } else if (arg === '--help' || arg === '-h') {
      flags.help = true;
    } else if (arg === '--version' || arg === '-v') {
      flags.version = true;
    } else if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq !== -1) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith('-')) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positionals.push(arg);
    }
  }

  const command = positionals[0] ?? null;
  return { command, positionals: positionals.slice(1), flags };
}

function formatHelp(): string {
  return [
    `ecosign v${CLI_VERSION} — Offline-first evidence verifier & agentic CLI`,
    '',
    'Offline commands (zero network, zero file upload):',
    '  ecosign verify <artifact.eco> [--file <original>] [--trusted-roots <ca.pem>] [--json]',
    '  ecosign hash <file> [--json]',
    '  ecosign inspect <artifact.eco> [--json]',
    '',
    'Workspace API commands (scoped API key, hash-only):',
    '  ecosign login --api-key <es_live_...> [--api-url <url>] [--no-verify] [--json]',
    '  ecosign logout [--json]',
    '  ecosign whoami [--json]',
    '  ecosign certify <file> [--out <artifact.eco>] [--idempotency-key <key>] [--json]',
    '  ecosign status [<workflow_id>] [--limit <n>] [--json]',
    '',
    'Exit codes:',
    '  0  verified_full / OK',
    '  2  verified_with_caveats (artifact intact, one or more external proofs pending/unverified)',
    '  3  invalid / tampered / file hash mismatch',
    '  1  usage, auth, quota, or I/O error',
    '',
    'Examples:',
    '  ecosign verify contract.eco --file contract.pdf --json',
    '  ecosign certify contract.pdf --idempotency-key req-001 --json',
    '  ecosign status --json',
  ].join('\n');
}

function formatHumanVerification(out: OfflineVerificationOutput): string {
  const lines: string[] = [];
  const tag =
    out.verdict === 'verified_full'
      ? '[VERIFIED_FULL]'
      : out.verdict === 'verified_with_caveats'
        ? '[VERIFIED_WITH_CAVEATS]'
        : '[INVALID]';
  lines.push(`${tag} ${out.title}`);
  lines.push(out.subtitle);
  if (out.file_check.checked) {
    lines.push(
      `File check: ${out.file_check.matches ? `MATCH (${out.file_check.matched_field})` : 'MISMATCH'} (${out.file_check.file_sha256})`,
    );
  }
  lines.push('Proofs:');
  for (const row of out.verdict_view.proofRows) {
    lines.push(`  - ${row.kind}: ${row.state} (${row.badgeLabel}) — ${row.detail}`);
  }
  if (out.warnings.length > 0) {
    lines.push('Warnings:');
    for (const w of out.warnings) lines.push(`  ! ${w}`);
  }
  if (out.errors.length > 0) {
    lines.push('Errors:');
    for (const e of out.errors) lines.push(`  x ${e}`);
  }
  return lines.join('\n');
}

export async function runCli(argv: string[]): Promise<{
  exitCode: number;
  stdout: string;
  stderr: string;
}> {
  const parsed = parseCliArgs(argv);
  const jsonMode = Boolean(parsed.flags.json);

  if (parsed.flags.version) {
    return {
      exitCode: CLI_EXIT_CODES.OK,
      stdout: jsonMode ? JSON.stringify({ version: CLI_VERSION }) : `ecosign ${CLI_VERSION}`,
      stderr: '',
    };
  }

  if (parsed.flags.help || !parsed.command || parsed.command === 'help') {
    return {
      exitCode: CLI_EXIT_CODES.OK,
      stdout: formatHelp(),
      stderr: '',
    };
  }

  try {
    if (parsed.command === 'hash') {
      const targetFile = parsed.positionals[0];
      if (!targetFile) {
        return {
          exitCode: CLI_EXIT_CODES.ERROR,
          stdout: jsonMode ? JSON.stringify({ ok: false, error: 'missing_file_argument' }) : '',
          stderr: jsonMode ? '' : 'Usage: ecosign hash <file> [--json]',
        };
      }
      const res = await hashFileSha256(targetFile);
      return {
        exitCode: CLI_EXIT_CODES.OK,
        stdout: jsonMode ? JSON.stringify({ ok: true, ...res }) : `${res.sha256}  ${res.path}`,
        stderr: '',
      };
    }

    if (parsed.command === 'inspect') {
      const ecoPath = parsed.positionals[0];
      if (!ecoPath) {
        return {
          exitCode: CLI_EXIT_CODES.ERROR,
          stdout: jsonMode ? JSON.stringify({ ok: false, error: 'missing_eco_argument' }) : '',
          stderr: jsonMode ? '' : 'Usage: ecosign inspect <artifact.eco> [--json]',
        };
      }
      const eco = loadEcoJsonFromFile(ecoPath);
      const summary = inspectEcoObject(eco, ecoPath);
      return {
        exitCode: CLI_EXIT_CODES.OK,
        stdout: jsonMode
          ? JSON.stringify({ ok: true, ...summary })
          : [
              `File: ${summary.eco_path}`,
              `Format: ${summary.format} (${summary.version ?? 'unknown'})`,
              `Issued at: ${summary.issued_at ?? 'n/a'}`,
              `Document: ${summary.document.name ?? 'n/a'} (${summary.document.mime ?? 'n/a'})`,
              `Source SHA-256: ${summary.document.source_hash ?? 'n/a'}`,
              `Witness SHA-256: ${summary.document.witness_hash ?? 'n/a'}`,
              `Institutional signature: ${summary.has_institutional_signature ? summary.institutional_signature_alg ?? 'present' : 'absent'}`,
              `Declared proofs: ${summary.proofs_declared.join(', ') || 'none'}`,
              `Signers recorded: ${summary.signers_count}`,
            ].join('\n'),
        stderr: '',
      };
    }

    if (parsed.command === 'verify') {
      const ecoPath = parsed.positionals[0];
      if (!ecoPath) {
        return {
          exitCode: CLI_EXIT_CODES.ERROR,
          stdout: jsonMode ? JSON.stringify({ ok: false, error: 'missing_eco_argument' }) : '',
          stderr: jsonMode
            ? ''
            : 'Usage: ecosign verify <artifact.eco> [--file <original>] [--trusted-roots <ca.pem>] [--json]',
        };
      }
      const eco = loadEcoJsonFromFile(ecoPath);
      const originalFilePath =
        typeof parsed.flags.file === 'string' ? parsed.flags.file : undefined;
      const trustedRootsPath =
        typeof parsed.flags['trusted-roots'] === 'string'
          ? parsed.flags['trusted-roots']
          : undefined;

      const origWarn = console.warn;
      if (jsonMode) {
        // Structured warnings are returned inside the JSON `warnings` array; keep stderr quiet in --json mode.
        console.warn = () => {};
      }
      let result: OfflineVerificationOutput;
      try {
        result = await verifyEcoOffline({
          eco,
          ecoPath,
          originalFilePath,
          trustedRootsPath,
        });
      } finally {
        console.warn = origWarn;
      }

      return {
        exitCode: result.exit_code,
        stdout: jsonMode ? JSON.stringify(result) : formatHumanVerification(result),
        stderr: '',
      };
    }

    if (parsed.command === 'login') {
      const apiKey =
        (typeof parsed.flags['api-key'] === 'string' ? parsed.flags['api-key'] : '') ||
        (process.env.ECOSIGN_API_KEY ?? '');
      if (!apiKey.trim()) {
        return {
          exitCode: CLI_EXIT_CODES.ERROR,
          stdout: jsonMode ? JSON.stringify({ ok: false, error: 'missing_api_key' }) : '',
          stderr: jsonMode ? '' : 'Usage: ecosign login --api-key <es_live_...> [--api-url <url>] [--json]',
        };
      }
      if (!isValidApiKeyFormat(apiKey)) {
        return {
          exitCode: CLI_EXIT_CODES.ERROR,
          stdout: jsonMode ? JSON.stringify({ ok: false, error: 'invalid_api_key_format' }) : '',
          stderr: jsonMode
            ? ''
            : 'Invalid API key format (expected es_live_<64 hex> or es_test_<64 hex>).',
        };
      }
      const apiUrl = normalizeApiUrl(
        (typeof parsed.flags['api-url'] === 'string' ? parsed.flags['api-url'] : '') ||
          process.env.ECOSIGN_API_URL ||
          DEFAULT_ECOSIGN_API_URL,
      );

      let whoamiData: Record<string, unknown> | null = null;
      if (!parsed.flags['no-verify']) {
        const check = await apiWhoami({ apiKey: apiKey.trim(), apiUrl, source: 'flag' });
        if (check.status < 200 || check.status >= 300 || !check.data.ok) {
          return {
            exitCode: CLI_EXIT_CODES.ERROR,
            stdout: jsonMode
              ? JSON.stringify({ ok: false, status: check.status, ...check.data })
              : '',
            stderr: jsonMode
              ? ''
              : `Login verification failed (${check.status}): ${String(check.data.error ?? 'unauthorized')}`,
          };
        }
        whoamiData = check.data;
      }

      const saved = saveCredentials({ apiKey: apiKey.trim(), apiUrl });
      const payload = {
        ok: true,
        saved_to: saved.path,
        key_prefix: saved.key_prefix,
        api_url: saved.api_url,
        ...(whoamiData ? { workspace_id: whoamiData.workspace_id, key: whoamiData.key } : {}),
      };
      return {
        exitCode: CLI_EXIT_CODES.OK,
        stdout: jsonMode
          ? JSON.stringify(payload)
          : `Saved credentials (${maskApiKey(apiKey.trim())}) to ${saved.path}`,
        stderr: '',
      };
    }

    if (parsed.command === 'logout') {
      const removed = clearCredentials();
      return {
        exitCode: CLI_EXIT_CODES.OK,
        stdout: jsonMode
          ? JSON.stringify({ ok: true, ...removed })
          : removed.removed
            ? `Removed credentials at ${removed.path}`
            : `No saved credentials found at ${removed.path}`,
        stderr: '',
      };
    }

    if (parsed.command === 'whoami') {
      const config = resolveApiConfig({
        apiKey: typeof parsed.flags['api-key'] === 'string' ? parsed.flags['api-key'] : undefined,
        apiUrl: typeof parsed.flags['api-url'] === 'string' ? parsed.flags['api-url'] : undefined,
      });
      const res = await apiWhoami(config);
      if (res.status < 200 || res.status >= 300 || !res.data.ok) {
        return {
          exitCode: CLI_EXIT_CODES.ERROR,
          stdout: jsonMode ? JSON.stringify({ ok: false, status: res.status, ...res.data }) : '',
          stderr: jsonMode
            ? ''
            : `Authentication failed (${res.status}): ${String(res.data.error ?? 'unauthorized')}`,
        };
      }
      const keyInfo = (res.data.key ?? {}) as Record<string, unknown>;
      return {
        exitCode: CLI_EXIT_CODES.OK,
        stdout: jsonMode
          ? JSON.stringify({ ...res.data, auth_source: config.source })
          : [
              `Workspace: ${String(res.data.workspace_id ?? 'n/a')}`,
              `Key: ${String(keyInfo.name ?? 'n/a')} (${String(keyInfo.key_prefix ?? 'n/a')}...)`,
              `Actor: ${String(keyInfo.actor_type ?? 'agent')}`,
              `Scopes: ${Array.isArray(keyInfo.scopes) ? keyInfo.scopes.join(', ') : 'none'}`,
              `Auth source: ${config.source}`,
            ].join('\n'),
        stderr: '',
      };
    }

    if (parsed.command === 'certify') {
      const filePath = parsed.positionals[0];
      if (!filePath) {
        return {
          exitCode: CLI_EXIT_CODES.ERROR,
          stdout: jsonMode ? JSON.stringify({ ok: false, error: 'missing_file_argument' }) : '',
          stderr: jsonMode
            ? ''
            : 'Usage: ecosign certify <file> [--out <artifact.eco>] [--idempotency-key <key>] [--json]',
        };
      }
      const config = resolveApiConfig({
        apiKey: typeof parsed.flags['api-key'] === 'string' ? parsed.flags['api-key'] : undefined,
        apiUrl: typeof parsed.flags['api-url'] === 'string' ? parsed.flags['api-url'] : undefined,
      });
      const outPath = typeof parsed.flags.out === 'string' ? parsed.flags.out : undefined;
      const documentName = typeof parsed.flags.name === 'string' ? parsed.flags.name : undefined;
      const documentMime = typeof parsed.flags.mime === 'string' ? parsed.flags.mime : undefined;
      const idempotencyKey =
        typeof parsed.flags['idempotency-key'] === 'string'
          ? parsed.flags['idempotency-key']
          : undefined;

      const res = await apiCertifyFile(config, {
        filePath,
        outPath,
        documentName,
        documentMime,
        idempotencyKey,
      });

      if (res.status < 200 || res.status >= 300 || !res.data.ok) {
        return {
          exitCode: CLI_EXIT_CODES.ERROR,
          stdout: jsonMode
            ? JSON.stringify({ ok: false, status: res.status, ...res.data })
            : '',
          stderr: jsonMode
            ? ''
            : `Certification failed (${res.status}): ${String(res.data.error ?? 'request_failed')}`,
        };
      }

      const payload = {
        ...res.data,
        eco_path: res.eco_written_to,
        local_file: res.local_file,
      };
      return {
        exitCode: CLI_EXIT_CODES.OK,
        stdout: jsonMode
          ? JSON.stringify(payload)
          : [
              `Certified (hash-only): ${res.local_file.path}`,
              `SHA-256: ${res.local_file.sha256}`,
              `Document entity: ${String(res.data.document_entity_id ?? 'n/a')}`,
              `Issued at: ${String(res.data.issued_at ?? 'n/a')}`,
              `Institutionally signed: ${Boolean(res.data.institutionally_signed)}`,
              `Saved .eco: ${res.eco_written_to ?? 'not written'}`,
            ].join('\n'),
        stderr: '',
      };
    }

    if (parsed.command === 'status') {
      const workflowId = parsed.positionals[0] || undefined;
      const rawLimit =
        typeof parsed.flags.limit === 'string' ? Number(parsed.flags.limit) : undefined;
      const config = resolveApiConfig({
        apiKey: typeof parsed.flags['api-key'] === 'string' ? parsed.flags['api-key'] : undefined,
        apiUrl: typeof parsed.flags['api-url'] === 'string' ? parsed.flags['api-url'] : undefined,
      });
      const res = await apiWorkflowStatus(config, {
        workflowId,
        limit: Number.isFinite(rawLimit) ? rawLimit : undefined,
      });
      if (res.status < 200 || res.status >= 300 || !res.data.ok) {
        return {
          exitCode: CLI_EXIT_CODES.ERROR,
          stdout: jsonMode ? JSON.stringify({ ok: false, status: res.status, ...res.data }) : '',
          stderr: jsonMode
            ? ''
            : `Status request failed (${res.status}): ${String(res.data.error ?? 'request_failed')}`,
        };
      }

      if (jsonMode) {
        return {
          exitCode: CLI_EXIT_CODES.OK,
          stdout: JSON.stringify(res.data),
          stderr: '',
        };
      }

      if (res.data.workflow && typeof res.data.workflow === 'object') {
        const wf = res.data.workflow as Record<string, unknown>;
        const signers = Array.isArray(wf.signers) ? (wf.signers as Array<Record<string, unknown>>) : [];
        const lines = [
          `Workflow: ${String(wf.id)}`,
          `Title: ${String(wf.title ?? wf.original_filename ?? 'n/a')}`,
          `Status: ${String(wf.status ?? 'unknown')}`,
          `Signers (${signers.length}):`,
          ...signers.map(
            (s) =>
              `  #${String(s.signing_order ?? '?')} ${String(s.email ?? 'n/a')} — ${String(s.status ?? 'unknown')}${s.signed_at ? ` (signed ${String(s.signed_at)})` : ''}`,
          ),
        ];
        return { exitCode: CLI_EXIT_CODES.OK, stdout: lines.join('\n'), stderr: '' };
      }

      const list = Array.isArray(res.data.workflows)
        ? (res.data.workflows as Array<Record<string, unknown>>)
        : [];
      const lines =
        list.length === 0
          ? ['No workflows found in this workspace.']
          : list.map(
              (w) =>
                `${String(w.id)}  [${String(w.status ?? 'unknown')}]  ${String(w.title ?? w.original_filename ?? 'untitled')}`,
            );
      return { exitCode: CLI_EXIT_CODES.OK, stdout: lines.join('\n'), stderr: '' };
    }

    return {
      exitCode: CLI_EXIT_CODES.ERROR,
      stdout: jsonMode
        ? JSON.stringify({ ok: false, error: 'unknown_command', command: parsed.command })
        : '',
      stderr: jsonMode ? '' : `Unknown command: ${parsed.command}\n\n${formatHelp()}`,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      exitCode: CLI_EXIT_CODES.ERROR,
      stdout: jsonMode ? JSON.stringify({ ok: false, error: message }) : '',
      stderr: jsonMode ? '' : `Error: ${message}`,
    };
  }
}

// Run when invoked directly as a CLI binary
const isDirectExecution =
  typeof process !== 'undefined' &&
  Array.isArray(process.argv) &&
  process.argv[1] &&
  (process.argv[1].endsWith('ecosign.mjs') || process.argv[1].endsWith('cli.ts'));

if (isDirectExecution) {
  runCli(process.argv.slice(2)).then(({ exitCode, stdout, stderr }) => {
    if (stdout) process.stdout.write(`${stdout}\n`);
    if (stderr) process.stderr.write(`${stderr}\n`);
    process.exit(exitCode);
  });
}
