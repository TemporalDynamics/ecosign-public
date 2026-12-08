/**
 * Offline-first verification and inspection engine for `@ecosign/cli`.
 *
 * Reuses EcoSign's canonical verification primitives (`verifyEcoV2`, `verifyEcoProofs`,
 * `deriveVerificationVerdict`) so CLI, MCP, desktop widget, and web verifiers stay
 * bit-for-bit aligned with zero duplicated cryptographic logic.
 */

import { createHash } from 'node:crypto';
import { createReadStream, readFileSync, statSync } from 'node:fs';
import { verifyEcoV2, type VerificationResult } from '../../verifier/src/index';
import { verifyEcoProofs, type EcoProofReport } from '../../verifier/src/proofs';
import {
  deriveVerificationVerdict,
  type VerdictBannerLevel,
  type VerificationVerdictView,
} from '../../verifier/src/verdictModel';

export const CLI_EXIT_CODES = {
  OK: 0,
  ERROR: 1,
  CAVEATS: 2,
  INVALID: 3,
  AUTH_OR_QUOTA: 4,
} as const;

export type FileHashResult = {
  path: string;
  size_bytes: number;
  sha256: string;
};

export type EcoFileMatchReport = {
  checked: boolean;
  file_path?: string;
  file_sha256?: string;
  matches: boolean | null;
  matched_field?: 'source_hash' | 'witness_hash' | 'signed_hash' | 'plaintext_commitment' | null;
};

export type OfflineVerificationOutput = {
  verdict: VerdictBannerLevel;
  exit_code: number;
  title: string;
  subtitle: string;
  eco_path?: string;
  artifact_status: VerificationResult['status'];
  file_check: EcoFileMatchReport;
  document: {
    source_hash: string | null;
    witness_hash: string | null;
    signed_hash: string | null;
  };
  institutional_signature: VerificationResult['institutional_signature'] | null;
  proofs: EcoProofReport['proofs'];
  signers: EcoProofReport['signers'];
  warnings: string[];
  errors: string[];
  verdict_view: VerificationVerdictView;
};

export type EcoInspectOutput = {
  eco_path: string;
  format: string;
  version: string | null;
  issued_at: string | null;
  document: {
    name: string | null;
    mime: string | null;
    source_hash: string | null;
    witness_hash: string | null;
    signed_hash: string | null;
  };
  has_institutional_signature: boolean;
  institutional_signature_alg: string | null;
  proofs_declared: string[];
  signers_count: number;
};

/**
 * Computes deterministic SHA-256 hex digest of a local file by streaming (low memory).
 * Never uploads or mutates the file.
 */
export async function hashFileSha256(filePath: string): Promise<FileHashResult> {
  const stats = statSync(filePath);
  if (!stats.isFile()) {
    throw new Error(`Not a regular file: ${filePath}`);
  }
  const hash = createHash('sha256');
  await new Promise<void>((resolve, reject) => {
    const stream = createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('error', reject);
    stream.on('end', () => resolve());
  });
  return {
    path: filePath,
    size_bytes: stats.size,
    sha256: hash.digest('hex'),
  };
}

export function loadEcoJsonFromFile(ecoPath: string): Record<string, unknown> {
  const raw = readFileSync(ecoPath, 'utf8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(
      `Invalid JSON in .eco file (${ecoPath}): ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Invalid .eco structure (${ecoPath}): root must be a JSON object`);
  }
  return parsed as Record<string, unknown>;
}

function asObj(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function asStr(value: unknown): string | null {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : null;
}

function splitPemBundle(pemText: string): string[] {
  const matches = pemText.match(
    /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g,
  );
  return matches ? matches.map((m) => m.trim()) : [];
}

function compareFileHash(
  fileSha256: string,
  syncResult: VerificationResult,
  ecoObj: Record<string, unknown>,
): EcoFileMatchReport {
  const target = fileSha256.toLowerCase();
  const candidates: Array<{
    field: NonNullable<EcoFileMatchReport['matched_field']>;
    hash?: string | null;
  }> = [
    { field: 'signed_hash', hash: syncResult.signed_hash },
    { field: 'witness_hash', hash: syncResult.witness_hash },
    { field: 'source_hash', hash: syncResult.source_hash },
    { field: 'plaintext_commitment', hash: syncResult.commitments?.plaintext?.hash },
    {
      field: 'witness_hash',
      hash: asStr(asObj(ecoObj['document'])?.['witness_hash']),
    },
    {
      field: 'source_hash',
      hash: asStr(asObj(ecoObj['document'])?.['source_hash']),
    },
  ];

  for (const c of candidates) {
    if (c.hash && c.hash.toLowerCase() === target) {
      return {
        checked: true,
        file_sha256: target,
        matches: true,
        matched_field: c.field,
      };
    }
  }

  return {
    checked: true,
    file_sha256: target,
    matches: false,
    matched_field: null,
  };
}

/**
 * Verifies an `.eco` object (and optional original file) 100% offline.
 */
export async function verifyEcoOffline(params: {
  eco: Record<string, unknown>;
  ecoPath?: string;
  originalFilePath?: string;
  trustedRootsPem?: string[];
  trustedRootsPath?: string;
}): Promise<OfflineVerificationOutput> {
  const trustedRoots = [...(params.trustedRootsPem ?? [])];
  if (params.trustedRootsPath) {
    const pemRaw = readFileSync(params.trustedRootsPath, 'utf8');
    trustedRoots.push(...splitPemBundle(pemRaw));
  }

  const syncResult = verifyEcoV2(params.eco);
  const proofReport = await verifyEcoProofs(params.eco, {
    trustedRootsPem: trustedRoots,
  });

  const errors: string[] = [];
  const warnings: string[] = [];

  if (syncResult.status === 'tampered') {
    errors.push(
      syncResult.hash_chain_mismatch
        ? `Artifact integrity failed (${syncResult.hash_chain_mismatch}).`
        : 'Artifact internal integrity check failed (tampered).',
    );
  } else if (syncResult.status === 'unknown') {
    errors.push('Unrecognized or malformed .eco artifact.');
  } else if (syncResult.status === 'incomplete') {
    warnings.push('Artifact is incomplete (missing witness or signed stage).');
  }

  if (syncResult.institutional_signature?.present) {
    if (syncResult.institutional_signature.valid === false) {
      const reason = syncResult.institutional_signature.reason ?? 'institutional_signature_invalid';
      if (
        reason === 'institutional_signature_key_not_trusted' ||
        reason === 'institutional_signature_key_revoked'
      ) {
        warnings.push(`Institutional signature trust policy warning: ${reason}.`);
      } else {
        errors.push(`Institutional signature invalid: ${reason}.`);
      }
    } else if (syncResult.institutional_signature.trusted === false) {
      warnings.push(
        'Institutional signature cryptographically valid against embedded key (no pinned trust store configured).',
      );
    }
  }

  let fileCheck: EcoFileMatchReport = { checked: false, matches: null, matched_field: null };
  let mismatchNote: string | null = null;
  if (params.originalFilePath) {
    const hashed = await hashFileSha256(params.originalFilePath);
    fileCheck = {
      ...compareFileHash(hashed.sha256, syncResult, params.eco),
      file_path: params.originalFilePath,
    };
    if (fileCheck.matches === false) {
      mismatchNote =
        'El archivo provisto no coincide con ninguna huella criptográfica registrada en el .eco.';
      errors.push('Original file SHA-256 does not match any hash recorded in the .eco artifact.');
    }
  }

  const isStructurallyValid =
    (syncResult.status === 'valid' || syncResult.status === 'incomplete') &&
    errors.length === 0 &&
    fileCheck.matches !== false &&
    !proofReport.any_invalid;

  const verdictView = deriveVerificationVerdict(
    {
      valid: isStructurallyValid,
      timestampValid: proofReport.proofs.tsa.state === 'verified',
      originalFileMatches: fileCheck.checked ? fileCheck.matches : null,
      warnings,
      errors,
      proofReport,
    },
    mismatchNote,
  );

  const exitCode =
    verdictView.banner.level === 'verified_full'
      ? CLI_EXIT_CODES.OK
      : verdictView.banner.level === 'verified_with_caveats'
        ? CLI_EXIT_CODES.CAVEATS
        : CLI_EXIT_CODES.INVALID;

  const docObj = asObj(params.eco['document']);
  return {
    verdict: verdictView.banner.level,
    exit_code: exitCode,
    title: verdictView.banner.title,
    subtitle: verdictView.banner.subtitle,
    ...(params.ecoPath ? { eco_path: params.ecoPath } : {}),
    artifact_status: syncResult.status,
    file_check: fileCheck,
    document: {
      source_hash: syncResult.source_hash ?? asStr(docObj?.['source_hash']) ?? null,
      witness_hash: syncResult.witness_hash ?? asStr(docObj?.['witness_hash']) ?? null,
      signed_hash: syncResult.signed_hash ?? null,
    },
    institutional_signature: syncResult.institutional_signature ?? null,
    proofs: proofReport.proofs,
    signers: proofReport.signers,
    warnings: verdictView.warnings,
    errors,
    verdict_view: verdictView,
  };
}

export function inspectEcoObject(eco: Record<string, unknown>, ecoPath: string): EcoInspectOutput {
  const doc = asObj(eco['document']);
  const source = asObj(eco['source']);
  const chain = asObj(eco['hash_chain']);
  const sig = asObj(eco['ecosign_signature']);
  const proofsRaw = Array.isArray(eco['proofs']) ? eco['proofs'] : [];
  const eventsRaw = Array.isArray(eco['events']) ? eco['events'] : [];

  const declaredProofs = new Set<string>();
  for (const p of proofsRaw) {
    const k = asStr(asObj(p)?.['kind']);
    if (k) declaredProofs.add(k);
  }
  for (const ev of eventsRaw) {
    const k = asStr(asObj(ev)?.['kind']);
    if (k?.startsWith('tsa')) declaredProofs.add('tsa');
    if (k?.startsWith('rekor')) declaredProofs.add('rekor');
    const net = asStr(asObj(asObj(ev)?.['anchor'])?.['network'] ?? asObj(asObj(ev)?.['payload'])?.['network']);
    if (net) declaredProofs.add(net);
  }

  const signersEvidence = Array.isArray(eco['signers_evidence'])
    ? eco['signers_evidence']
    : Array.isArray(eco['signers'])
      ? eco['signers']
      : [];

  return {
    eco_path: ecoPath,
    format: asStr(eco['format']) ?? 'eco',
    version: asStr(eco['version']) ?? asStr(eco['format_version']),
    issued_at: asStr(eco['issued_at']) ?? asStr(asObj(eco['timestamps'])?.['created_at']),
    document: {
      name: asStr(doc?.['name']) ?? asStr(source?.['name']),
      mime: asStr(doc?.['mime']) ?? asStr(source?.['mime']),
      source_hash: asStr(doc?.['source_hash']) ?? asStr(chain?.['source_hash']) ?? asStr(source?.['hash']),
      witness_hash: asStr(doc?.['witness_hash']) ?? asStr(chain?.['witness_hash']),
      signed_hash: asStr(chain?.['signed_hash']) ?? asStr(asObj(eco['signed'])?.['hash']),
    },
    has_institutional_signature: Boolean(sig),
    institutional_signature_alg: asStr(sig?.['alg']),
    proofs_declared: Array.from(declaredProofs).sort(),
    signers_count: signersEvidence.length,
  };
}
