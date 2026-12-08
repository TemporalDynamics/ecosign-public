/**
 * Offline cryptographic verification for Sigstore Rekor transparency log proofs (Lote A4).
 *
 * Pure + offline (zero network access):
 *  1. Commitment binding: entry.body.spec.content.payloadHash === sha256(canonical({ hash, type: 'ecosign.commitment.v2' }))
 *  2. RFC 6962 Merkle inclusion proof: SHA-256(0x00 || entryBodyBytes) + sibling hashes === rootHash
 *  3. Signed checkpoint consistency: checkpoint treeSize & rootHash match inclusionProof
 *  4. Rekor Signed Entry Timestamp (SET): ECDSA P-256 SHA-256 signature over canonical
 *     { body, integratedTime, logID, logIndex } against trusted Rekor log public key (keyed by logID).
 */

import {
  DEFAULT_REKOR_SET_VERIFIER_REGISTRY,
  derEcdsaToP1363,
  verifyRekorSetWithRegistry,
  type RekorSetVerifierRegistry,
  type RekorTrustedLogKey,
} from './cryptoRegistry';

export { derEcdsaToP1363 };

export const REKOR_COMMITMENT_STATEMENT_TYPE = 'ecosign.commitment.v2' as const;

/**
 * Algorithm-typed Rekor log trust store (keyed by logID = SHA-256(SPKI_DER)).
 * Ready for Sigstore's post-quantum / hybrid Rekor shards without rewriting verification.
 */
export const DEFAULT_REKOR_TRUSTED_LOGS: Record<string, RekorTrustedLogKey> = {
  c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d: {
    logId: 'c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d',
    alg: 'ecdsa-p256-sha256',
    publicKeyPem: [
      '-----BEGIN PUBLIC KEY-----',
      'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr',
      'kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==',
      '-----END PUBLIC KEY-----',
    ].join('\n'),
  },
};

/**
 * Well-known Sigstore public Rekor v1 log key (rekor.sigstore.dev), keyed by
 * logID = SHA-256(SPKI_DER). Safe across shard rotations: unknown logIDs are
 * never promoted to `verified` and honestly report `not_verifiable`.
 */
export const DEFAULT_REKOR_PUBLIC_KEYS_BY_LOG_ID: Record<string, string> = Object.fromEntries(
  Object.entries(DEFAULT_REKOR_TRUSTED_LOGS).map(([logId, entry]) => [logId, entry.publicKeyPem]),
);

export type RekorInclusionProofInput = {
  checkpoint?: string;
  hashes: string[];
  logIndex: number;
  rootHash: string;
  treeSize: number;
};

const HEX64 = /^[0-9a-f]{64}$/i;

function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, '');
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.toLowerCase();
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < clean.length; i += 2) {
    out[i / 2] = parseInt(clean.slice(i, i + 2), 16);
  }
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
  // Fresh copy guarantees a plain ArrayBuffer view compatible with jsdom/WebCrypto.
  const copy = new Uint8Array(data.length);
  copy.set(data);
  const digest = await crypto.subtle.digest('SHA-256', copy);
  return new Uint8Array(digest);
}

async function hashLeaf(leafBytes: Uint8Array): Promise<Uint8Array> {
  const prefixed = new Uint8Array(1 + leafBytes.length);
  prefixed[0] = 0x00;
  prefixed.set(leafBytes, 1);
  return await sha256Bytes(prefixed);
}

async function hashChildren(left: Uint8Array, right: Uint8Array): Promise<Uint8Array> {
  const prefixed = new Uint8Array(1 + left.length + right.length);
  prefixed[0] = 0x01;
  prefixed.set(left, 1);
  prefixed.set(right, 1 + left.length);
  return await sha256Bytes(prefixed);
}

/**
 * Compute expected canonical statement SHA-256 for `ecosign.commitment.v2`:
 * canonical JSON of `{ type: 'ecosign.commitment.v2', hash: witnessHash.toLowerCase() }`.
 */
export async function computeMinimalRekorStatementHash(witnessHashHex: string): Promise<string> {
  const normalized = witnessHashHex.trim().toLowerCase();
  const canonicalJson = JSON.stringify({
    hash: normalized,
    type: REKOR_COMMITMENT_STATEMENT_TYPE,
  });
  const digest = await sha256Bytes(new TextEncoder().encode(canonicalJson));
  return bytesToHex(digest);
}

/**
 * Verify that `entry_body_b64` decodes to a valid Rekor intoto entry whose
 * `spec.content.payloadHash` binds to `declaredWitnessHash` (for `ecosign.commitment.v2`)
 * and matches `declaredStatementHash` when present.
 */
export async function verifyRekorCommitmentInEntryBody(params: {
  entryBodyB64: string;
  declaredWitnessHash: string;
  declaredStatementHash?: string | null;
  declaredStatementType?: string | null;
}): Promise<{
  valid: boolean;
  reason?: string;
  bodyBytes?: Uint8Array;
  payloadHashHex?: string;
  commitmentVerified?: boolean;
}> {
  let bodyBytes: Uint8Array;
  let bodyObj: Record<string, unknown>;
  try {
    bodyBytes = base64ToBytes(params.entryBodyB64);
    const decodedText = new TextDecoder().decode(bodyBytes);
    const parsed = JSON.parse(decodedText);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { valid: false, reason: 'rekor_entry_body_not_object' };
    }
    bodyObj = parsed as Record<string, unknown>;
  } catch {
    return { valid: false, reason: 'rekor_entry_body_unparseable' };
  }

  const spec = bodyObj.spec as Record<string, unknown> | undefined;
  const content = spec?.content as Record<string, unknown> | undefined;
  const payloadHash = content?.payloadHash as Record<string, unknown> | undefined;
  const algo = typeof payloadHash?.algorithm === 'string' ? payloadHash.algorithm.toLowerCase() : '';
  const payloadHashHex = typeof payloadHash?.value === 'string' ? payloadHash.value.toLowerCase() : '';

  if (algo !== 'sha256' || !HEX64.test(payloadHashHex)) {
    return { valid: false, reason: 'rekor_entry_body_missing_payload_hash' };
  }

  if (
    params.declaredStatementHash &&
    HEX64.test(params.declaredStatementHash) &&
    params.declaredStatementHash.toLowerCase() !== payloadHashHex
  ) {
    return { valid: false, reason: 'rekor_statement_hash_mismatch' };
  }

  // For v2 minimal commitments (or when statement_type is unspecified on new proofs),
  // recompute sha256(canonical({ hash: witness_hash, type: 'ecosign.commitment.v2' }))
  // directly from declaredWitnessHash to cryptographically bind the Rekor leaf to the witness.
  const isV2Commitment =
    !params.declaredStatementType ||
    params.declaredStatementType === REKOR_COMMITMENT_STATEMENT_TYPE;

  if (isV2Commitment) {
    const expectedStatementHash = await computeMinimalRekorStatementHash(params.declaredWitnessHash);
    if (payloadHashHex !== expectedStatementHash) {
      return { valid: false, reason: 'rekor_commitment_mismatch' };
    }
    return { valid: true, bodyBytes, payloadHashHex, commitmentVerified: true };
  }

  return { valid: true, bodyBytes, payloadHashHex, commitmentVerified: false };
}

/**
 * Verify an RFC 6962 §2.1.3 / Trillian Merkle inclusion proof using BigInt indices
 * so large Rekor log indices (> 2^31) never overflow bitwise shifts.
 */
export async function verifyRfc6962InclusionProof(params: {
  leafBytes: Uint8Array;
  logIndex: number;
  treeSize: number;
  hashesHex: string[];
  expectedRootHashHex: string;
}): Promise<{ valid: boolean; computedRootHex?: string; reason?: string }> {
  const { leafBytes, logIndex, treeSize, hashesHex, expectedRootHashHex } = params;

  if (!Number.isSafeInteger(treeSize) || treeSize < 1) {
    return { valid: false, reason: 'rekor_invalid_tree_size' };
  }
  if (!Number.isSafeInteger(logIndex) || logIndex < 0 || logIndex >= treeSize) {
    return { valid: false, reason: 'rekor_invalid_log_index' };
  }
  if (!HEX64.test(expectedRootHashHex)) {
    return { valid: false, reason: 'rekor_invalid_root_hash' };
  }
  if (!Array.isArray(hashesHex)) {
    return { valid: false, reason: 'rekor_invalid_inclusion_hashes' };
  }
  for (const h of hashesHex) {
    if (typeof h !== 'string' || !HEX64.test(h)) {
      return { valid: false, reason: 'rekor_invalid_inclusion_hash_entry' };
    }
  }

  let fn = BigInt(logIndex);
  let sn = BigInt(treeSize - 1);
  let r = await hashLeaf(leafBytes);

  for (const siblingHex of hashesHex) {
    if (sn === 0n) {
      return { valid: false, reason: 'rekor_inclusion_proof_extra_hashes' };
    }
    const sibling = hexToBytes(siblingHex);
    if ((fn & 1n) === 1n || fn === sn) {
      r = await hashChildren(sibling, r);
      while (fn !== 0n && (fn & 1n) === 0n) {
        fn >>= 1n;
        sn >>= 1n;
      }
    } else {
      r = await hashChildren(r, sibling);
    }
    fn >>= 1n;
    sn >>= 1n;
  }

  if (sn !== 0n) {
    return { valid: false, reason: 'rekor_inclusion_proof_incomplete' };
  }

  const computedRootHex = bytesToHex(r);
  if (computedRootHex !== expectedRootHashHex.toLowerCase()) {
    return {
      valid: false,
      computedRootHex,
      reason: 'rekor_inclusion_proof_root_mismatch',
    };
  }

  return { valid: true, computedRootHex };
}

/**
 * Parse a Sigstore signed-note checkpoint and verify its treeSize and rootHash
 * match the inclusion proof.
 */
export function verifyRekorCheckpointConsistency(
  checkpoint: string,
  expectedTreeSize: number,
  expectedRootHashHex: string,
): { valid: boolean; origin?: string; reason?: string } {
  const splitIdx = checkpoint.indexOf('\n\n');
  const noteBody = splitIdx >= 0 ? checkpoint.slice(0, splitIdx) : checkpoint.trim();
  const lines = noteBody.split('\n');
  if (lines.length < 3) {
    return { valid: false, reason: 'rekor_checkpoint_malformed' };
  }

  const origin = lines[0].trim();
  const treeSizeParsed = Number(lines[1].trim());
  const rootB64 = lines[2].trim();

  if (!origin || !Number.isSafeInteger(treeSizeParsed) || treeSizeParsed !== expectedTreeSize) {
    return { valid: false, reason: 'rekor_checkpoint_tree_size_mismatch' };
  }

  try {
    const rootBytes = base64ToBytes(rootB64);
    if (rootBytes.length !== 32) {
      return { valid: false, reason: 'rekor_checkpoint_root_length_invalid' };
    }
    if (bytesToHex(rootBytes) !== expectedRootHashHex.toLowerCase()) {
      return { valid: false, reason: 'rekor_checkpoint_root_mismatch' };
    }
    return { valid: true, origin };
  } catch {
    return { valid: false, reason: 'rekor_checkpoint_root_unparseable' };
  }
}

function pemSpkiToBytes(pem: string): Uint8Array {
  const b64 = pem
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, '')
    .replace(/-----END [A-Z0-9 ]+-----/g, '')
    .replace(/\s+/g, '');
  return base64ToBytes(b64);
}

/**
 * Verify Rekor's Signed Entry Timestamp (SET) over the canonical JSON (RFC 8785)
 * of `{ body, integratedTime, logID, logIndex }`, dispatched through the Rekor
 * SET algorithm registry (defaults to `ecdsa-p256-sha256`).
 */
export async function verifyRekorSetSignature(params: {
  body: string;
  integratedTime: number;
  logID: string;
  logIndex: number;
  signedEntryTimestampB64: string;
  publicKeyPem: string;
  alg?: string;
  registry?: RekorSetVerifierRegistry;
}): Promise<{ valid: boolean; reason?: string }> {
  try {
    const spkiBytes = pemSpkiToBytes(params.publicKeyPem);
    const spkiCopy = new Uint8Array(spkiBytes.length);
    spkiCopy.set(spkiBytes);

    // Verify public key actually matches the claimed logID = SHA-256(SPKI_DER).
    const derivedLogId = bytesToHex(await sha256Bytes(spkiCopy));
    if (derivedLogId !== params.logID.toLowerCase()) {
      return { valid: false, reason: 'rekor_public_key_log_id_mismatch' };
    }

    const signatureBytes = base64ToBytes(params.signedEntryTimestampB64);

    // Keys are strictly in ASCII lexicographical order (RFC 8785 JCS).
    const canonicalPayload = JSON.stringify({
      body: params.body,
      integratedTime: params.integratedTime,
      logID: params.logID,
      logIndex: params.logIndex,
    });
    const payloadBytes = new TextEncoder().encode(canonicalPayload);
    const alg =
      params.alg ??
      DEFAULT_REKOR_TRUSTED_LOGS[params.logID.toLowerCase()]?.alg ??
      'ecdsa-p256-sha256';

    const result = await verifyRekorSetWithRegistry(
      alg,
      {
        payloadBytes,
        signatureBytes,
        publicKeySpkiBytes: spkiCopy,
      },
      params.registry ?? DEFAULT_REKOR_SET_VERIFIER_REGISTRY,
    );
    return result.valid ? { valid: true } : { valid: false, reason: result.reason };
  } catch {
    return { valid: false, reason: 'rekor_set_verification_error' };
  }
}
