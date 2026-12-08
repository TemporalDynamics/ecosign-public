// ECO v2 — external proof report (THE EVIDENCE, Fase 2).
//
// verifyEcoV2() answers "is the artifact internally consistent / not tampered". It never looked at what the
// external proofs (TSA, Rekor, Polygon, Bitcoin) actually prove. This module reports, per proof, one of:
//
//   verified       a cryptographic check was executed here and passed (see verified_properties)
//   invalid        the artifact contradicts the proof (e.g. TSA imprint != declared hash, unparseable token)
//   pending        submitted, not yet confirmed (asynchronous: NOT an error)
//   failed         the provider reported failure
//   not_verifiable the ECO declares it, but this verifier cannot (or did not) check it
//   absent         the ECO carries no such proof
//
// "confirmed" in the ECO is a declaration by the issuer. It is never promoted to `verified` without a check.
// No network access happens here; no external confirmation is ever simulated.


import {
  DEFAULT_REKOR_PUBLIC_KEYS_BY_LOG_ID,
  verifyRekorCheckpointConsistency,
  verifyRekorCommitmentInEntryBody,
  verifyRekorSetSignature,
  verifyRfc6962InclusionProof,
} from './rekorVerifier';
import { verifyDetachedOtsProofOffline } from './otsVerifier';

export type BitcoinHeaderVerifier = (
  blockHeight: number,
  expectedMerkleRootHex: string,
) => Promise<{ valid: boolean; blockHash?: string; blockTime?: string }>;

export type ProofKind = 'tsa' | 'rekor' | 'polygon' | 'bitcoin';
export type ProofState = 'verified' | 'invalid' | 'pending' | 'failed' | 'not_verifiable' | 'absent';

export type ProofReport = {
  kind: ProofKind;
  state: ProofState;
  reason?: string;
  ref?: string | null;
  declared_witness_hash?: string | null;
  /** false when the proof seals/anchors a hash other than the certificate's current witness (e.g. an earlier signing stage). */
  covers_current_witness?: boolean;
  gen_time?: string;
  verified_properties: string[];
  unverified_properties: string[];
};

export type TsaCheck = {
  hashMatches: boolean | null;
  signatureVerified: boolean;
  trustChainVerified?: boolean;
  timestamp?: string;
  /** token was a simulated/mock structure, not a real RFC 3161 token */
  simulated?: boolean;
  errors?: string[];
};
export type TsaVerifier = (tokenB64: string, expectedHashHex: string) => Promise<TsaCheck>;

export type SignersCompleteness = {
  state: 'complete_by_declaration' | 'incomplete' | 'unknown';
  expected?: number;
  present: number;
  reason?: string;
};

export type EcoProofReport = {
  proofs: Record<ProofKind, ProofReport>;
  signers: SignersCompleteness;
  /** true if at least one proof contradicts the artifact */
  any_invalid: boolean;
};

const HEX64 = /^[a-f0-9]{64}$/i;
const asObj = (v: unknown): Record<string, unknown> | null =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
const asStr = (v: unknown): string | null => (typeof v === 'string' && v.length > 0 ? v : null);

/**
 * Default TSA verifier: reuses eco-packer's VerificationService.verifyTSRWithForge (node-forge; works in browsers
 * and Node): decodes the RFC 3161 token, compares the sealed imprint, verifies the CMS signature (binding the
 * signed attributes to the TSTInfo) and, when trusted roots are supplied, the TSA certificate chain.
 * (client/src/lib/tsrVerifier.ts, an asn1.js decoder, cannot parse real tokens and is not used.)
 */
export const makeTsaVerifier = (trustedRootsPem: string[] = []): TsaVerifier => async (tokenB64, expectedHashHex) => {
  // A JSON "simulated" token (legacy browser client) is never a real timestamp.
  try {
    const maybe = JSON.parse(atob(tokenB64.replace(/\s+/g, '')));
    if (maybe && typeof maybe === 'object' && 'hashedMessage' in maybe) {
      return { hashMatches: null, signatureVerified: false, simulated: true, errors: ['simulated_token'] };
    }
  } catch {
    /* not JSON: continue with DER */
  }
  const { VerificationService } = await import('./tsaVerifier');
  const r = await VerificationService.verifyTSRWithForge(tokenB64, expectedHashHex, { trustedRootsPem });
  return {
    hashMatches: r.hashMatches,
    signatureVerified: r.signatureVerified,
    trustChainVerified: r.trustChainVerified,
    timestamp: r.timestamp,
    errors: r.errors,
  };
};

const empty = (kind: ProofKind): ProofReport => ({
  kind, state: 'absent', verified_properties: [], unverified_properties: [],
});

async function checkTsa(
  token: string | null,
  declaredWitness: string | null,
  currentWitness: string | null,
  verify: TsaVerifier,
  at: string | null,
): Promise<ProofReport> {
  const r: ProofReport = {
    kind: 'tsa', state: 'not_verifiable', declared_witness_hash: declaredWitness,
    gen_time: at ?? undefined, verified_properties: [], unverified_properties: ['tsa_signature', 'tsa_certificate_chain'],
  };
  if (!token) return { ...r, state: 'invalid', reason: 'token_missing' };
  if (!declaredWitness || !HEX64.test(declaredWitness)) return { ...r, state: 'invalid', reason: 'declared_hash_missing_or_malformed' };
  let check: TsaCheck;
  try {
    check = await verify(token, declaredWitness);
  } catch (e) {
    return { ...r, state: 'invalid', reason: `token_unparseable:${e instanceof Error ? e.message.slice(0, 80) : 'error'}` };
  }
  if (check.simulated) return { ...r, state: 'invalid', reason: 'simulated_token_is_not_a_real_timestamp' };
  if (check.hashMatches === false) return { ...r, state: 'invalid', reason: 'imprint_mismatch' };
  if (check.hashMatches !== true) return { ...r, state: 'not_verifiable', reason: 'imprint_not_comparable' };
  // The verifier ran the CMS signature check and it FAILED (altered token): the proof contradicts itself.
  if (check.signatureVerified === false && (check.errors?.length ?? 0) > 0) {
    return { ...r, state: 'invalid', reason: 'tsa_signature_check_failed' };
  }
  r.verified_properties.push('imprint_matches_declared_hash');
  r.gen_time = check.timestamp ?? r.gen_time;
  r.covers_current_witness = currentWitness ? declaredWitness.toLowerCase() === currentWitness.toLowerCase() : undefined;
  if (check.signatureVerified) {
    // Valid against the certificate EMBEDDED in the token: proves the token is well-formed and unaltered, not who issued it.
    r.verified_properties.push('tsa_signature_valid_for_embedded_certificate');
    r.unverified_properties = r.unverified_properties.filter((p) => p !== 'tsa_signature');
  }
  if (check.trustChainVerified) {
    r.verified_properties.push('tsa_certificate_chain_to_trusted_root');
    r.unverified_properties = r.unverified_properties.filter((p) => p !== 'tsa_certificate_chain');
  }
  // `verified` needs issuer authenticity too: without a trusted root anyone can mint a token with their own cert.
  if (check.signatureVerified && check.trustChainVerified) {
    return { ...r, state: 'verified', reason: r.covers_current_witness === false ? 'tsa_covers_earlier_witness' : undefined };
  }
  return {
    ...r,
    state: 'not_verifiable',
    reason: check.signatureVerified ? 'tsa_signature_ok_but_issuer_not_authenticated_no_trusted_root' : 'imprint_ok_but_tsa_signature_not_verified',
  };
}

async function checkRekor(
  p: Record<string, unknown> | null,
  currentWitness: string | null,
  rekorPublicKeysByLogId: Record<string, string>,
): Promise<ProofReport> {
  if (!p) return empty('rekor');
  const declared = asStr(p['witness_hash']);
  const status = asStr(p['status']);
  const base: ProofReport = {
    kind: 'rekor',
    state: 'not_verifiable',
    ref: asStr(p['ref']),
    declared_witness_hash: declared,
    verified_properties: [],
    unverified_properties: ['log_entry_exists', 'inclusion_proof', 'signed_entry_timestamp'],
  };
  if (currentWitness && declared && declared.toLowerCase() !== currentWitness.toLowerCase()) {
    // Per-signer Rekor entries legitimately refer to earlier witnesses; the flag makes that visible.
    base.covers_current_witness = false;
  } else if (declared) {
    base.covers_current_witness = true;
  }

  if (status === 'pending') {
    return {
      ...base,
      state: 'pending',
      reason: asStr(p['reason']) ?? 'rekor_pending',
    };
  }
  if (status === 'failed') {
    return {
      ...base,
      state: 'failed',
      reason: asStr(p['reason']) ?? 'rekor_failed',
      unverified_properties: [],
    };
  }
  if (!base.ref) return { ...base, reason: 'no_log_reference' };

  const rawInclusion = asObj(p['inclusion_proof']);
  if (!rawInclusion) {
    return { ...base, reason: 'declared_only_no_inclusion_proof_in_eco' };
  }

  const entryBodyB64 = asStr(p['entry_body_b64']);
  if (!entryBodyB64) {
    return { ...base, reason: 'inclusion_proof_missing_entry_body' };
  }
  if (!declared || !HEX64.test(declared)) {
    return { ...base, state: 'invalid', reason: 'rekor_witness_hash_missing_or_malformed' };
  }

  const hashes = Array.isArray(rawInclusion['hashes'])
    ? (rawInclusion['hashes'] as unknown[])
    : null;
  const inclLogIndex = typeof rawInclusion['logIndex'] === 'number' ? rawInclusion['logIndex'] : NaN;
  const treeSize = typeof rawInclusion['treeSize'] === 'number' ? rawInclusion['treeSize'] : NaN;
  const rootHash = asStr(rawInclusion['rootHash']) ?? '';
  if (!hashes || !hashes.every((h) => typeof h === 'string') || !Number.isSafeInteger(inclLogIndex) || !Number.isSafeInteger(treeSize) || !rootHash) {
    return { ...base, state: 'invalid', reason: 'rekor_inclusion_proof_malformed' };
  }

  const topLogIndex = typeof p['log_index'] === 'number' ? p['log_index'] : null;
  if (topLogIndex !== null && topLogIndex !== inclLogIndex) {
    return { ...base, state: 'invalid', reason: 'rekor_log_index_mismatch' };
  }

  const commitment = await verifyRekorCommitmentInEntryBody({
    entryBodyB64,
    declaredWitnessHash: declared,
    declaredStatementHash: asStr(p['statement_hash']),
    declaredStatementType: asStr(p['statement_type']),
  });
  if (!commitment.valid || !commitment.bodyBytes) {
    return { ...base, state: 'invalid', reason: commitment.reason ?? 'rekor_commitment_mismatch' };
  }

  const inclusion = await verifyRfc6962InclusionProof({
    leafBytes: commitment.bodyBytes,
    logIndex: inclLogIndex,
    treeSize,
    hashesHex: hashes as string[],
    expectedRootHashHex: rootHash,
  });
  if (!inclusion.valid) {
    return { ...base, state: 'invalid', reason: inclusion.reason ?? 'rekor_inclusion_proof_invalid' };
  }

  const checkpoint = asStr(rawInclusion['checkpoint']);
  if (checkpoint) {
    const cp = verifyRekorCheckpointConsistency(checkpoint, treeSize, rootHash);
    if (!cp.valid) {
      return { ...base, state: 'invalid', reason: cp.reason ?? 'rekor_checkpoint_root_mismatch' };
    }
    base.verified_properties.push('checkpoint_matches_root_hash');
  }

  if (commitment.commitmentVerified) {
    base.verified_properties.push('commitment_matches_witness_hash');
  }
  base.verified_properties.push('rfc6962_merkle_inclusion_proof');
  base.unverified_properties = base.unverified_properties.filter((prop) => prop !== 'inclusion_proof');

  const integratedTime = typeof p['integrated_time'] === 'number' && Number.isFinite(p['integrated_time'])
    ? p['integrated_time']
    : null;
  if (integratedTime !== null) {
    base.gen_time = new Date(integratedTime * 1000).toISOString();
  }

  const logId = asStr(p['log_id'])?.toLowerCase() ?? null;
  const setB64 = asStr(p['signed_entry_timestamp']);
  const trustedPem = logId ? rekorPublicKeysByLogId[logId] : undefined;

  if (setB64 && logId && integratedTime !== null && trustedPem) {
    const setCheck = await verifyRekorSetSignature({
      body: entryBodyB64,
      integratedTime,
      logID: logId,
      logIndex: inclLogIndex,
      signedEntryTimestampB64: setB64,
      publicKeyPem: trustedPem,
    });
    if (!setCheck.valid) {
      return { ...base, state: 'invalid', reason: setCheck.reason ?? 'rekor_set_signature_invalid' };
    }
    base.verified_properties.push('signed_entry_timestamp');
    base.unverified_properties = base.unverified_properties.filter(
      (prop) => prop !== 'signed_entry_timestamp' && prop !== 'log_entry_exists',
    );
    if (commitment.commitmentVerified) {
      return {
        ...base,
        state: 'verified',
        reason: base.covers_current_witness === false ? 'rekor_covers_earlier_witness' : undefined,
      };
    }
    return {
      ...base,
      state: 'not_verifiable',
      reason: 'rekor_legacy_statement_commitment_unverifiable',
      unverified_properties: [...base.unverified_properties, 'commitment_matches_witness_hash'],
    };
  }

  return {
    ...base,
    state: 'not_verifiable',
    reason: 'inclusion_proof_valid_but_log_signature_not_verified',
  };
}

async function checkAnchor(
  kind: 'polygon' | 'bitcoin',
  p: Record<string, unknown> | null,
  pending: boolean,
  failed: boolean,
  currentWitness: string | null,
  verifyBitcoinHeader?: BitcoinHeaderVerifier,
): Promise<ProofReport> {
  const unverified = kind === 'polygon'
    ? ['transaction_exists', 'transaction_commits_to_hash']
    : ['ots_proof', 'bitcoin_block_inclusion'];
  if (!p) {
    if (failed) return { ...empty(kind), state: 'failed', reason: 'anchor_failed', verified_properties: [], unverified_properties: [] };
    if (pending) return { ...empty(kind), state: 'pending', reason: 'submitted_not_confirmed', verified_properties: [], unverified_properties: unverified };
    return empty(kind);
  }
  const declared = asStr(p['witness_hash']);
  const ref = asStr(p['ref']);
  const rep: ProofReport = {
    kind, state: 'not_verifiable', ref, declared_witness_hash: declared,
    covers_current_witness: currentWitness && declared ? declared.toLowerCase() === currentWitness.toLowerCase() : undefined,
    verified_properties: [], unverified_properties: unverified,
  };
  if (p['status'] === 'pending') return { ...rep, state: 'pending', reason: 'submitted_not_confirmed' };
  if (p['status'] === 'failed') return { ...rep, state: 'failed', reason: 'anchor_failed' };

  if (kind === 'bitcoin') {
    const otsProofB64 = asStr(p['ots_proof_b64']);
    if (otsProofB64) {
      const expectedWitness = declared ?? currentWitness;
      if (!expectedWitness || !HEX64.test(expectedWitness)) {
        return { ...rep, state: 'invalid', reason: 'ots_witness_hash_missing_or_malformed' };
      }
      const declaredHeight = typeof p['block_height'] === 'number' ? p['block_height'] : null;
      const declaredMerkleRoot = asStr(p['merkle_root']);
      const otsCheck = await verifyDetachedOtsProofOffline({
        otsProofB64,
        expectedWitnessHashHex: expectedWitness,
        declaredBlockHeight: declaredHeight,
        declaredMerkleRootHex: declaredMerkleRoot,
      });
      if (!otsCheck.valid) {
        return { ...rep, state: 'invalid', reason: otsCheck.reason };
      }
      if (otsCheck.state === 'pending_only') {
        return {
          ...rep,
          state: 'pending',
          reason: 'ots_pending_bitcoin_confirmation',
          verified_properties: ['ots_format_valid', 'ots_digest_matches_witness_hash'],
          unverified_properties: ['bitcoin_block_inclusion'],
        };
      }

      const verifiedProps = [
        'ots_format_valid',
        'ots_digest_matches_witness_hash',
        'ots_merkle_path_computed',
      ];
      if (verifyBitcoinHeader) {
        for (const att of otsCheck.attestations) {
          const headerRes = await verifyBitcoinHeader(att.blockHeight, att.merkleRootDisplayHex);
          if (headerRes.valid) {
            return {
              ...rep,
              state: 'verified',
              ref: rep.ref ?? headerRes.blockHash ?? `btc:block:${att.blockHeight}`,
              gen_time: headerRes.blockTime ?? rep.gen_time,
              verified_properties: [...verifiedProps, 'bitcoin_block_header_consensus'],
              unverified_properties: [],
              reason: rep.covers_current_witness === false ? 'bitcoin_covers_earlier_witness' : undefined,
            };
          }
        }
        return {
          ...rep,
          state: 'invalid',
          reason: 'bitcoin_block_merkle_root_mismatch',
          verified_properties: verifiedProps,
          unverified_properties: [],
        };
      }

      return {
        ...rep,
        state: 'not_verifiable',
        reason: 'ots_proof_valid_requires_bitcoin_header_lookup',
        verified_properties: verifiedProps,
        unverified_properties: ['bitcoin_block_header_consensus'],
      };
    }
  }

  if (!ref) return { ...rep, reason: 'confirmed_without_reference' };
  return { ...rep, reason: kind === 'bitcoin' ? 'declared_only_ots_proof_not_exported' : 'declared_only_requires_chain_query' };
}

/**
 * Report the state of every external proof carried by an ECO (F3 projection or F4 canonical certificate).
 * Pure + offline: any network-backed check must be injected by the caller, never performed here.
 */
export async function verifyEcoProofs(
  eco: unknown,
  opts: {
    verifyTsa?: TsaVerifier;
    trustedRootsPem?: string[];
    rekorPublicKeysByLogId?: Record<string, string>;
    verifyBitcoinHeader?: BitcoinHeaderVerifier;
  } = {},
): Promise<EcoProofReport> {
  const raw = asObj(eco) ?? {};
  const verifyTsa = opts.verifyTsa ?? makeTsaVerifier(opts.trustedRootsPem);
  const rekorPublicKeysByLogId = opts.rekorPublicKeysByLogId ?? DEFAULT_REKOR_PUBLIC_KEYS_BY_LOG_ID;
  const isCanonical = raw['hash_chain'] === undefined && asObj(raw['document']) !== null;

  let tsaTok: string | null = null, tsaWit: string | null = null, tsaAt: string | null = null, tsaPresent = false;
  let rekor: Record<string, unknown> | null = null;
  let poly: Record<string, unknown> | null = null, btc: Record<string, unknown> | null = null;
  let polyPending = false, btcPending = false, polyFailed = false, btcFailed = false;
  let currentWitness: string | null = null;
  let signersPresent = 0, signersExpected: number | undefined;

  if (isCanonical) {
    const doc = asObj(raw['document'])!;
    currentWitness = asStr(doc['witness_hash']);
    const proofs = Array.isArray(raw['proofs']) ? (raw['proofs'] as unknown[]).map(asObj).filter(Boolean) as Record<string, unknown>[] : [];
    const tsa = proofs.find((x) => x['kind'] === 'tsa');
    if (tsa) { tsaPresent = true; tsaTok = asStr(tsa['token_b64']); tsaWit = asStr(tsa['witness_hash']) ?? asStr(tsa['ref']); tsaAt = asStr(tsa['attempted_at']); }
    rekor = proofs.find((x) => x['kind'] === 'rekor') ?? null;
    poly = proofs.find((x) => x['kind'] === 'polygon') ?? null;
    btc = proofs.find((x) => x['kind'] === 'bitcoin') ?? null;
    const pend = Array.isArray(raw['pending_proofs']) ? (raw['pending_proofs'] as unknown[]) : [];
    polyPending = pend.includes('polygon');
    btcPending = pend.includes('bitcoin');
    const se = Array.isArray(raw['signers_evidence']) ? (raw['signers_evidence'] as unknown[]) : [];
    signersPresent = se.length;
    const total = Number(asObj(raw['evidence_declaration'])?.['total_steps'] ?? asObj(raw['signing_act'])?.['step_total']);
    if (Number.isFinite(total) && total > 0) signersExpected = total;
  } else {
    const chain = asObj(raw['hash_chain']);
    currentWitness = asStr(chain?.['witness_hash']);
    const events = Array.isArray(raw['events']) ? (raw['events'] as unknown[]).map(asObj).filter(Boolean) as Record<string, unknown>[] : [];
    const tsaEv = [...events].reverse().find((e) => e['kind'] === 'tsa.confirmed');
    if (tsaEv) {
      tsaPresent = true;
      const t = asObj(tsaEv['tsa']); const pl = asObj(tsaEv['payload']);
      tsaTok = asStr(t?.['token_b64']) ?? asStr(pl?.['token_b64']);
      tsaWit = asStr(tsaEv['witness_hash']) ?? asStr(pl?.['witness_hash']);
      tsaAt = asStr(tsaEv['at']);
    }
    const rk = [...events].reverse().find((e) => e['kind'] === 'rekor.confirmed');
    if (rk) rekor = { ...(asObj(rk['payload']) ?? {}), kind: 'rekor' };
    for (const net of ['polygon', 'bitcoin'] as const) {
      const evs = events.filter((e) => (asObj(e['anchor'])?.['network'] ?? asObj(e['payload'])?.['network']) === net);
      const last = evs[evs.length - 1];
      if (!last) continue;
      const a = asObj(last['anchor']) ?? asObj(last['payload']) ?? {};
      const k = last['kind'];
      if (k === 'anchor.confirmed' || k === 'anchor') {
        const rec: Record<string, unknown> = {
          status: 'confirmed',
          ref: a['txid'] ?? a['tx_hash'] ?? a['block_hash'],
          witness_hash: a['witness_hash'] ?? last['witness_hash'],
          ...(typeof a['block_height'] === 'number' ? { block_height: a['block_height'] } : {}),
          ...(typeof a['block_hash'] === 'string' ? { block_hash: a['block_hash'] } : {}),
          ...(typeof a['merkle_root'] === 'string' ? { merkle_root: a['merkle_root'] } : {}),
          ...(typeof a['ots_proof_b64'] === 'string' ? { ots_proof_b64: a['ots_proof_b64'] } : {}),
        };
        if (net === 'polygon') poly = rec; else btc = rec;
      } else if (k === 'anchor.failed' || k === 'anchor.timeout') {
        if (net === 'polygon') polyFailed = true; else btcFailed = true;
      } else if (k === 'anchor.pending' || k === 'anchor.submitted') {
        if (net === 'polygon') polyPending = true; else btcPending = true;
      }
    }
  }

  const tsaReport = tsaPresent ? await checkTsa(tsaTok, tsaWit, currentWitness, verifyTsa, tsaAt) : empty('tsa');
  const rekorReport = await checkRekor(rekor, currentWitness, rekorPublicKeysByLogId);
  const polygonReport = await checkAnchor('polygon', poly, polyPending, polyFailed, currentWitness);
  const bitcoinReport = await checkAnchor('bitcoin', btc, btcPending, btcFailed, currentWitness, opts.verifyBitcoinHeader);

  let signers: SignersCompleteness;
  if (signersExpected === undefined) {
    signers = { state: 'unknown', present: signersPresent, reason: 'eco_does_not_declare_expected_signers' };
  } else if (signersPresent < signersExpected) {
    signers = { state: 'incomplete', expected: signersExpected, present: signersPresent, reason: 'fewer_signer_records_than_declared_steps' };
  } else {
    signers = { state: 'complete_by_declaration', expected: signersExpected, present: signersPresent };
  }

  const proofs = { tsa: tsaReport, rekor: rekorReport, polygon: polygonReport, bitcoin: bitcoinReport };
  return { proofs, signers, any_invalid: Object.values(proofs).some((p) => p.state === 'invalid') };
}
