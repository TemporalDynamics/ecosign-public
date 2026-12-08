/**
 * Lote A8 — Lightweight cryptographic algorithm registry (zero new dependencies,
 * zero format changes).
 *
 * Separates protocol & trust-store handling from concrete signature algorithms
 * so post-quantum / composite algorithms (e.g. ML-DSA-65, RFC 10073 composite)
 * can be registered later without rewriting the `.eco` or Rekor verifiers.
 */

import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha2.js';

if (!ed.hashes.sha512) {
  ed.hashes.sha512 = sha512;
}

export const SUPPORTED_INSTITUTIONAL_SIGNATURE_ALGORITHMS = ['ed25519'] as const;

export type InstitutionalSignatureVerifier = (
  messageBytes: Uint8Array,
  signatureBytes: Uint8Array,
  publicKeyBytes: Uint8Array,
) => boolean;

export type InstitutionalSignatureRegistry = Readonly<
  Record<string, InstitutionalSignatureVerifier>
>;

export type TrustedInstitutionalKeyEntry = {
  id: string;
  public_key_b64: string;
  /** Optional pinned algorithm identifier (e.g. 'ed25519', future 'ml-dsa-65'). */
  alg?: string;
};

export const DEFAULT_INSTITUTIONAL_SIGNATURE_REGISTRY: InstitutionalSignatureRegistry =
  Object.freeze({
    ed25519: (messageBytes, signatureBytes, publicKeyBytes) => {
      try {
        return ed.verify(signatureBytes, messageBytes, publicKeyBytes);
      } catch {
        return false;
      }
    },
  });

export function verifyInstitutionalSignatureWithRegistry(
  alg: string,
  messageBytes: Uint8Array,
  signatureBytes: Uint8Array,
  publicKeyBytes: Uint8Array,
  registry: InstitutionalSignatureRegistry = DEFAULT_INSTITUTIONAL_SIGNATURE_REGISTRY,
): { supported: boolean; valid: boolean } {
  const normalizedAlg = alg.trim().toLowerCase();
  const verifier = Object.prototype.hasOwnProperty.call(registry, normalizedAlg)
    ? registry[normalizedAlg]
    : undefined;
  if (!verifier) {
    return { supported: false, valid: false };
  }
  try {
    return {
      supported: true,
      valid: Boolean(verifier(messageBytes, signatureBytes, publicKeyBytes)),
    };
  } catch {
    return { supported: true, valid: false };
  }
}

/**
 * Parse `VITE_ECOSIGN_TRUSTED_PUBLIC_KEYS_JSON` / `VITE_ECOSIGN_TRUSTED_PUBLIC_KEYS`.
 * Backwards-compatible with:
 * - `{ "k1": "<base64>" }`
 * - `{ "k1": { "public_key_b64": "<base64>", "alg"?: "ed25519" } }`
 * - `[{ "id": "k1", "public_key_b64": "<base64>", "alg"?: "ed25519" }]`
 */
export function parseTrustedInstitutionalKeys(
  raw: string,
): Record<string, TrustedInstitutionalKeyEntry> {
  if (!raw.trim()) return {};
  try {
    const parsed = JSON.parse(raw) as unknown;
    const out: Record<string, TrustedInstitutionalKeyEntry> = {};

    if (Array.isArray(parsed)) {
      for (const item of parsed) {
        if (!item || typeof item !== 'object') continue;
        const rec = item as Record<string, unknown>;
        const id = typeof rec['id'] === 'string' ? rec['id'].trim() : '';
        const b64 = typeof rec['public_key_b64'] === 'string' ? rec['public_key_b64'].trim() : '';
        const alg = typeof rec['alg'] === 'string' && rec['alg'].trim()
          ? rec['alg'].trim().toLowerCase()
          : undefined;
        if (id && b64) {
          out[id] = { id, public_key_b64: b64, ...(alg ? { alg } : {}) };
        }
      }
      return out;
    }

    if (parsed && typeof parsed === 'object') {
      for (const [rawId, value] of Object.entries(parsed as Record<string, unknown>)) {
        const id = rawId.trim();
        if (!id) continue;
        if (typeof value === 'string') {
          const b64 = value.trim();
          if (b64) out[id] = { id, public_key_b64: b64 };
          continue;
        }
        if (value && typeof value === 'object') {
          const rec = value as Record<string, unknown>;
          const b64 = typeof rec['public_key_b64'] === 'string' ? rec['public_key_b64'].trim() : '';
          const alg = typeof rec['alg'] === 'string' && rec['alg'].trim()
            ? rec['alg'].trim().toLowerCase()
            : undefined;
          if (b64) {
            out[id] = { id, public_key_b64: b64, ...(alg ? { alg } : {}) };
          }
        }
      }
      return out;
    }
  } catch {
    return {};
  }
  return {};
}

export const SUPPORTED_REKOR_SET_ALGORITHMS = ['ecdsa-p256-sha256'] as const;

export type RekorSetVerifierParams = {
  payloadBytes: Uint8Array;
  signatureBytes: Uint8Array;
  publicKeySpkiBytes: Uint8Array;
};

export type RekorSetVerifierFn = (
  params: RekorSetVerifierParams,
) => Promise<{ valid: boolean; reason?: string }>;

export type RekorSetVerifierRegistry = Readonly<Record<string, RekorSetVerifierFn>>;

export type RekorTrustedLogKey = {
  logId: string;
  alg: string;
  publicKeyPem: string;
};

/**
 * Convert an ASN.1 DER-encoded ECDSA signature (`SEQUENCE { INTEGER r, INTEGER s }`)
 * into a 64-byte IEEE P1363 `r || s` signature expected by WebCrypto `SubtleCrypto.verify`.
 */
export function derEcdsaToP1363(der: Uint8Array, coordinateBytes = 32): Uint8Array | null {
  if (der.length < 8 || der[0] !== 0x30) return null;

  let offset = 1;
  let seqLen = der[offset++];
  if (seqLen & 0x80) {
    const numLenBytes = seqLen & 0x7f;
    if (numLenBytes === 0 || numLenBytes > 2 || offset + numLenBytes > der.length) return null;
    seqLen = 0;
    for (let i = 0; i < numLenBytes; i += 1) {
      seqLen = (seqLen << 8) | der[offset++];
    }
  }
  if (offset + seqLen !== der.length) return null;

  const readInt = (): Uint8Array | null => {
    if (offset + 2 > der.length || der[offset++] !== 0x02) return null;
    const len = der[offset++];
    if (len === 0 || (len & 0x80) !== 0 || offset + len > der.length) return null;
    let slice = der.subarray(offset, offset + len);
    offset += len;

    // DER positive integers may have a single leading 0x00 when MSB is set.
    if (slice.length > 1 && slice[0] === 0x00) {
      slice = slice.subarray(1);
    }
    if (slice.length > coordinateBytes) return null;

    const padded = new Uint8Array(coordinateBytes);
    padded.set(slice, coordinateBytes - slice.length);
    return padded;
  };

  const r = readInt();
  const s = readInt();
  if (!r || !s || offset !== der.length) return null;

  const out = new Uint8Array(coordinateBytes * 2);
  out.set(r, 0);
  out.set(s, coordinateBytes);
  return out;
}

export const DEFAULT_REKOR_SET_VERIFIER_REGISTRY: RekorSetVerifierRegistry = Object.freeze({
  'ecdsa-p256-sha256': async ({ payloadBytes, signatureBytes, publicKeySpkiBytes }) => {
    const p1363Sig = derEcdsaToP1363(signatureBytes, 32);
    if (!p1363Sig) {
      return { valid: false, reason: 'rekor_set_signature_malformed_der' };
    }

    const spkiCopy = new Uint8Array(publicKeySpkiBytes.length);
    spkiCopy.set(publicKeySpkiBytes);
    const payloadCopy = new Uint8Array(payloadBytes.length);
    payloadCopy.set(payloadBytes);
    const sigCopy = new Uint8Array(p1363Sig.length);
    sigCopy.set(p1363Sig);

    const cryptoKey = await crypto.subtle.importKey(
      'spki',
      spkiCopy,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    );
    const ok = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      cryptoKey,
      sigCopy,
      payloadCopy,
    );
    return ok ? { valid: true } : { valid: false, reason: 'rekor_set_signature_invalid' };
  },
});

export async function verifyRekorSetWithRegistry(
  alg: string,
  params: RekorSetVerifierParams,
  registry: RekorSetVerifierRegistry = DEFAULT_REKOR_SET_VERIFIER_REGISTRY,
): Promise<{ supported: boolean; valid: boolean; reason?: string }> {
  const normalizedAlg = alg.trim().toLowerCase();
  const verifier = Object.prototype.hasOwnProperty.call(registry, normalizedAlg)
    ? registry[normalizedAlg]
    : undefined;
  if (!verifier) {
    return {
      supported: false,
      valid: false,
      reason: 'rekor_set_unsupported_algorithm',
    };
  }
  const result = await verifier(params);
  return { supported: true, ...result };
}
