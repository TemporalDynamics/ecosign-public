/**
 * Offline OpenTimestamps (.ots DetachedTimestampFile) verifier for ECO v2 (Lote A6).
 *
 * Pure + offline (zero network access, zero npm dependencies):
 *  - Validates the 31-byte OTS header magic, major version 1, and OP_SHA256 digest header.
 *  - Verifies the `.ots` file digest equals the certificate's declared witness_hash.
 *  - Evaluates the binary OTS operation DAG (OP_APPEND, OP_PREPEND, OP_SHA256, OP_SHA1,
 *    OP_REVERSE, OP_HEXLIFY, forks 0xff) to extract BitcoinBlockHeaderAttestation leaves
 *    and compute each attested Bitcoin block header Merkle root (big-endian display hex).
 *  - Checks consistency with any declared block_height / merkle_root metadata in the .eco.
 */

const OTS_HEADER_MAGIC = new Uint8Array([
  0x00, 0x4f, 0x70, 0x65, 0x6e, 0x54, 0x69, 0x6d, 0x65, 0x73, 0x74, 0x61, 0x6d, 0x70, 0x73, 0x00,
  0x00, 0x50, 0x72, 0x6f, 0x6f, 0x66, 0x00, 0xbf, 0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94,
]);

const OP_SHA1 = 0x02;
const OP_SHA256 = 0x08;
const OP_APPEND = 0xf0;
const OP_PREPEND = 0xf1;
const OP_REVERSE = 0xf2;
const OP_HEXLIFY = 0xf3;

const ATTESTATION_MARKER = 0x00;
const FORK_MARKER = 0xff;
const PENDING_TAG = '83dfe30d2ef90c8e';
const BITCOIN_TAG = '0588960d73d71901';

const HEX64 = /^[0-9a-f]{64}$/i;

export type OtsBitcoinAttestationResult = {
  blockHeight: number;
  merkleRootDisplayHex: string;
};

export type OtsOfflineVerificationResult =
  | {
      valid: true;
      state: 'has_bitcoin_attestation';
      fileDigestHex: string;
      attestations: OtsBitcoinAttestationResult[];
    }
  | {
      valid: true;
      state: 'pending_only';
      fileDigestHex: string;
      pendingCalendars: string[];
    }
  | {
      valid: false;
      reason: string;
    };

function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, '');
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function reverseBytes(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i += 1) {
    out[i] = bytes[bytes.length - 1 - i];
  }
  return out;
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

async function digest(alg: 'SHA-256' | 'SHA-1', data: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(data.length);
  copy.set(data);
  return new Uint8Array(await crypto.subtle.digest(alg, copy));
}

class Reader {
  private pos = 0;
  constructor(private readonly buf: Uint8Array) {}

  get remaining(): number {
    return this.buf.length - this.pos;
  }

  readByte(): number {
    if (this.pos >= this.buf.length) throw new Error('ots_unexpected_eof');
    return this.buf[this.pos++];
  }

  readBytes(len: number): Uint8Array {
    if (len < 0 || this.pos + len > this.buf.length) throw new Error('ots_unexpected_eof');
    const slice = this.buf.subarray(this.pos, this.pos + len);
    this.pos += len;
    return slice;
  }

  readVaruint(): number {
    let value = 0;
    let shift = 0;
    while (true) {
      const b = this.readByte();
      value += (b & 0x7f) * (2 ** shift);
      if (!Number.isSafeInteger(value)) throw new Error('ots_varuint_overflow');
      if ((b & 0x80) === 0) return value;
      shift += 7;
      if (shift > 49) throw new Error('ots_varuint_too_long');
    }
  }

  readVarbytes(maxLen = 4096): Uint8Array {
    const len = this.readVaruint();
    if (len > maxLen) throw new Error('ots_varbytes_too_large');
    return this.readBytes(len);
  }
}

export async function verifyDetachedOtsProofOffline(params: {
  otsProofB64: string;
  expectedWitnessHashHex: string;
  declaredBlockHeight?: number | null;
  declaredMerkleRootHex?: string | null;
}): Promise<OtsOfflineVerificationResult> {
  const expectedHash = params.expectedWitnessHashHex.trim().toLowerCase();
  if (!HEX64.test(expectedHash)) {
    return { valid: false, reason: 'ots_expected_hash_malformed' };
  }

  let bytes: Uint8Array;
  try {
    bytes = base64ToBytes(params.otsProofB64);
  } catch {
    return { valid: false, reason: 'ots_base64_invalid' };
  }

  if (bytes.length < OTS_HEADER_MAGIC.length + 34) {
    return { valid: false, reason: 'ots_file_too_short' };
  }
  for (let i = 0; i < OTS_HEADER_MAGIC.length; i += 1) {
    if (bytes[i] !== OTS_HEADER_MAGIC[i]) {
      return { valid: false, reason: 'ots_invalid_magic_header' };
    }
  }

  try {
    const reader = new Reader(bytes.subarray(OTS_HEADER_MAGIC.length));
    const version = reader.readVaruint();
    if (version !== 1) return { valid: false, reason: `ots_unsupported_version:${version}` };

    const fileHashOp = reader.readByte();
    if (fileHashOp !== OP_SHA256) return { valid: false, reason: `ots_unsupported_file_hash_op:${fileHashOp}` };

    const fileDigest = reader.readBytes(32);
    const fileDigestHex = bytesToHex(fileDigest);
    if (fileDigestHex !== expectedHash) {
      return { valid: false, reason: 'ots_file_digest_mismatch' };
    }

    const attestations: OtsBitcoinAttestationResult[] = [];
    const pendingCalendars: string[] = [];

    const walk = async (msg: Uint8Array, depth: number): Promise<void> => {
      if (depth > 256) throw new Error('ots_depth_exceeded');

      const handleItem = async (tag: number): Promise<void> => {
        if (tag === ATTESTATION_MARKER) {
          const attTagHex = bytesToHex(reader.readBytes(8));
          const payload = reader.readVarbytes(8192);
          if (attTagHex === BITCOIN_TAG) {
            const sub = new Reader(payload);
            const blockHeight = sub.readVaruint();
            if (msg.length !== 32) throw new Error('ots_bitcoin_merkle_root_not_32_bytes');
            attestations.push({
              blockHeight,
              merkleRootDisplayHex: bytesToHex(reverseBytes(msg)),
            });
          } else if (attTagHex === PENDING_TAG) {
            const sub = new Reader(payload);
            const uri = new TextDecoder().decode(sub.readVarbytes(1024)).trim();
            if (uri) pendingCalendars.push(uri);
          }
          return;
        }

        let nextMsg: Uint8Array;
        if (tag === OP_SHA256) {
          nextMsg = await digest('SHA-256', msg);
        } else if (tag === OP_SHA1) {
          nextMsg = await digest('SHA-1', msg);
        } else if (tag === OP_APPEND) {
          nextMsg = concatBytes(msg, reader.readVarbytes(4096));
        } else if (tag === OP_PREPEND) {
          nextMsg = concatBytes(reader.readVarbytes(4096), msg);
        } else if (tag === OP_REVERSE) {
          nextMsg = reverseBytes(msg);
        } else if (tag === OP_HEXLIFY) {
          nextMsg = new TextEncoder().encode(bytesToHex(msg));
        } else {
          throw new Error(`ots_unsupported_opcode:${tag}`);
        }

        await walk(nextMsg, depth + 1);
      };

      let tag = reader.readByte();
      while (tag === FORK_MARKER) {
        const branchTag = reader.readByte();
        await handleItem(branchTag);
        tag = reader.readByte();
      }
      await handleItem(tag);
    };

    await walk(fileDigest, 0);
    if (reader.remaining !== 0) {
      return { valid: false, reason: 'ots_trailing_bytes' };
    }

    if (attestations.length === 0) {
      if (pendingCalendars.length > 0) {
        return { valid: true, state: 'pending_only', fileDigestHex, pendingCalendars };
      }
      return { valid: false, reason: 'ots_no_attestations' };
    }

    if (typeof params.declaredBlockHeight === 'number' && Number.isFinite(params.declaredBlockHeight)) {
      const heightMatches = attestations.some((a) => a.blockHeight === params.declaredBlockHeight);
      if (!heightMatches) {
        return { valid: false, reason: 'ots_block_height_mismatch' };
      }
    }

    if (params.declaredMerkleRootHex && HEX64.test(params.declaredMerkleRootHex)) {
      const expectedRoot = params.declaredMerkleRootHex.trim().toLowerCase();
      const rootMatches = attestations.some((a) => a.merkleRootDisplayHex === expectedRoot);
      if (!rootMatches) {
        return { valid: false, reason: 'ots_merkle_root_mismatch' };
      }
    }

    return {
      valid: true,
      state: 'has_bitcoin_attestation',
      fileDigestHex,
      attestations,
    };
  } catch (err) {
    return {
      valid: false,
      reason: err instanceof Error ? err.message : 'ots_parse_error',
    };
  }
}
