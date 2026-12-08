import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { jcsCanonicalize } from '../packages/verifier/src/jcs';
import { verifyEcoV2 } from '../packages/verifier/src/index';
import { VerificationService } from '../packages/verifier/src/tsaVerifier';

function buildSignedEco(sourceHash: string) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spki = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const rawPub = spki.subarray(spki.length - 32);

  const unsignedEco: Record<string, unknown> = {
    format: 'eco',
    format_version: '2.0',
    version: 'eco.v2',
    issued_at: '2026-12-08T12:00:00.000Z',
    document: {
      id: '00000000-0000-4000-8000-000000000001',
      name: 'contract.pdf',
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

  const canonical = jcsCanonicalize(unsignedEco);
  const ecoHashBuf = crypto.createHash('sha256').update(canonical, 'utf8').digest();
  const sig = crypto.sign(null, ecoHashBuf, privateKey);

  return {
    ...unsignedEco,
    ecosign_signature: {
      version: 'ecosign.signature.v1',
      alg: 'ed25519',
      public_key_id: 'k1-test',
      public_key_b64: rawPub.toString('base64'),
      eco_hash: ecoHashBuf.toString('hex'),
      signature_b64: sig.toString('base64'),
      signed_at: '2026-12-08T12:00:00.000Z',
    },
  };
}

describe('@ecosign/verifier — Offline cryptographic verification', () => {
  it('canonicalizes JSON deterministically per RFC 8785 (JCS)', () => {
    const a = jcsCanonicalize({ b: 1, a: [true, null, 'x'], c: { z: 2, y: 1 } });
    const b = jcsCanonicalize({ c: { y: 1, z: 2 }, a: [true, null, 'x'], b: 1 });
    expect(a).toBe(b);
    expect(a).toBe('{"a":[true,null,"x"],"b":1,"c":{"y":1,"z":2}}');
  });

  it('verifies valid Ed25519 institutional signature and detects tampering', async () => {
    const docHash = crypto.createHash('sha256').update('contract-bytes').digest('hex');
    const eco = buildSignedEco(docHash);

    const ok = await verifyEcoV2(eco, { documentHashHex: docHash });
    expect(ok.status).not.toBe('tampered');
    expect(ok.institutional_signature?.present).toBe(true);
    expect(ok.institutional_signature?.eco_hash_match).toBe(true);
    expect(ok.institutional_signature?.cryptographic_valid).toBe(true);

    // Tamper document name -> must fail hash/signature
    const tampered = structuredClone(eco) as any;
    tampered.document.name = 'tampered.pdf';
    const bad = await verifyEcoV2(tampered, { documentHashHex: docHash });
    expect(bad.status).toBe('tampered');
  });

  it('strictly rejects simulated/mock TSA tokens and malformed DER tokens', async () => {
    const docHash = crypto.createHash('sha256').update('doc').digest('hex');
    const mockTokenB64 = Buffer.from(
      JSON.stringify({ hashedMessage: docHash, genTime: '2026-12-08T00:00:00Z' }),
      'utf8',
    ).toString('base64');

    const mockRes = await VerificationService.verifyTSRWithForge(mockTokenB64, docHash);
    expect(mockRes.ok).toBe(false);
    expect(mockRes.signatureVerified).toBe(false);

    await expect(VerificationService.verifyTSRWithForge('AAAA', docHash)).rejects.toThrow();
  });
});
