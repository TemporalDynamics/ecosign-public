import { describe, expect, test } from 'vitest';
import JSZip from 'jszip';
import { unpack, type EcoManifest } from '../unpacker';
import { canonicalizeForManifest, generateEd25519KeyPair, signManifestEd25519 } from '../eco-utils';

function buildManifest(overrides: Partial<EcoManifest> = {}): EcoManifest {
  return {
    specVersion: '1.0.0',
    projectId: 'proj-1',
    createdAt: '2026-06-22T00:00:00.000Z',
    author: { name: 'Test Author' },
    assets: [],
    segments: [],
    operationLog: [],
    signatures: [],
    ...overrides,
  };
}

function signManifest(manifest: EcoManifest, privateKeyDer: Buffer, keyId = 'key-1') {
  const toSign: EcoManifest = { ...manifest, signatures: [] };
  const canonical = canonicalizeForManifest(toSign);
  const signature = signManifestEd25519(canonical, privateKeyDer);
  return {
    ...manifest,
    signatures: [
      {
        keyId,
        algorithm: 'Ed25519',
        signature,
        createdAt: '2026-06-22T00:00:00.000Z',
      },
    ],
  };
}

async function zipManifest(manifest: EcoManifest): Promise<Uint8Array> {
  const zip = new JSZip();
  zip.file('manifest.json', JSON.stringify(manifest));
  return zip.generateAsync({ type: 'uint8array' });
}

describe('unpack() — current behavior', () => {
  test('a validly signed manifest passes and is returned', async () => {
    const { publicKey, privateKey } = generateEd25519KeyPair();
    const signed = signManifest(buildManifest(), privateKey);
    const ecox = await zipManifest(signed);

    const result = await unpack(ecox, { publicKey });
    expect(result.projectId).toBe('proj-1');
  });

  test('an invalid signature is rejected', async () => {
    const { publicKey, privateKey } = generateEd25519KeyPair();
    const signed = signManifest(buildManifest(), privateKey);
    // Tamper with the manifest after signing, without re-signing.
    const tampered = { ...signed, projectId: 'tampered' };
    const ecox = await zipManifest(tampered);

    await expect(unpack(ecox, { publicKey })).rejects.toThrow(/tampered|verification failed/i);
  });

  test('a schema-invalid manifest is rejected even with a valid signature', async () => {
    const { publicKey, privateKey } = generateEd25519KeyPair();
    // specVersion must match ^1.0.0$ per schema; this signed manifest violates it.
    const invalid = buildManifest({ specVersion: '0.9.0' });
    const signed = signManifest(invalid, privateKey);
    const ecox = await zipManifest(signed);

    await expect(unpack(ecox, { publicKey })).rejects.toThrow(/schema validation failed/i);
  });

  test('publicKey as a raw base64 string (base64 of the DER bytes) works', async () => {
    const { publicKey, privateKey } = generateEd25519KeyPair();
    const signed = signManifest(buildManifest(), privateKey);
    const ecox = await zipManifest(signed);

    const result = await unpack(ecox, { publicKey: publicKey.toString('base64') });
    expect(result.projectId).toBe('proj-1');
  });

  test('publicKey as a PEM-armored string is NOT supported (documents current limitation)', async () => {
    const { publicKey: publicKeyDer, privateKey } = generateEd25519KeyPair();
    const signed = signManifest(buildManifest(), privateKey);
    const ecox = await zipManifest(signed);

    const pem = `-----BEGIN PUBLIC KEY-----\n${publicKeyDer.toString('base64')}\n-----END PUBLIC KEY-----\n`;

    // normalizePublicKey() treats any string as raw base64; PEM armor (headers/newlines)
    // is not stripped, so this does not decode to the correct DER key and verification fails.
    await expect(unpack(ecox, { publicKey: pem })).rejects.toThrow();
  });
});
