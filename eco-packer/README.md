# @temporaldynamics/eco-packer

Cryptographic verifier for the `.ecox` evidence format used by [EcoSign](https://ecosign.app).

This package exposes only the **verification** side of the EcoSign pipeline: given a `.ecox`
file and the signer's public key, `unpack()` checks that the embedded `manifest.json` is
well-formed, matches the public schema, references its assets/segments consistently, and was
signed (Ed25519) by the holder of the given key — then returns the verified manifest.

**What this checks, precisely:** the manifest's structure (JSON Schema), internal consistency
(unique asset ids, segments referencing real assets, valid timestamps), and that the Ed25519
signature over the canonicalized manifest matches the given public key.

**What this does NOT check:** the actual bytes of the assets the manifest refers to. Asset
`sha256` values are metadata *declared inside the signed manifest* — `unpack()` only reads
`manifest.json` from the `.ecox` zip, so it verifies that the declaration was signed and
untampered, not that a given asset file's real content matches that declared hash.

The packaging/signing side of the pipeline is proprietary and is not part of this package.

## Install

```bash
npm install @temporaldynamics/eco-packer
```

## Usage

```typescript
import { unpack } from '@temporaldynamics/eco-packer';

// publicKey: a Buffer/Uint8Array of the DER-encoded (SPKI) Ed25519 public key,
// or a string containing the base64 encoding of those same DER bytes.
// PEM-armored keys (-----BEGIN PUBLIC KEY-----...) are NOT supported yet — see Limitations.
const manifest = await unpack(ecoxFileBlob, {
  publicKey: signerPublicKeyBase64,
});

console.log(manifest.assets);
```

`unpack()` throws a plain `Error` with a descriptive message when any check fails (invalid zip,
missing/oversized manifest, invalid signature, schema violation, duplicate asset ids, broken
segment references, invalid timestamps). The typed error classes in `src/errors.ts` are
exported for use by other parts of the EcoSign pipeline; `unpack()` itself does not throw them.

### Limitations

- No PEM support: pass the raw base64 of the DER public key, not a PEM string.
- No asset-content verification: see "What this does NOT check" above.

### Timestamp verification

```typescript
import { VerificationService } from '@temporaldynamics/eco-packer';

const result = await VerificationService.verifyTSRWithForge(tsrTokenBase64, expectedHashHex);
```

### Crypto helpers

Low-level helpers are available via the `eco-utils` subpath:

```typescript
import { sha256Hex, verifyManifestEd25519 } from '@temporaldynamics/eco-packer/eco-utils';
```

## Docs

- [SECURITY.md](./SECURITY.md) — threat model and mitigations
- [PRICING.md](./PRICING.md) — license tiers

## License

MIT for personal/open-source use. See [LICENSE](./LICENSE) and
[LICENSE-COMMERCIAL.md](./LICENSE-COMMERCIAL.md) for commercial use.
