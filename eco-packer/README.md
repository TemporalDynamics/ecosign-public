# @temporaldynamics/eco-packer *(Legacy v1.1.0 — Deprecated)*

> **Deprecation Notice:** This package verifies the **legacy v1.x ZIP-based `.ecox` manifest format**.
> Current EcoSign `.eco` v2 JSON certificates (RFC 8785 JCS, Ed25519 institutional signature, RFC 3161 TSA, Sigstore Rekor RFC 6962, OpenTimestamps Bitcoin) are verified by:
> - [`packages/verifier`](../packages/verifier) (`@ecosign/verifier`)
> - [`packages/ecosign-cli`](../packages/ecosign-cli) (`@ecosign/cli`)
> - [`packages/ecosign-mcp`](../packages/ecosign-mcp) (`@ecosign/mcp`)

This directory is retained for backwards compatibility with legacy v1.x archives and has been updated with the **RFC 5652 CMS / RFC 3161 TSA verification fixes** (`signedAttrs` explicit `SET OF` `0x31` re-encoding, `messageDigest → eContent` binding, `OCTET STRING` extraction, browser compatibility without Node `Buffer`, and strict rejection of simulated/mock tokens).

## Usage (Legacy)

```typescript
import { unpack, VerificationService } from '@temporaldynamics/eco-packer';

const manifest = await unpack(legacyEcoxZipBlob, {
  publicKey: signerPublicKeyBase64,
});

const tsaResult = await VerificationService.verifyTSRWithForge(
  tsrTokenBase64,
  expectedHashHex,
  { trustedRootsPem: [rootCaPem] },
);
```

## License

MIT. See [LICENSE](./LICENSE).
