# ecosign-public

Public verification surface for [EcoSign](https://ecosign.app) — cryptographic evidence
and custody for digital documents.

This repository contains the part of EcoSign that is meant to be inspected, audited, and
reused by anyone: the `.ecox` verifier.

## Contents

- [`eco-packer/`](./eco-packer) — the `@temporaldynamics/eco-packer` npm package: verifies
  `.ecox` manifests, asset hashes, Ed25519 signatures, and RFC 3161 timestamps.

The signing/packaging pipeline and the rest of the EcoSign platform (client, backend,
contracts, internal verification tooling) are not part of this repository.

## License

MIT. See [LICENSE](./LICENSE).
