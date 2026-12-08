# ecosign-public

Public, MIT-licensed verification surface for [EcoSign](https://ecosign.app) — zero-knowledge electronic signatures and portable cryptographic evidence (`.eco`).

Everything in this repository is designed to be inspected, audited, and executed **100% offline** using open cryptographic standards (**SHA-256**, **RFC 8785 JCS**, **Ed25519**, **RFC 3161 TSA / CMS RFC 5652**, **Sigstore Rekor RFC 6962**, and **OpenTimestamps Bitcoin**), without uploading original documents or trusting EcoSign's servers.

## Packages

| Package | Description |
| :--- | :--- |
| [`packages/verifier/`](./packages/verifier) (`@ecosign/verifier`) | Canonical offline cryptographic verifier for EcoSign `.eco` v2 JSON certificates: RFC 8785 JCS canonicalization, institutional Ed25519 signature verification (with algorithm registry), RFC 3161 / CMS RFC 5652 TSA verification, Sigstore Rekor RFC 6962 Merkle + SET verification, OpenTimestamps Bitcoin proof verification, and the 3-tier verdict model. |
| [`packages/ecosign-cli/`](./packages/ecosign-cli) (`@ecosign/cli`) | Standalone offline-first CLI (`verify`, `hash`, `inspect`) with machine-readable `--json` output and semantic exit codes (`0` = `verified_full`, `2` = `verified_with_caveats`, `3` = `invalid`, `1` = error), plus optional hash-only workspace commands (`login`, `logout`, `whoami`, `certify`, `status`) via scoped API keys. Includes agent [`SKILL.md`](./packages/ecosign-cli/SKILL.md). |
| [`packages/ecosign-mcp/`](./packages/ecosign-mcp) (`@ecosign/mcp`) | Official stdio **Model Context Protocol (MCP)** server exposing `verify_eco`, `hash_file`, `inspect_eco`, `certify_file` (hash-only), `get_workflow_status`, and `whoami`, plus an interactive SEP-1865 MCP App viewer (`ui://ecosign/verify-viewer.html`). Includes [`SKILL.md`](./packages/ecosign-mcp/SKILL.md). |
| [`eco-packer/`](./eco-packer) *(legacy / deprecated)* | Legacy `1.1.0` `.ecox` ZIP manifest unpacker kept for backwards compatibility (patched with RFC 5652 CMS TSA fixes). For current `.eco` v2 verification, use `packages/verifier`, `packages/ecosign-cli`, or `packages/ecosign-mcp`. |

## Quick Start

```bash
npm install
npm run build
npm test
```

### Verify an `.eco` artifact offline (zero network, zero upload)

```bash
node packages/ecosign-cli/dist/ecosign.mjs verify contract.eco --file contract.pdf --json
```

Exit codes:
- `0` — `verified_full`: artifact and all present cryptographic proofs verified locally.
- `2` — `verified_with_caveats`: artifact intact (and file matches if provided), but at least one external proof is pending, absent, or cannot be verified offline without a trusted CA root.
- `3` — `invalid`: tampered artifact, failed signature/proof check, or `--file` SHA-256 mismatch.
- `1` — usage, auth, quota, or I/O error.

### Connect EcoSign MCP to Antigravity / Claude Desktop / Cursor

```json
{
  "mcpServers": {
    "ecosign": {
      "command": "node",
      "args": ["/absolute/path/to/ecosign-public/packages/ecosign-mcp/dist/ecosign-mcp.mjs"]
    }
  }
}
```

> **Offline-only by default:** No API key is needed to run `verify_eco`, `hash_file`, and `inspect_eco`. Optionally pass `"env": { "ECOSIGN_API_KEY": "es_live_..." }` to enable hash-only `certify_file`, `get_workflow_status`, and `whoami`.

## Institutional Public Keys & Public Docs

- Public signing keys: https://ecosign.app/.well-known/ecosign-keys.json
- Browser offline verifier: https://ecosign.app/verify
- LLM-readable reference: https://ecosign.app/llms.txt and https://ecosign.app/llms-full.txt

The hosted EcoSign platform (web client, backend workflows, encrypted custody, billing, and internal services) is proprietary and is not part of this repository.

## License

MIT. See [LICENSE](./LICENSE).
