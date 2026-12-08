# `@ecosign/cli`

Offline-first & agentic CLI for verifying EcoSign `.eco` evidence certificates, certifying local files hash-only with scoped workspace API keys, and checking signature workflow status.

## Build (from repository root)

```bash
npm run cli:build
```

## Offline Usage (Zero Network, Zero Upload)

```bash
# Verify an .eco certificate against its original file
node packages/ecosign-cli/dist/ecosign.mjs verify contract.eco --file contract.pdf --json

# Compute local SHA-256 hash
node packages/ecosign-cli/dist/ecosign.mjs hash contract.pdf --json

# Inspect metadata and declared proofs
node packages/ecosign-cli/dist/ecosign.mjs inspect contract.eco --json
```

## Authenticated Workspace Usage (Scoped API Key, Hash-Only)

```bash
# Save a scoped workspace API key (~/.config/ecosign/credentials.json, 0600)
node packages/ecosign-cli/dist/ecosign.mjs login --api-key es_live_... --json

# Check active workspace, scopes, and credits
node packages/ecosign-cli/dist/ecosign.mjs whoami --json

# Certify a local file (hash-only — file bytes never leave your machine)
node packages/ecosign-cli/dist/ecosign.mjs certify contract.pdf --idempotency-key req-001 --json

# List or inspect signature workflows
node packages/ecosign-cli/dist/ecosign.mjs status --json
node packages/ecosign-cli/dist/ecosign.mjs status <workflow_id> --json
```

## Exit Codes

- `0` — `verified_full` / OK
- `2` — `verified_with_caveats` (artifact intact, one or more external proofs pending or unverified locally)
- `3` — `invalid` (tampered, signature/proof contradiction, or file hash mismatch)
- `1` — CLI usage, auth, quota, or I/O error
