---
name: ecosign-cli
description: Verify EcoSign `.eco` evidence artifacts offline, compute deterministic SHA-256 document hashes, certify files hash-only with scoped API keys and idempotency, and inspect workspace workflow status from the command line.
---

# EcoSign CLI (`ecosign`)

Use the `ecosign` CLI whenever a user or agent needs to verify an EcoSign `.eco` certificate offline, certify a local document without uploading its contents (hash-only), or inspect workspace signature workflows.

## Offline Commands (Zero Network, Zero Upload)

### 1. Verify an `.eco` artifact
```bash
ecosign verify <artifact.eco> [--file <original-document>] [--trusted-roots <ca-bundle.pem>] --json
```
- Always pass `--json` when calling from an agent or script so stdout is pure JSON.
- Pass `--file <path>` when the original document is present locally to verify its SHA-256 against the `.eco`.

### 2. Hash any local file deterministically
```bash
ecosign hash <file> --json
```

### 3. Inspect `.eco` metadata and declared proofs
```bash
ecosign inspect <artifact.eco> --json
```

## Workspace API Commands (Scoped API Key, Hash-Only)

Credentials can be provided via `ECOSIGN_API_KEY` env var or saved once with `ecosign login` (`~/.config/ecosign/credentials.json`, permissions `0600`).

### 4. Authenticate & inspect credits/scopes
```bash
ecosign login --api-key <es_live_...> --json
ecosign whoami --json
ecosign logout --json
```

### 5. Certify a local file (hash-only, idempotent)
```bash
ecosign certify <file> [--out <artifact.eco>] [--idempotency-key <unique-key>] --json
```
- **Zero file upload:** computes SHA-256 locally and only sends the hash + metadata to `agent-certify`.
- Always pass `--idempotency-key` for retries so you are never charged twice.
- Consumes 1 workspace `agreement` credit (enforces Stripe plan limits and fails closed on `past_due`).
- Writes the returned signed `.eco` artifact locally (`<file>.eco` by default).

### 6. Check signature workflow status
```bash
ecosign status [--limit 20] --json
ecosign status <workflow_id> --json
```
- Requires scope `workflow:read`. Returns sanitized workflow and signer progress (never secrets or tokens).

## Semantic Exit Codes (Always Honor!)

| Exit code | Verdict | Meaning |
| :--- | :--- | :--- |
| `0` | `verified_full` / OK | Verified cleanly or API operation succeeded. |
| `2` | `verified_with_caveats` | Artifact is intact (and file matches if provided), but at least one external proof is pending, absent, or cannot be verified locally without a trusted root. Report caveats honestly; do NOT claim full verification. |
| `3` | `invalid` | Tampered artifact, failed signature/proof check, or `--file` SHA-256 mismatch. |
| `1` | error | Missing/revoked API key, insufficient scope, quota exceeded (`402`), idempotency conflict (`409`), or I/O error. |

## Honesty & Security Rules
- Never echo or log raw `es_live_*` or `es_test_*` API keys.
- Never upgrade `verified_with_caveats` (exit `2`) to "fully verified".
- Never upload original files to certify or verify; EcoSign CLI is hash-only by design.
