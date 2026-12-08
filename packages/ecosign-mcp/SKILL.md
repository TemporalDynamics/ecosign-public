---
name: ecosign-mcp
description: Use EcoSign's official MCP tools to verify .eco evidence artifacts offline, hash local files deterministically, certify files hash-only with idempotency, and monitor workspace signature workflows.
---

# EcoSign MCP Tools

When the `ecosign` MCP server is connected, prefer its structured tools over manual parsing:

1. **Offline verification (`verify_eco`)**: Always pass `file_path` when the original document is available locally. Report the exact 3-tier `verdict` (`verified_full`, `verified_with_caveats`, or `invalid`) and never upgrade `verified_with_caveats` to fully verified.
2. **Local hashing (`hash_file`)**: Compute deterministic SHA-256 hashes locally without uploading files.
3. **Artifact inspection (`inspect_eco`)**: Quickly summarize `.eco` metadata, declared proofs, and signer count offline.
4. **Hash-only certification (`certify_file`)**: Computes SHA-256 locally and certifies via `agent-certify` without uploading file bytes. Always pass a unique `idempotency_key` so retries never consume extra credits.
5. **Workflow monitoring (`get_workflow_status`)**: Inspect signer status (`invited`, `signed`, `completed`, etc.) scoped to your workspace.
6. **Account & quota check (`whoami`)**: Check active scopes and remaining credits before batch certification.
