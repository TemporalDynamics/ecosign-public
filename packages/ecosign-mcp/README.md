# `@ecosign/mcp`

Official offline-first **Model Context Protocol (MCP)** stdio server for EcoSign.

Lets AI agents (Antigravity, Claude Desktop, Cursor, and any MCP client) verify `.eco` evidence artifacts offline, compute local SHA-256 document hashes, certify local files hash-only with scoped API keys and idempotency, and check workspace signature workflow status — **without ever uploading original files**.

## Build (from repository root)

```bash
npm run mcp:build
```

## Configure in Antigravity / Claude Desktop / Cursor (`mcp_config.json`)

```json
{
  "mcpServers": {
    "ecosign": {
      "command": "node",
      "args": ["/absolute/path/to/ecosign/packages/ecosign-mcp/dist/ecosign-mcp.mjs"],
      "env": {
        "ECOSIGN_API_KEY": "es_live_..."
      }
    }
  }
}
```

> **Offline-only mode:** Omit `ECOSIGN_API_KEY` if you only need `verify_eco`, `hash_file`, and `inspect_eco` — those tools run 100% offline with zero credentials and zero network access.

## Exposed Tools

| Tool | Network | Required Scope | Description |
| :--- | :--- | :--- | :--- |
| `verify_eco` | Offline | None | Full cryptographic `.eco` verification + optional local file SHA-256 check (`verified_full` / `verified_with_caveats` / `invalid`) + MCP App UI (`ui://ecosign/verify-viewer.html`). |
| `hash_file` | Offline | None | Deterministic streaming SHA-256 hash of a local file. |
| `inspect_eco` | Offline | None | Summarizes `.eco` metadata, hashes, signature algorithm, and declared proofs. |
| `certify_file` | Hash-only API | `certify:write` | Hashes locally, certifies via `agent-certify` (with `Idempotency-Key`), consumes 1 workspace credit, writes `.eco` to disk. |
| `get_workflow_status` | API | `workflow:read` | Lists or inspects workspace signature workflows & sanitized signer progress. |
| `whoami` | API | Any active key | Shows workspace ID, API key scopes, and remaining credit summary. |
