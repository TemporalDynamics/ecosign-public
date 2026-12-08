/**
 * Self-contained SEP-1865 MCP App HTML viewer for `verify_eco` results.
 * Zero external scripts/CDNs; adapts automatically to host theme CSS variables.
 */

export const VERIFY_VIEWER_RESOURCE_URI = 'ui://ecosign/verify-viewer.html';

export const VERIFY_VIEWER_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>EcoSign .eco Verification Viewer</title>
  <style>
    :root {
      color-scheme: light dark;
      --bg: var(--color-background-primary, #ffffff);
      --bg-secondary: var(--color-background-secondary, #f6f7f9);
      --fg: var(--color-text-primary, #111827);
      --fg-muted: var(--color-text-secondary, #4b5563);
      --border: var(--color-border-primary, #e5e7eb);
      --ok-bg: #ecfdf5;
      --ok-fg: #065f46;
      --ok-border: #a7f3d0;
      --warn-bg: #fffbeb;
      --warn-fg: #92400e;
      --warn-border: #fde68a;
      --err-bg: #fef2f2;
      --err-fg: #991b1b;
      --err-border: #fecaca;
      --radius: 10px;
      --font-sans: var(--font-sans, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif);
      --font-mono: var(--font-mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace);
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: var(--color-background-primary, #111318);
        --bg-secondary: var(--color-background-secondary, #1a1d24);
        --fg: var(--color-text-primary, #f3f4f6);
        --fg-muted: var(--color-text-secondary, #9ca3af);
        --border: var(--color-border-primary, #2b303b);
        --ok-bg: #052e16;
        --ok-fg: #86efac;
        --ok-border: #14532d;
        --warn-bg: #451a03;
        --warn-fg: #fcd34d;
        --warn-border: #78350f;
        --err-bg: #450a0a;
        --err-fg: #fca5a5;
        --err-border: #7f1d1d;
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 14px;
      background: var(--bg);
      color: var(--fg);
      font-family: var(--font-sans);
      font-size: 13px;
      line-height: 1.45;
    }
    .card {
      border: 1px solid var(--border);
      border-radius: var(--radius);
      background: var(--bg-secondary);
      padding: 14px;
    }
    .banner {
      border-radius: 8px;
      padding: 10px 12px;
      border: 1px solid var(--border);
      margin-bottom: 12px;
    }
    .banner.verified_full { background: var(--ok-bg); color: var(--ok-fg); border-color: var(--ok-border); }
    .banner.verified_with_caveats { background: var(--warn-bg); color: var(--warn-fg); border-color: var(--warn-border); }
    .banner.invalid { background: var(--err-bg); color: var(--err-fg); border-color: var(--err-border); }
    .badge {
      display: inline-block;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      margin-bottom: 4px;
    }
    h1 { margin: 0 0 4px 0; font-size: 15px; }
    p { margin: 0; }
    .section { margin-top: 12px; }
    .section-title {
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--fg-muted);
      margin-bottom: 6px;
    }
    .mono {
      font-family: var(--font-mono);
      font-size: 11.5px;
      word-break: break-all;
    }
    .proof-list {
      display: grid;
      gap: 6px;
    }
    .proof-row {
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 8px 10px;
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 10px;
    }
    .proof-kind { font-weight: 600; text-transform: uppercase; font-size: 11px; }
    .proof-detail { color: var(--fg-muted); font-size: 12px; margin-top: 2px; }
    .pill {
      font-size: 11px;
      font-weight: 600;
      padding: 2px 8px;
      border-radius: 999px;
      border: 1px solid var(--border);
      white-space: nowrap;
    }
    .muted { color: var(--fg-muted); }
    .empty { padding: 12px; color: var(--fg-muted); text-align: center; }
  </style>
</head>
<body>
  <div id="root" class="card">
    <div class="empty">Waiting for EcoSign offline verification result…</div>
  </div>
  <script>
    (function () {
      const root = document.getElementById('root');
      let nextId = 1;

      function escapeHtml(str) {
        return String(str ?? '')
          .replace(/&/g, '&amp;')
          .replace(/</g, '&lt;')
          .replace(/>/g, '&gt;')
          .replace(/"/g, '&quot;');
      }

      function render(data) {
        if (!data || typeof data !== 'object') {
          root.innerHTML = '<div class="empty">No structured verification result available.</div>';
          return;
        }
        const verdict = data.verdict || 'invalid';
        const label =
          verdict === 'verified_full'
            ? 'VERIFIED FULL (OFFLINE)'
            : verdict === 'verified_with_caveats'
              ? 'VERIFIED WITH CAVEATS (OFFLINE)'
              : 'INVALID / TAMPERED';
        const rows = (data.verdict_view && Array.isArray(data.verdict_view.proofRows))
          ? data.verdict_view.proofRows
          : [];
        const fileCheck = data.file_check || {};
        const warnings = Array.isArray(data.warnings) ? data.warnings : [];
        const errors = Array.isArray(data.errors) ? data.errors : [];

        let html = '<div class="banner ' + escapeHtml(verdict) + '">';
        html += '<div class="badge">' + escapeHtml(label) + '</div>';
        html += '<h1>' + escapeHtml(data.title || 'EcoSign Evidence Verdict') + '</h1>';
        html += '<p>' + escapeHtml(data.subtitle || '') + '</p>';
        html += '</div>';

        if (fileCheck.checked) {
          html += '<div class="section"><div class="section-title">Local File SHA-256 Check</div>';
          html += '<div><strong>' + (fileCheck.matches ? 'MATCH' : 'MISMATCH') + '</strong>';
          if (fileCheck.matched_field) html += ' (' + escapeHtml(fileCheck.matched_field) + ')';
          html += '</div><div class="mono muted">' + escapeHtml(fileCheck.file_sha256 || '') + '</div></div>';
        }

        html += '<div class="section"><div class="section-title">Cryptographic Proofs</div><div class="proof-list">';
        if (rows.length === 0) {
          html += '<div class="muted">No external proofs declared in this .eco artifact.</div>';
        } else {
          for (const row of rows) {
            html += '<div class="proof-row"><div>';
            html += '<div class="proof-kind">' + escapeHtml(row.kind) + '</div>';
            html += '<div class="proof-detail">' + escapeHtml(row.detail) + '</div>';
            html += '</div><span class="pill">' + escapeHtml(row.badgeLabel || row.state) + '</span></div>';
          }
        }
        html += '</div></div>';

        if (warnings.length > 0) {
          html += '<div class="section"><div class="section-title">Warnings</div><ul>';
          for (const w of warnings) html += '<li>' + escapeHtml(w) + '</li>';
          html += '</ul></div>';
        }
        if (errors.length > 0) {
          html += '<div class="section"><div class="section-title">Errors</div><ul>';
          for (const e of errors) html += '<li>' + escapeHtml(e) + '</li>';
          html += '</ul></div>';
        }
        root.innerHTML = html;
      }

      function applyHostStyles(ctx) {
        if (!ctx || typeof ctx !== 'object') return;
        const vars = ctx.styles && ctx.styles.variables;
        if (vars && typeof vars === 'object') {
          for (const [k, v] of Object.entries(vars)) {
            if (typeof v === 'string') document.documentElement.style.setProperty(k, v);
          }
        }
      }

      window.addEventListener('message', (event) => {
        const msg = event.data;
        if (!msg || typeof msg !== 'object') return;
        if (msg.method === 'ui/notifications/tool-result' && msg.params) {
          render(msg.params.structuredContent || msg.params);
        } else if (msg.method === 'ui/notifications/host-context-changed' && msg.params) {
          applyHostStyles(msg.params);
        } else if (msg.id && msg.result && msg.result.hostContext) {
          applyHostStyles(msg.result.hostContext);
          window.parent.postMessage({ jsonrpc: '2.0', method: 'ui/notifications/initialized', params: {} }, '*');
        }
      });

      window.parent.postMessage({
        jsonrpc: '2.0',
        id: nextId++,
        method: 'ui/initialize',
        params: {
          protocolVersion: '2026-01-26',
          appInfo: { name: 'ecosign-verify-viewer', version: '0.1.0' },
          appCapabilities: {}
        }
      }, '*');
    })();
  </script>
</body>
</html>
`;
