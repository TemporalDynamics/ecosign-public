import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PKG_ROOT = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(PKG_ROOT, '..', '..');

const requireFromRoot = createRequire(path.join(REPO_ROOT, 'package.json'));
const esbuild = requireFromRoot('esbuild');

const distDir = path.join(PKG_ROOT, 'dist');
const outFile = path.join(distDir, 'ecosign-mcp.mjs');
fs.mkdirSync(distDir, { recursive: true });

await esbuild.build({
  entryPoints: [path.join(PKG_ROOT, 'src', 'server.ts')],
  outfile: outFile,
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node20',
  nodePaths: [path.join(REPO_ROOT, 'node_modules')],
  banner: {
    js: '#!/usr/bin/env node\nimport { createRequire as __ecosignMcpCreateRequire } from "node:module"; const require = __ecosignMcpCreateRequire(import.meta.url);',
  },
  logLevel: 'info',
});

fs.chmodSync(outFile, 0o755);
console.log(`Built ${outFile}`);
