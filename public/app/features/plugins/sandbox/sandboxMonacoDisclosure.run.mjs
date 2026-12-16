/**
 * Loads the sandbox harness in headless Chrome. Prints a JSON report to stdout.
 * Kept out of Jest because the jsdom test environment cannot host esbuild or near-membrane.
 */
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import * as esbuild from 'esbuild';
import { chromium } from 'playwright-core';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../../..');
const outfile = path.join(os.tmpdir(), 'sandboxMonacoDisclosure.bundle.js');

const html = `<!doctype html><html><head><meta charset="utf-8"></head><body>
<script>
window.grafanaBootData = {
  user: { theme: 'dark', lightTheme: false, locale: 'en-US', id: 1, isSignedIn: true },
  settings: { featureToggles: {}, buildInfo: { env: 'production', version: 'test', commit: 'test' } },
  navTree: [],
  assets: { dark: '', light: '' }
};
</script>
<script src="/sandboxMonacoDisclosure.bundle.js"></script>
</body></html>`;

await esbuild.build({
  absWorkingDir: repoRoot,
  entryPoints: [path.join(repoRoot, 'public/app/features/plugins/sandbox/sandboxMonacoDisclosure.harness.ts')],
  bundle: true,
  format: 'iife',
  platform: 'browser',
  target: 'es2022',
  outfile,
  conditions: ['@grafana-app/source', 'browser', 'import', 'module', 'default'],
  alias: {
    app: path.join(repoRoot, 'public/app'),
    'systemjs/dist/system': path.join(repoRoot, 'node_modules/systemjs/dist/system.js'),
    'systemjs/dist/extras/amd': path.join(repoRoot, 'node_modules/systemjs/dist/extras/amd.js'),
  },
  loader: {
    '.css': 'empty',
    '.scss': 'empty',
    '.svg': 'empty',
    '.png': 'empty',
    '.gif': 'empty',
    '.woff': 'empty',
    '.woff2': 'empty',
    '.ttf': 'empty',
  },
  define: {
    'process.env.NODE_ENV': '"production"',
  },
  logLevel: 'silent',
});

const server = http.createServer((req, res) => {
  if (req.url?.startsWith('/sandboxMonacoDisclosure.bundle.js')) {
    res.writeHead(200, { 'content-type': 'text/javascript' });
    res.end(fs.readFileSync(outfile));
    return;
  }
  res.writeHead(200, { 'content-type': 'text/html' });
  res.end(html);
});

await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const address = server.address();
if (!address || typeof address === 'string') {
  throw new Error('test server did not bind');
}

const browser = await chromium.launch({
  channel: 'chrome',
  headless: true,
  args: ['--no-sandbox', '--disable-dev-shm-usage'],
});

let report;
try {
  const page = await browser.newPage();
  page.on('pageerror', (error) => {
    console.error('pageerror', error);
  });
  page.on('console', (message) => {
    if (message.type() === 'error') {
      console.error('console', message.text());
    }
  });
  await page.goto(`http://127.0.0.1:${address.port}/`, { waitUntil: 'domcontentloaded' });
  await page.waitForSelector('body[data-done="1"]', { timeout: 120000 });
  report = await page.evaluate(() => window.__RESULT__);
} finally {
  await browser.close();
  await new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
}

process.stdout.write(JSON.stringify(report));
