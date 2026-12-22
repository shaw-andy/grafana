/**
 * Bundles the real frontend sandbox and loads a plugin in headless Chrome.
 * Prints one JSON object describing whether plugin script ran in the host page.
 */
import { chromium } from '@playwright/test';
import esbuild from 'esbuild';
import { readFileSync } from 'node:fs';
import { mkdtemp } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../../..');
const harness = path.join(path.dirname(fileURLToPath(import.meta.url)), 'sandboxScriptInsertion.harness.ts');

function chromeExecutable() {
  const candidates = [
    process.env.CHROME_BIN,
    process.env.CHROME_PATH,
    '/opt/google/chrome/chrome',
    '/usr/bin/google-chrome',
    '/usr/local/bin/google-chrome',
  ].filter(Boolean);
  return candidates[0];
}

const directory = await mkdtemp(path.join(tmpdir(), 'sandbox-script-insertion-'));
const bundlePath = path.join(directory, 'probe.js');
await esbuild.build({
  absWorkingDir: repoRoot,
  entryPoints: [harness],
  bundle: true,
  format: 'iife',
  platform: 'browser',
  target: 'chrome120',
  outfile: bundlePath,
  conditions: ['@grafana-app/source', 'browser', 'import', 'module', 'default'],
  define: {
    'process.env.NODE_ENV': '"production"',
  },
  loader: {
    '.css': 'empty',
    '.svg': 'empty',
    '.ttf': 'empty',
    '.png': 'empty',
    '.jpg': 'empty',
    '.gif': 'empty',
    '.webp': 'empty',
    '.woff': 'empty',
    '.woff2': 'empty',
  },
  plugins: [
    {
      name: 'resolve-extensionless-systemjs',
      setup(build) {
        build.onResolve({ filter: /^systemjs\// }, (args) => ({
          path: path.join(repoRoot, 'node_modules', args.path.endsWith('.js') ? args.path : `${args.path}.js`),
        }));
      },
    },
  ],
  logLevel: 'silent',
  legalComments: 'none',
});

const server = createServer((request, response) => {
  const url = request.url ?? '/';
  if (url.startsWith('/probe.js')) {
    response.writeHead(200, {
      'Content-Type': 'text/javascript; charset=utf-8',
      'Cache-Control': 'no-store',
    });
    response.end(readFileSync(bundlePath));
    return;
  }
  response.writeHead(200, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  response.end(
    '<!DOCTYPE html><html><head><title>sandbox probe</title></head><body><script src="/probe.js"></script></body></html>'
  );
});

await new Promise((resolve, reject) => {
  server.once('error', reject);
  server.listen(0, '127.0.0.1', () => resolve());
});
const port = server.address().port;

const browser = await chromium.launch({
  executablePath: chromeExecutable(),
  args: ['--no-sandbox', '--disable-dev-shm-usage'],
});

try {
  const page = await browser.newPage();
  const pageErrors = [];
  page.on('pageerror', (error) => {
    pageErrors.push(error.message);
  });
  await page.goto(`http://127.0.0.1:${port}/`, { waitUntil: 'domcontentloaded' });
  await page.waitForFunction(() => window.__sandboxProbeResult !== undefined, undefined, { timeout: 60000 });
  const result = await page.evaluate(() => window.__sandboxProbeResult);
  process.stdout.write(JSON.stringify({ ...result, pageErrors }));
} finally {
  await browser.close();
  await new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
}
