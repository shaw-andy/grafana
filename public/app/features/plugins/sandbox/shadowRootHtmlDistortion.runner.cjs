const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

const esbuild = require('esbuild');
const { chromium } = require('playwright-core');

async function main() {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'shadow-root-html-'));
  const bundlePath = path.join(directory, 'probe.js');
  const repoRoot = path.resolve(__dirname, '../../../../..');
  await esbuild.build({
    entryPoints: [path.join(__dirname, 'shadowRootHtmlDistortion.harness.ts')],
    bundle: true,
    format: 'iife',
    platform: 'browser',
    outfile: bundlePath,
    conditions: ['@grafana-app/source', 'browser', 'import', 'module', 'default'],
    define: {
      'process.env.NODE_ENV': '"production"',
    },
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
      '.jpg': 'empty',
      '.gif': 'empty',
      '.woff': 'empty',
      '.woff2': 'empty',
      '.ttf': 'empty',
    },
    logLevel: 'silent',
  });

  const server = http.createServer((request, response) => {
    if (request.url && request.url.startsWith('/probe.js')) {
      response.writeHead(200, { 'content-type': 'text/javascript' });
      fs.createReadStream(bundlePath).pipe(response);
      return;
    }
    response.writeHead(200, { 'content-type': 'text/html' });
    response.end(`<!doctype html><html><head></head><body>
<script>window.grafanaBootData = { settings: { buildInfo: { env: "production", version: "test", commit: "test" }, featureToggles: {} }, user: {}, navTree: [] };</script>
<script src="/probe.js"></script>
</body></html>`);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  const port = typeof address === 'object' && address ? address.port : 0;

  const browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH || '/usr/local/bin/google-chrome',
    headless: true,
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  });
  const pageErrors = [];
  try {
    const page = await browser.newPage();
    page.on('pageerror', (error) => {
      pageErrors.push(error.message);
    });
    await page.goto(`http://127.0.0.1:${port}/`, { waitUntil: 'load' });
    const sinks = await page.evaluate(async () => {
      const run = window.__runShadowRootHtmlProbes;
      if (!run) {
        throw new Error('sandbox probe harness did not install');
      }
      return run();
    });
    process.stdout.write(JSON.stringify({ sinks, pageErrors }));
  } finally {
    await browser.close();
    await new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
  }
}

main().catch((error) => {
  process.stderr.write(String(error && error.stack ? error.stack : error));
  process.exit(1);
});
