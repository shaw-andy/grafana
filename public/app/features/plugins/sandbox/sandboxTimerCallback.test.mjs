/**
 * Runs the plugin sandbox timer path in Chrome.
 *
 * These assertions fail while a sandboxed plugin can pass a non-function to a
 * page timer that compiles strings. They pass once that value is ignored and
 * function callbacks still run.
 *
 *   node public/app/features/plugins/sandbox/sandboxTimerCallback.test.mjs
 *
 * Requires `yarn install --immutable` and Google Chrome on PATH.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../../../');
const esbuild = require(path.join(repoRoot, 'node_modules/esbuild'));
const { chromium } = require(path.join(repoRoot, 'node_modules/@playwright/test'));

const harnessPath = path.join(path.dirname(fileURLToPath(import.meta.url)), 'sandboxTimerCallback.harness.ts');

function resolveGrafanaImport(specifier) {
  if (specifier.startsWith('.')) {
    return null;
  }
  const base = path.join(repoRoot, 'public', specifier);
  const candidates = [base, `${base}.ts`, `${base}.tsx`, path.join(base, 'index.ts'), path.join(base, 'index.tsx')];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      return candidate;
    }
  }
  return null;
}

async function bundleHarness() {
  const outfile = path.join(os.tmpdir(), `sandbox-timer-harness-${process.pid}.js`);
  await esbuild.build({
    entryPoints: [harnessPath],
    bundle: true,
    format: 'iife',
    platform: 'browser',
    outfile,
    conditions: ['@grafana-app/source', 'import', 'browser', 'default'],
    define: {
      // setDatasourcePluginMetas only installs metas when this is "test".
      'process.env.NODE_ENV': '"test"',
    },
    loader: {
      '.css': 'empty',
      '.svg': 'empty',
      '.png': 'empty',
      '.jpg': 'empty',
      '.gif': 'empty',
      '.webp': 'empty',
      '.ttf': 'empty',
      '.woff': 'empty',
      '.woff2': 'empty',
      '.eot': 'empty',
    },
    plugins: [
      {
        name: 'grafana-public-paths',
        setup(build) {
          build.onResolve({ filter: /^@locker\/near-membrane-dom\/custom-devtools-formatter$/ }, () => {
            return {
              path: path.join(repoRoot, 'node_modules/@locker/near-membrane-dom/dist/custom-devtools-formatter.cjs.js'),
            };
          });
          build.onResolve({ filter: /^systemjs\// }, (args) => {
            const relative = args.path.slice('systemjs/'.length);
            const file = path.join(
              repoRoot,
              'node_modules/systemjs',
              relative.endsWith('.js') ? relative : `${relative}.js`
            );
            return { path: file };
          });
          build.onResolve({ filter: /.*/ }, (args) => {
            if (args.path.startsWith('.') || args.path.startsWith('/') || args.path.includes(':')) {
              return null;
            }
            // Package specifiers are resolved by esbuild. App imports use the
            // tsconfig path mapping onto public/.
            if (!args.path.startsWith('@') && !args.path.startsWith('node:')) {
              const resolved = resolveGrafanaImport(args.path);
              if (resolved) {
                return { path: resolved };
              }
            }
            return null;
          });
        },
      },
    ],
  });
  return outfile;
}

function serve(bundlePath) {
  const server = http.createServer((req, res) => {
    if (req.url?.startsWith('/harness.js')) {
      res.setHeader('content-type', 'text/javascript');
      fs.createReadStream(bundlePath).pipe(res);
      return;
    }
    res.setHeader('content-type', 'text/html; charset=utf-8');
    res.end('<!doctype html><html><head></head><body><script src="/harness.js"></script></body></html>');
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      resolve({ server, port: address.port });
    });
  });
}

async function loadReport() {
  const bundlePath = await bundleHarness();
  const { server, port } = await serve(bundlePath);
  const browser = await chromium.launch({ channel: 'chrome', headless: true });
  try {
    const page = await browser.newPage();
    const pageErrors = [];
    page.on('pageerror', (error) => pageErrors.push(String(error)));
    await page.goto(`http://127.0.0.1:${port}/`, { waitUntil: 'load' });
    const report = await page.evaluate(() => window.__runSandboxTimerTests());
    report.pageErrors = pageErrors;
    return report;
  } finally {
    await browser.close();
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(bundlePath, { force: true });
  }
}

const report = await loadReport();

test('the browser timer compiles a string callback in the page', () => {
  assert.equal(report.browserStringTimer, 'host');
});

test('a sandboxed plugin setImmediate string does not run in the page', () => {
  assert.equal(report.cases.setImmediateString.error, undefined);
  assert.equal(report.cases.setImmediateString.attribute, null);
});

test('a sandboxed plugin setImmediate string still does not run when extra arguments are passed', () => {
  assert.equal(report.cases.setImmediateStringWithExtraArg.error, undefined);
  assert.equal(report.cases.setImmediateStringWithExtraArg.attribute, null);
});

test('a sandboxed plugin setImmediate String object does not run in the page', () => {
  assert.equal(report.cases.setImmediateStringObject.error, undefined);
  assert.equal(report.cases.setImmediateStringObject.attribute, null);
});

test('a sandboxed plugin setImmediate object with toString does not run in the page', () => {
  assert.equal(report.cases.setImmediateToStringObject.error, undefined);
  assert.equal(report.cases.setImmediateToStringObject.attribute, null);
});

test('a sandboxed plugin setTimeout string does not run in the page', () => {
  assert.equal(report.cases.windowSetTimeoutString.error, undefined);
  assert.equal(report.cases.windowSetTimeoutString.attribute, null);
});

test('a sandboxed plugin setInterval string does not run in the page', () => {
  assert.equal(report.cases.windowSetIntervalString.error, undefined);
  assert.equal(report.cases.windowSetIntervalString.attribute, null);
});

test('a sandboxed plugin setImmediate function still runs', () => {
  assert.equal(report.cases.setImmediateFunction.error, undefined);
  assert.equal(report.cases.setImmediateFunction.attribute, 'ran');
});

test('a sandboxed plugin setTimeout function still runs', () => {
  assert.equal(report.cases.windowSetTimeoutFunction.error, undefined);
  assert.equal(report.cases.windowSetTimeoutFunction.attribute, 'ran');
});

test('a sandboxed plugin setInterval function still runs', () => {
  assert.equal(report.cases.windowSetIntervalFunction.error, undefined);
  assert.equal(report.cases.windowSetIntervalFunction.attribute, 'ran');
});
