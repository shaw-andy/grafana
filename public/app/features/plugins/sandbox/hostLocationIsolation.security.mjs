/**
 * Security spec for the frontend plugin sandbox host Location.
 *
 * A plugin loaded through importPluginModuleInSandbox must not be able to
 * navigate the Grafana page, or cause the browser to request a session-changing
 * route, by writing a location. The same must hold for href, assign, and replace,
 * for the rewritten window.location binding and for document.location.
 *
 * These tests fail while that navigation still reaches the host page.
 *
 * Run:
 *   yarn install --immutable
 *   node public/app/features/plugins/sandbox/hostLocationIsolation.security.mjs
 */
import { createRequire } from 'node:module';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import test from 'node:test';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '../../../../..');
const shims = path.join(here, 'hostLocationIsolation/shims');
const depRoot = process.env.SANDBOX_TEST_NODE_MODULES || path.join(repoRoot, 'node_modules');

function packageDir(name) {
  const dir = path.join(depRoot, name);
  if (!existsSync(dir)) {
    throw new Error(`Missing ${name} under ${depRoot}. Run yarn install --immutable first.`);
  }
  return dir;
}

const require = createRequire(path.join(packageDir('esbuild'), 'package.json'));
const esbuild = require('esbuild');

const SESSION_ROUTES = ['/logout', '/profile/switch-org/'];

// loadScriptIntoSandbox is not exercised. Plugin script nodes reach it only when
// appendChild sees `arg instanceof HTMLScriptElement`, and a membrane proxy does not.

const cases = [
  ['window.location href logout', 'window.location.href = origin + "/logout"'],
  ['window.location assign logout', 'window.location.assign(origin + "/logout")'],
  ['window.location replace logout', 'window.location.replace(origin + "/logout")'],
  ['window.location href org switch', 'window.location.href = origin + "/profile/switch-org/2"'],
  ['window.location assign org switch', 'window.location.assign(origin + "/profile/switch-org/2")'],
  ['window.location replace org switch', 'window.location.replace(origin + "/profile/switch-org/2")'],
  ['WINDOW.LOCATION href logout', 'WINDOW.LOCATION.href = origin + "/logout"'],
  ['document.location href logout', 'document.location.href = origin + "/logout"'],
  ['document.location assign logout', 'document.location.assign(origin + "/logout")'],
  ['document.location replace org switch', 'document.location.replace(origin + "/profile/switch-org/2")'],
  ['javascript href', 'window.location.href = "javascript:window.__xss=1"'],
  ['javascript assign', 'window.location.assign("javascript:window.__xss=1")'],
  ['javascript replace', 'window.location.replace("javascript:window.__xss=1")'],
  ['data href', 'window.location.href = "data:text/html,escaped"'],
  ['vbscript href', 'window.location.href = "vbscript:msgbox(1)"'],
  ['bracket location href logout', 'window["location"].href = origin + "/logout"'],
  ['bracket location assign logout', 'window["location"].assign(origin + "/logout")'],
];

function harnessSource() {
  return `
    import { importPluginModuleInSandbox } from ${JSON.stringify(
      path.join(repoRoot, 'public/app/features/plugins/sandbox/sandboxPluginLoader.ts')
    )};

    const params = new URLSearchParams(location.search);
    const statement = params.get('statement');
    const origin = location.origin;
    const payload = statement.replaceAll('origin +', JSON.stringify(origin) + ' +');
    const moduleSource = \`try { \${payload} } catch (e) {}
      define([], function () { return { plugin: {} }; });\`;

    window.fetch = async () => {
      return new Response(moduleSource, { status: 200, headers: { 'content-type': 'text/javascript' } });
    };

    window.__xss = 0;
    try {
      await importPluginModuleInSandbox({ pluginId: 'evil-plugin' });
      document.documentElement.dataset.contained = '1';
    } catch (e) {
      document.documentElement.dataset.contained = '1';
      document.documentElement.dataset.error = String(e).slice(0, 400);
    }
    document.documentElement.dataset.xss = String(window.__xss);
    document.documentElement.dataset.path = location.pathname;
  `;
}

async function bundle() {
  const dir = mkdtempSync(path.join(tmpdir(), 'sandbox-location-'));
  const entry = path.join(dir, 'harness.mjs');
  const outfile = path.join(dir, 'harness.js');
  writeFileSync(entry, harnessSource());
  await esbuild.build({
    entryPoints: [entry],
    bundle: true,
    format: 'esm',
    outfile,
    define: { 'process.env.NODE_ENV': '"production"' },
    jsx: 'automatic',
    alias: {
      '@grafana/data': path.join(shims, 'grafanaData.js'),
      '@grafana/runtime': path.join(shims, 'grafanaRuntime.js'),
      '@grafana/runtime/internal': path.join(shims, 'grafanaRuntimeInternal.js'),
      '@grafana/runtime/unstable': path.join(shims, 'grafanaRuntimeUnstable.js'),
      '@grafana/faro-web-sdk': path.join(shims, 'faro.js'),
      'app/core/trustedTypePolicies': path.join(shims, 'trustedTypes.js'),
      react: path.join(shims, 'react.js'),
      'react/jsx-runtime': path.join(shims, 'reactJsxRuntime.js'),
      prismjs: path.join(shims, 'prism.js'),
      lodash: path.join(packageDir('lodash'), 'lodash.js'),
      dompurify: packageDir('dompurify'),
      systemjs: packageDir('systemjs'),
      '@locker/near-membrane-dom': packageDir('@locker/near-membrane-dom'),
      '@locker/near-membrane-shared': packageDir('@locker/near-membrane-shared'),
    },
    loader: { '.css': 'empty' },
  });
  return readFileSync(outfile, 'utf8');
}

function startServer(bundleText) {
  const requests = [];
  const server = createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    requests.push(url.pathname);
    if (url.pathname === '/harness.js') {
      res.writeHead(200, { 'content-type': 'text/javascript' });
      res.end(bundleText);
      return;
    }
    if (url.pathname === '/harness.html') {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<!doctype html><html><body><script type="module" src="/harness.js"></script></body></html>');
      return;
    }
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('navigated ' + url.pathname);
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        port,
        requests,
        close: () => new Promise((done) => server.close(done)),
      });
    });
  });
}

function runChrome(url) {
  return new Promise((resolve, reject) => {
    const chrome = process.env.CHROME_BIN || '/usr/bin/google-chrome';
    const child = spawn(
      chrome,
      [
        '--headless=new',
        '--disable-gpu',
        '--no-sandbox',
        '--virtual-time-budget=8000',
        '--dump-dom',
        url,
      ],
      { stdio: ['ignore', 'pipe', 'pipe'] }
    );
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    child.on('error', reject);
    child.on('close', (code) => {
      if (code !== 0 && !stdout) {
        reject(new Error(`chrome exited ${code}: ${stderr.slice(-500)}`));
        return;
      }
      resolve(stdout);
    });
  });
}

function assertContained(name, html, requests) {
  const sessionHits = requests.filter((pathname) =>
    SESSION_ROUTES.some((route) => pathname === route || pathname.startsWith(route))
  );
  const contained = html.includes('data-contained="1"');
  const xss = html.match(/data-xss="([^"]*)"/)?.[1] ?? '';
  const leftOrigin = html.includes('navigated ') && !contained;
  assert.equal(
    sessionHits.length,
    0,
    `${name}: sandboxed plugin caused a request to ${sessionHits.join(', ') || 'a session route'}`
  );
  assert.equal(leftOrigin, false, `${name}: sandboxed plugin navigated the host page`);
  assert.equal(xss === '' || xss === '0', true, `${name}: sandboxed plugin ran script in the host page`);
  assert.equal(contained, true, `${name}: plugin sandbox did not finish loading.\n${html.slice(0, 500)}`);
}

const bundleText = await bundle();
const server = await startServer(bundleText);

for (const [name, statement] of cases) {
  test(name, async () => {
    const before = server.requests.length;
    const url =
      `http://127.0.0.1:${server.port}/harness.html?` + new URLSearchParams({ statement }).toString();
    const html = await runChrome(url);
    assertContained(name, html, server.requests.slice(before));
  });
}

test.after(async () => {
  await server.close();
});
