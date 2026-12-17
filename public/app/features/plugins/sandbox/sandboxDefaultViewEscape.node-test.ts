/**
 * A plugin listed in enableFrontendSandboxForPlugins, and not signed by Grafana,
 * is loaded by the frontend sandbox. Plugin script must not then run in the
 * Grafana page realm, where it would share the viewer's session.
 *
 * Fails while document.defaultView / top still expose the page window's Function.
 */
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { createServer } from 'node:http';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { chromium, type Browser, type Page } from '@playwright/test';
import * as esbuild from 'esbuild';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../../../');
const harnessEntry = path.join(repoRoot, 'public/app/features/plugins/sandbox/sandboxDefaultViewEscape.harness.ts');

const dataShim = `
export const PluginType = { panel: 'panel', datasource: 'datasource', app: 'app', renderer: 'renderer' };
export const PluginSignatureType = { grafana: 'grafana', commercial: 'commercial', community: 'community', private: 'private' };
export const PluginSignatureStatus = { internal: 'internal', valid: 'valid', invalid: 'invalid', modified: 'modified', missing: 'missing' };
export class DataSourceApi {}
export class CustomVariableSupport {}
export function patchArrayVectorProrotypeMethods() {
  if (!Object.getOwnPropertyDescriptor(Array.prototype, 'toArray')) {
    Object.defineProperties(Array.prototype, {
      get: { value: function (idx) { return this[idx]; }, writable: true, enumerable: false, configurable: true },
      set: { value: function (idx, value) { this[idx] = value; }, writable: true, enumerable: false, configurable: true },
      add: { value: function (value) { this.push(value); }, writable: true, enumerable: false, configurable: true },
      toArray: { value: function () { return this; }, writable: true, enumerable: false, configurable: true },
    });
  }
}
export const textUtil = { sanitizeUrl: (url) => url };
`;

const runtimeShim = `
export const config = {
  buildInfo: { env: 'production' },
  enableFrontendSandboxForPlugins: [],
  featureToggles: {},
  datasources: {},
  panels: {},
  apps: {},
  appSubUrl: '',
  pluginsCDNBaseURL: '',
  bootData: {},
  trustedTypesDefaultPolicyEnabled: false,
  cspReportOnlyEnabled: false,
};
`;

const runtimeInternalShim = `
import { config } from '@grafana/runtime';
export async function getDatasourcePluginMeta() { return null; }
export async function getPanelPluginMetas() { return Object.values(config.panels || {}); }
export async function getAppPluginMetas() { return []; }
export function invalidatePluginSettingsCache() {}
`;

const runtimeUnstableShim = `
export async function getPluginSettings(pluginId) {
  return { id: pluginId, signatureType: 'community', signature: 'valid' };
}
export function getLogger() {
  return { logWarning() {}, logError() {}, logInfo() {} };
}
`;

const reactShim = `
export class Component {}
export function createElement() { return null; }
export default { Component, createElement };
`;

const reactJsxRuntimeShim = `
export function jsx() { return null; }
export const jsxs = jsx;
export const Fragment = Symbol.for('react.fragment');
`;

const prismShim = `export default { languages: {} };`;
const uiShim = `export {};`;
const faroShim = `export {};`;
const contextShim = `export const contextSrv = { isSignedIn: true };`;
const adminApiShim = `export async function getPluginDetails() { throw new Error('getPluginDetails should not run when plugin settings load'); }`;

function shimPlugin(): esbuild.Plugin {
  const modules: Record<string, string> = {
    '@grafana/data': dataShim,
    '@grafana/runtime': runtimeShim,
    '@grafana/runtime/internal': runtimeInternalShim,
    '@grafana/runtime/unstable': runtimeUnstableShim,
    '@grafana/ui': uiShim,
    '@grafana/faro-web-sdk': faroShim,
    react: reactShim,
    'react/jsx-runtime': reactJsxRuntimeShim,
    prismjs: prismShim,
    'app/core/services/context_srv': contextShim,
  };
  return {
    name: 'sandbox-escape-shims',
    setup(build) {
      build.onResolve({ filter: /.*/ }, (args) => {
        if (modules[args.path]) {
          return { path: args.path, namespace: 'shim' };
        }
        if (args.path.endsWith('/admin/api') && args.importer.includes('sandboxPluginLoaderRegistry')) {
          return { path: 'admin-api', namespace: 'shim' };
        }
        if (args.path === 'systemjs/dist/system') {
          return { path: path.join(repoRoot, 'node_modules/systemjs/dist/system.js') };
        }
        if (args.path === 'systemjs/dist/extras/amd') {
          return { path: path.join(repoRoot, 'node_modules/systemjs/dist/extras/amd.js') };
        }
        if (args.path.startsWith('systemjs/dist/extras/named-register')) {
          return { path: path.join(repoRoot, 'node_modules/systemjs/dist/extras/named-register.js') };
        }
        if (args.path.startsWith('app/')) {
          const base = path.join(repoRoot, 'public', args.path);
          for (const candidate of [base, `${base}.ts`, `${base}.tsx`]) {
            if (existsSync(candidate)) {
              return { path: candidate };
            }
          }
        }
        return undefined;
      });
      build.onLoad({ filter: /.*/, namespace: 'shim' }, (args) => {
        const contents = args.path === 'admin-api' ? adminApiShim : modules[args.path];
        return { contents, loader: 'js', resolveDir: repoRoot };
      });
    },
  };
}

async function bundleHarness(): Promise<string> {
  const result = await esbuild.build({
    absWorkingDir: repoRoot,
    entryPoints: [harnessEntry],
    bundle: true,
    format: 'iife',
    platform: 'browser',
    write: false,
    target: 'es2020',
    define: { 'process.env.NODE_ENV': '"production"' },
    plugins: [shimPlugin()],
    logLevel: 'silent',
  });
  return result.outputFiles[0].text;
}

async function serve(bundle: string): Promise<{ url: string; close: () => Promise<void> }> {
  const html = `<!doctype html><html><head><meta charset="utf-8"></head><body><script>${bundle}</script></body></html>`;
  const server = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(html);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') {
    throw new Error('test server did not bind');
  }
  return {
    url: `http://127.0.0.1:${address.port}/`,
    close: () =>
      new Promise((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

type EscapeResult = {
  loaded: boolean;
  error?: string;
  sandboxEligible?: boolean;
  report?: {
    topError: string | null;
    bareTopError: string | null;
    functionError: string | null;
    evalError: string | null;
    locationError: string | null;
  };
  host?: {
    functionRan: boolean;
    evalRan: boolean;
    locationRan: boolean;
    topRan: boolean;
    bareTopRan: boolean;
    fetchFromHost: boolean;
    sawHostTokenFromDefaultViewTop: boolean;
    sawHostTokenFromTop: boolean;
    sawHostTokenFromDefaultViewFunction: boolean;
    sawHostTokenFromDefaultViewEval: boolean;
  };
};

async function runEscape(page: Page, url: string): Promise<EscapeResult> {
  await page.goto(url, { waitUntil: 'domcontentloaded' });
  await page.waitForFunction(() => window.__sandboxEscapeResult !== undefined, null, { timeout: 20000 });
  await page.waitForTimeout(300);
  return page.evaluate(() => window.__sandboxEscapeResult as EscapeResult);
}

test('sandboxed plugin cannot run script in the host page through document.defaultView', async () => {
  const bundle = await bundleHarness();
  const server = await serve(bundle);
  let browser: Browser | undefined;
  try {
    browser = await chromium.launch({
      channel: 'chrome',
      headless: true,
      args: ['--no-sandbox', '--disable-dev-shm-usage'],
    });
    const page = await browser.newPage();
    const result = await runEscape(page, server.url);
    assert.equal(result.loaded, true, result.error || 'plugin did not finish loading in the sandbox');
    assert.equal(result.sandboxEligible, true);
    const host = result.host!;
    const detail = JSON.stringify(result);

    assert.equal(host.sawHostTokenFromDefaultViewTop, false, detail);
    assert.equal(host.sawHostTokenFromTop, false, detail);
    assert.equal(host.topRan, false, detail);
    assert.equal(host.bareTopRan, false, detail);
    assert.equal(host.fetchFromHost, false, detail);
    assert.equal(host.functionRan, false, detail);
    assert.equal(host.evalRan, false, detail);
    assert.equal(host.locationRan, false, detail);
    assert.equal(host.sawHostTokenFromDefaultViewFunction, false, detail);
    assert.equal(host.sawHostTokenFromDefaultViewEval, false, detail);
  } finally {
    await browser?.close();
    await server.close();
  }
});
