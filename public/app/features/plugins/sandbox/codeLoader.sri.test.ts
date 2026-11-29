import { webcrypto } from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';

import {
  type AppPluginConfig,
  type DataSourcePluginMeta,
  type PanelPluginMeta,
  PluginLoadingStrategy,
  PluginSignatureStatus,
  PluginSignatureType,
  PluginType,
} from '@grafana/data';
import { config } from '@grafana/runtime';
import { setAppPluginMetas, setDatasourcePluginMetas, setPanelPluginMetas } from '@grafana/runtime/internal';
import { getPluginSettings, setLogger } from '@grafana/runtime/unstable';
import { contextSrv } from 'app/core/services/context_srv';

import { importPluginModule } from '../importer/importPluginModule';

import { getPluginCode } from './codeLoader';
import { shouldLoadPluginInFrontendSandbox } from './sandboxPluginLoaderRegistry';

jest.mock('@locker/near-membrane-dom', () => {
  const actual = jest.requireActual('@locker/near-membrane-dom');
  return {
    __esModule: true,
    default: (...args: unknown[]) => {
      const env = actual.default(...args);
      const original = env.evaluate.bind(env);
      env.evaluate = (code: string) => {
        const trace = (globalThis as { __sandboxTrace?: string[] }).__sandboxTrace;
        trace?.push(`call:${code.slice(0, 160).replace(/\n/g, ' ')}`);
        try {
          const result = original(code);
          trace?.push('return');
          return result;
        } catch (error) {
          trace?.push(`throw:${error instanceof Error ? error.message : String(error)}`);
          throw error;
        }
      };
      return env;
    },
  };
});

jest.mock('@grafana/runtime/unstable', () => {
  const actual = jest.requireActual('@grafana/runtime/unstable');
  return {
    ...actual,
    getPluginSettings: jest.fn(),
  };
});

const getPluginSettingsMock = jest.mocked(getPluginSettings);

// SHA-256 of SIGNED_MODULE_SOURCE, base64, independent of verifySRI.
// Produced with Node WebCrypto subtle.digest('SHA-256') of these exact bytes.
const SIGNED_MODULE_SOURCE =
  'setImmediate("signed-module");define([],function(){return {plugin:{marker:"signed-module"}}});\n//# sourceMappingURL=module.js.map\n';
const SWAPPED_MODULE_SOURCE =
  'setImmediate("swapped-module");define([],function(){return {plugin:{marker:"swapped-module"}}});\n//# sourceMappingURL=module.js.map\n';
const SIGNED_MODULE_SRI = 'sha256-/uj0XElUokxFstArxOOwLwfT/0OxU5N+D4/JzZSHgxc=';

type BodyHandler = (hit: number) => { status: number; body: string; location?: string };

const routes = new Map<string, { hits: number; handler: BodyHandler }>();

let origin = '';
let server: http.Server;
(globalThis as { __sandboxTrace?: string[] }).__sandboxTrace = [];

function route(pathname: string, handler: BodyHandler) {
  routes.set(pathname, { hits: 0, handler });
}

function hits(pathname: string): number {
  return routes.get(pathname)?.hits ?? 0;
}

const silentLogger = {
  logDebug: jest.fn(),
  logError: jest.fn(),
  logInfo: jest.fn(),
  logMeasurement: jest.fn(),
  logWarning: jest.fn(),
};

beforeAll(async () => {
  Object.defineProperty(window, 'crypto', { configurable: true, value: webcrypto });

  // jsdom does not implement Worker. The sandbox reads Worker.prototype while it
  // builds distortions, before it fetches a plugin. The module under test never
  // constructs a worker.
  if (typeof window.Worker === 'undefined') {
    class UnusedWorker {
      postMessage() {}
    }
    Object.defineProperty(window, 'Worker', { configurable: true, writable: true, value: UnusedWorker });
  }

  setLogger('sandbox', silentLogger);
  setLogger('grafana/runtime.plugins.meta', silentLogger);

  server = http.createServer((req, res) => {
    const pathname = new URL(req.url ?? '/', 'http://127.0.0.1').pathname;
    const match = routes.get(pathname);
    const headers: Record<string, string | number> = {
      'access-control-allow-origin': '*',
      'content-type': 'text/javascript; charset=utf-8',
    };
    if (!match) {
      res.writeHead(404, headers);
      res.end('missing');
      return;
    }
    match.hits += 1;
    const response = match.handler(match.hits);
    if (response.location) {
      headers.location = response.location;
    }
    headers['content-length'] = Buffer.byteLength(response.body);
    res.writeHead(response.status, headers);
    res.end(response.body);
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const address = server.address() as AddressInfo;
  origin = `http://127.0.0.1:${address.port}`;
});

afterEach(() => {
  process.env.NODE_ENV = 'test';
});

afterAll(async () => {
  await new Promise<void>((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
  });
});

beforeEach(() => {
  routes.clear();
  (globalThis as { __sandboxTrace?: string[] }).__sandboxTrace = [];
  getPluginSettingsMock.mockReset();
  getPluginSettingsMock.mockImplementation(async (pluginId: string) => {
    return {
      id: pluginId,
      name: pluginId,
      type: PluginType.panel,
      module: '',
      baseUrl: '',
      info: {
        author: { name: '' },
        description: '',
        links: [],
        logos: { small: '', large: '' },
        screenshots: [],
        updated: '',
        version: '1.0.0',
      },
      signature: PluginSignatureStatus.valid,
      signatureType: PluginSignatureType.community,
    };
  });
  contextSrv.isSignedIn = true;
  config.featureToggles.pluginsSriChecks = true;
  config.enableFrontendSandboxForPlugins = [];
  config.pluginsCDNBaseURL = `${origin}/cdn`;
  setDatasourcePluginMetas({});
  setPanelPluginMetas({});
  setAppPluginMetas({});
});

function installMeta(kind: 'datasource' | 'panel' | 'app', pluginId: string, moduleUrl: string, moduleHash?: string) {
  if (kind === 'datasource') {
    setDatasourcePluginMetas({
      [pluginId]: {
        id: pluginId,
        name: pluginId,
        type: PluginType.datasource,
        module: moduleUrl,
        moduleHash,
        baseUrl: moduleUrl,
        info: {
          author: { name: '' },
          description: '',
          links: [],
          logos: { small: '', large: '' },
          screenshots: [],
          updated: '',
          version: '1.0.0',
        },
      } as DataSourcePluginMeta,
    });
    return;
  }
  if (kind === 'panel') {
    setPanelPluginMetas({
      [pluginId]: {
        id: pluginId,
        name: pluginId,
        type: PluginType.panel,
        module: moduleUrl,
        moduleHash,
        baseUrl: moduleUrl,
        info: {
          author: { name: '' },
          description: '',
          links: [],
          logos: { small: '', large: '' },
          screenshots: [],
          updated: '',
          version: '1.0.0',
        },
      } as PanelPluginMeta,
    });
    return;
  }
  setAppPluginMetas({
    [pluginId]: {
      id: pluginId,
      path: moduleUrl,
      moduleHash,
      version: '1.0.0',
      preload: false,
      angular: { detected: false, hideDeprecation: false },
      loadingStrategy: PluginLoadingStrategy.fetch,
      dependencies: { plugins: [] },
      extensions: {},
    } as AppPluginConfig,
  });
}

function sandboxTrace(): string {
  return ((globalThis as { __sandboxTrace?: string[] }).__sandboxTrace ?? []).join('\n');
}

async function loadSandboxedPlugin(pluginId: string, moduleUrl: string): Promise<{ trace: string; error: string }> {
  config.enableFrontendSandboxForPlugins = [pluginId];
  const originalNodeEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = 'production';
  let error = '';
  try {
    const sandboxed = await shouldLoadPluginInFrontendSandbox({ pluginId });
    if (!sandboxed) {
      throw new Error(`plugin ${pluginId} was not loaded through the frontend sandbox`);
    }
    const pending = importPluginModule({
      path: moduleUrl,
      pluginId,
      loadingStrategy: PluginLoadingStrategy.fetch,
      pluginName: pluginId,
      moduleHash: SIGNED_MODULE_SRI,
      version: '1.0.0',
    });
    pending.then(
      () => undefined,
      (loadError: Error) => {
        error = loadError.message;
      }
    );
    const deadline = Date.now() + 5000;
    while (Date.now() < deadline && !error && !sandboxTrace().includes('setImmediate(')) {
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    return { trace: sandboxTrace(), error };
  } finally {
    process.env.NODE_ENV = originalNodeEnv;
  }
}

async function expectMismatchRejected(pluginId: string, moduleUrl: string) {
  const outcome = await loadSandboxedPlugin(pluginId, moduleUrl);
  expect(outcome.trace).not.toContain('swapped-module');
  expect(outcome.error).toContain('Invalid SRI');
}

describe('sandbox plugin integrity', () => {
  test('evaluates a CDN module whose bytes match the manifest hash', async () => {
    const pluginId = 'community-panel-match';
    const moduleUrl = `${origin}/cdn/${pluginId}/1.0.0/public/plugins/${pluginId}/module.js`;
    route(`/cdn/${pluginId}/1.0.0/public/plugins/${pluginId}/module.js`, () => ({
      status: 200,
      body: SIGNED_MODULE_SOURCE,
    }));
    installMeta('panel', pluginId, moduleUrl, SIGNED_MODULE_SRI);

    const outcome = await loadSandboxedPlugin(pluginId, moduleUrl);

    expect(outcome.error).toBe('');
    expect(outcome.trace).toContain('setImmediate("signed-module")');
    expect(outcome.trace).not.toContain('swapped-module');
    expect(hits(`/cdn/${pluginId}/1.0.0/public/plugins/${pluginId}/module.js`)).toBe(1);
  });

  test('rejects a CDN module whose bytes do not match the manifest hash before the sandbox runs it', async () => {
    const pluginId = 'community-panel-swapped';
    const pathname = `/cdn/${pluginId}/1.0.0/public/plugins/${pluginId}/module.js`;
    const moduleUrl = `${origin}${pathname}`;
    route(pathname, () => ({ status: 200, body: SWAPPED_MODULE_SOURCE }));
    installMeta('panel', pluginId, moduleUrl, SIGNED_MODULE_SRI);

    await expectMismatchRejected(pluginId, moduleUrl);
    expect(hits(pathname)).toBe(1);
  });

  test('rejects an app plugin served from the CDN URL recorded on its meta', async () => {
    const pluginId = 'community-app-swapped';
    const pathname = `/cdn/${pluginId}/1.0.0/public/plugins/${pluginId}/module.js`;
    const moduleUrl = `${origin}${pathname}`;
    route(pathname, () => ({ status: 200, body: SWAPPED_MODULE_SOURCE }));
    installMeta('app', pluginId, moduleUrl, SIGNED_MODULE_SRI);

    await expectMismatchRejected(pluginId, moduleUrl);
  });

  test('rejects a non-CDN module URL when the response, including a redirect target, does not match the manifest hash', async () => {
    const pluginId = 'community-datasource-swapped';
    const localPath = `/grafana/public/plugins/${pluginId}/module.js`;
    const cdnPath = `/cdn/${pluginId}/1.0.0/public/plugins/${pluginId}/module.js`;
    const moduleUrl = `${origin}${localPath}`;
    route(localPath, () => ({
      status: 302,
      body: '',
      location: `${origin}${cdnPath}`,
    }));
    route(cdnPath, () => ({ status: 200, body: SWAPPED_MODULE_SOURCE }));
    installMeta('datasource', pluginId, moduleUrl, SIGNED_MODULE_SRI);

    await expectMismatchRejected(pluginId, moduleUrl);
    expect(hits(localPath)).toBe(1);
    expect(hits(cdnPath)).toBe(1);
  });

  test('uses the bytes from the single module fetch when a later request for that URL would differ', async () => {
    const pluginId = 'community-panel-refetch';
    const pathname = `/cdn/${pluginId}/1.0.0/public/plugins/${pluginId}/module.js`;
    const moduleUrl = `${origin}${pathname}`;
    route(pathname, (hit) => ({
      status: 200,
      body: hit === 1 ? SIGNED_MODULE_SOURCE : SWAPPED_MODULE_SOURCE,
    }));
    installMeta('panel', pluginId, moduleUrl, SIGNED_MODULE_SRI);

    const outcome = await loadSandboxedPlugin(pluginId, moduleUrl);

    expect(outcome.error).toBe('');
    expect(outcome.trace).toContain('setImmediate("signed-module")');
    expect(outcome.trace).not.toContain('swapped-module');
    expect(hits(pathname)).toBe(1);
  });

  test('getPluginCode rejects mismatched bytes on the CDN branch and the local branch', async () => {
    const cdnId = 'direct-cdn-check';
    const localId = 'direct-local-check';
    const cdnPath = `/cdn/${cdnId}/1.0.0/public/plugins/${cdnId}/module.js`;
    const localPath = `/grafana/public/plugins/${localId}/module.js`;
    route(cdnPath, () => ({ status: 200, body: SWAPPED_MODULE_SOURCE }));
    route(localPath, () => ({ status: 200, body: SWAPPED_MODULE_SOURCE }));

    async function outcomeOf(load: Promise<string>): Promise<string> {
      try {
        const source = await load;
        return source.includes('swapped-module') ? 'returned swapped module' : 'returned other source';
      } catch (error) {
        return `rejected: ${(error as Error).message}`;
      }
    }

    const cdn = await outcomeOf(
      getPluginCode({
        id: cdnId,
        type: PluginType.panel,
        module: `${origin}${cdnPath}`,
        moduleHash: SIGNED_MODULE_SRI,
      })
    );
    const local = await outcomeOf(
      getPluginCode({
        id: localId,
        type: PluginType.datasource,
        module: `${origin}${localPath}`,
        moduleHash: SIGNED_MODULE_SRI,
      })
    );

    expect([cdn, local]).toEqual([
      'rejected: Invalid SRI for plugin module file',
      'rejected: Invalid SRI for plugin module file',
    ]);
  });

  test('still loads a mismatched module when pluginsSriChecks is disabled', async () => {
    const pluginId = 'community-panel-flag-off';
    const pathname = `/cdn/${pluginId}/1.0.0/public/plugins/${pluginId}/module.js`;
    const moduleUrl = `${origin}${pathname}`;
    route(pathname, () => ({ status: 200, body: SWAPPED_MODULE_SOURCE }));
    installMeta('panel', pluginId, moduleUrl, SIGNED_MODULE_SRI);
    config.featureToggles.pluginsSriChecks = false;

    const outcome = await loadSandboxedPlugin(pluginId, moduleUrl);

    expect(outcome.trace).toContain('setImmediate("swapped-module")');
  });

  test('still loads a mismatched module when the meta has no module hash', async () => {
    const pluginId = 'community-panel-no-hash';
    const pathname = `/cdn/${pluginId}/1.0.0/public/plugins/${pluginId}/module.js`;
    const moduleUrl = `${origin}${pathname}`;
    route(pathname, () => ({ status: 200, body: SWAPPED_MODULE_SOURCE }));
    installMeta('panel', pluginId, moduleUrl, undefined);

    const outcome = await loadSandboxedPlugin(pluginId, moduleUrl);

    expect(outcome.trace).toContain('setImmediate("swapped-module")');
  });
});
