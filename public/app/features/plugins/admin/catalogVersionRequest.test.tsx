import { fromFetch } from 'rxjs/fetch';
import { render, waitFor } from 'test/test-utils';

import { type PluginErrorCode } from '@grafana/data';
import { setBackendSrv } from '@grafana/runtime';

import { BackendSrv, type BackendSrvDependencies } from '../../../core/services/backend_srv';
import { type ContextSrv } from '../../../core/services/context_srv';

import { PluginDetailsPage } from './components/PluginDetailsPage';
import { mapLocalToCatalog } from './helpers';
import { getLocalPluginMock } from './mocks/mockHelpers';
import { initialState, pluginsAdapter } from './state/reducer';
import { RequestStatus, type LocalPlugin } from './types';

const PLUGIN_ID = 'evil-plugin';
const ESCAPE = '../'.repeat(20);
const ENCODED_ESCAPE = '%2e%2e/'.repeat(20);

type IssuedRequest = {
  url: string;
  method: string;
  credentials: RequestCredentials;
};

const issued: IssuedRequest[] = [];
let pluginsOnDisk: LocalPlugin[] = [];
let restoreFetch: (() => void) | undefined;
let baseElement: HTMLBaseElement | undefined;

beforeEach(() => {
  issued.length = 0;
  baseElement = document.createElement('base');
  // public/views/index.html sets <base href="{{AppSubUrl}}/">. With an empty
  // subpath that is the Grafana origin, which is what parent segments resolve against.
  const origin = window.location.origin && window.location.origin !== 'null' ? window.location.origin : 'http://grafana.example';
  baseElement.href = `${origin}/`;
  document.head.appendChild(baseElement);

  const originalFetch = global.fetch;
  global.fetch = jest.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    // rxjs fromFetch passes the URL string to fetch. The browser resolves it against
    // the document base URL (the <base href> from index.html) and includes cookies
    // for same-origin requests. new URL implements that resolution; jsdom's Request
    // rejects the relative form Grafana produces after stripping the leading slash.
    const raw = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const url = new URL(raw, document.baseURI);
    issued.push({
      url: url.href,
      method: init?.method ?? 'GET',
      credentials: init?.credentials ?? 'same-origin',
    });
    return catalogResponse(url);
  }) as typeof fetch;
  restoreFetch = () => {
    global.fetch = originalFetch;
  };

  const backendSrv = new BackendSrv({
    fromFetch,
    appEvents: { emit: jest.fn(), publish: jest.fn() } as unknown as BackendSrvDependencies['appEvents'],
    contextSrv: { user: { isSignedIn: true, orgId: 1 }, isSignedIn: true } as unknown as ContextSrv,
    logout: jest.fn(),
  });
  setBackendSrv(backendSrv);
});

afterEach(() => {
  restoreFetch?.();
  baseElement?.remove();
});

const sessionChangingVersions: Array<{ label: string; id: string; version: string }> = [
  { label: 'parent segments to logout', id: PLUGIN_ID, version: `${ESCAPE}logout` },
  { label: 'parent segments and a query to logout', id: PLUGIN_ID, version: `${ESCAPE}logout?` },
  { label: 'encoded dot segments to logout', id: PLUGIN_ID, version: `${ENCODED_ESCAPE}logout` },
  { label: 'parent segments to organization switch', id: PLUGIN_ID, version: `${ESCAPE}profile/switch-org/2` },
  {
    label: 'parent segments and a query to organization switch',
    id: PLUGIN_ID,
    version: `${ESCAPE}profile/switch-org/2?`,
  },
  { label: 'plugin id parent segments to logout', id: `${ESCAPE}logout?`, version: '1.2.3' },
];

describe('plugin catalog requests', () => {
  it.each(sessionChangingVersions)(
    'does not send the session cookie when the installed $label',
    async ({ id, version }) => {
      const { store } = renderCatalogDetails(id, version);

      await waitFor(() => {
        const requests = store?.getState().plugins.requests ?? {};
        expect(requests['plugins/fetchPluginInsights']?.status).not.toBe(RequestStatus.Pending);
        expect(requests['plugins/fetchPluginInsights']?.status).toBeDefined();
        expect(requests['plugins/fetchDetails']?.status).not.toBe(RequestStatus.Pending);
        expect(requests['plugins/fetchDetails']?.status).toBeDefined();
      });

      expect(credentialedSessionChanges(issued)).toEqual([]);
    }
  );

  it('still requests catalog data for an ordinary installed version', async () => {
    renderCatalogDetails(PLUGIN_ID, '1.2.3');

    await waitFor(() => {
      expect(issued.some((request) => new URL(request.url).pathname.includes('/versions/1.2.3'))).toBe(true);
    });

    expect(credentialedSessionChanges(issued)).toEqual([]);
  });
});

function renderCatalogDetails(id: string, version: string) {
  const local = localPlugin(id, version);
  pluginsOnDisk = [local];
  const catalog = {
    ...mapLocalToCatalog(local, {
      pluginId: id,
      errorCode: 'modifiedSignature' as PluginErrorCode,
    }),
    isInstalled: true,
  };
  const items = pluginsAdapter.setAll(pluginsAdapter.getInitialState(), [catalog]);

  return render(<PluginDetailsPage pluginId={id} />, {
    preloadedState: {
      plugins: {
        ...initialState,
        items,
      },
    },
  });
}

function localPlugin(id: string, version: string): LocalPlugin {
  const base = getLocalPluginMock();
  return getLocalPluginMock({
    id,
    info: {
      ...base.info,
      version,
    },
  });
}

function catalogResponse(url: URL): Response {
  const path = url.pathname;
  if (path === '/api/plugins' || path === '/api/plugins/') {
    return jsonResponse(pluginsOnDisk);
  }
  if (path === '/api/plugins/errors') {
    return jsonResponse([]);
  }
  if (path === '/api/gnet/plugins') {
    return jsonResponse({ items: [] });
  }
  return jsonResponse({ message: 'not found' }, 404);
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function credentialedSessionChanges(requests: IssuedRequest[]): string[] {
  const origin = new URL(document.querySelector('base')?.href || document.baseURI).origin;
  return requests
    .filter((request) => {
      const url = new URL(request.url);
      const path = url.pathname.replace(/\/+$/, '') || '/';
      const sendsCookies = request.credentials !== 'omit';
      const logout = path === '/logout';
      const switchOrg = /^\/profile\/switch-org\/[^/]+$/.test(path);
      return sendsCookies && url.origin === origin && (logout || switchOrg);
    })
    .map((request) => `${request.method} ${request.url} credentials=${request.credentials}`);
}
