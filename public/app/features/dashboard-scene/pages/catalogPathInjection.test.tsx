import http from 'node:http';
import { fromFetch } from 'rxjs/fetch';
import { cleanup, render, waitFor } from 'test/test-utils';

import { locationSearchToObject, locationService, setBackendSrv } from '@grafana/runtime';
import { getRouteComponentProps } from 'app/core/navigation/mocks/routeProps';
import { BackendSrv, type BackendSrvDependencies } from 'app/core/services/backend_srv';
import { contextSrv } from 'app/core/services/context_srv';
import { DashboardImportK8s } from 'app/features/manage-dashboards/import/components/DashboardImportK8s';
import { DashboardRoutes } from 'app/types/dashboard';

import { UnifiedDashboardScenePageStateManager } from './DashboardScenePageStateManager';

const LOGOUT_PATH = '/logout';
const SWITCH_ORG_PREFIX = '/profile/switch-org/';
const CATALOG_DASHBOARD_ID = '1860';

interface CapturedRequest {
  input: string;
  credentials: RequestCredentials | undefined;
  method: string | undefined;
}

function isSessionChangingPath(pathname: string): boolean {
  return pathname === LOGOUT_PATH || pathname.startsWith(SWITCH_ORG_PREFIX);
}

function sendsSessionCookie(credentials: RequestCredentials | undefined): boolean {
  return credentials === undefined || credentials === 'same-origin' || credentials === 'include';
}

/**
 * Resolves the URL the way the browser resolves a fetch() input against the
 * document base (index.html sets <base href="/"> when there is no subpath),
 * then performs that GET so the path on the wire can be observed.
 */
async function requestPathsOnTheWire(requests: CapturedRequest[]): Promise<string[]> {
  const observed: string[] = [];
  const server = http.createServer((req, res) => {
    observed.push(req.url ?? '');
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{}');
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });

  try {
    const address = server.address();
    if (address === null || typeof address === 'string') {
      throw new Error('probe server did not bind a tcp port');
    }

    for (const request of requests) {
      if (!sendsSessionCookie(request.credentials)) {
        continue;
      }
      const resolved = new URL(request.input, document.baseURI);
      await new Promise<void>((resolve, reject) => {
        const probe = http.request(
          {
            hostname: '127.0.0.1',
            port: address.port,
            method: request.method || 'GET',
            path: `${resolved.pathname}${resolved.search}`,
          },
          (response) => {
            response.resume();
            response.on('end', () => resolve());
          }
        );
        probe.on('error', reject);
        probe.end();
      });
    }
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }

  return observed;
}

async function withCatalogFetch(action: (captured: CapturedRequest[]) => Promise<void>): Promise<CapturedRequest[]> {
  const captured: CapturedRequest[] = [];
  const previousFetch = global.fetch;
  global.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    captured.push({
      input: url,
      credentials: init?.credentials,
      method: init?.method,
    });
    // The request URL is already recorded. A non-OK response stops the loader
    // before it parses a dashboard and issues follow-up requests.
    return new Response(JSON.stringify({ message: 'catalog request rejected' }), {
      status: 400,
      headers: { 'content-type': 'application/json' },
    });
  }) as typeof fetch;

  try {
    await action(captured);
  } finally {
    global.fetch = previousFetch;
  }

  return captured;
}

function installBackendSrv() {
  const backendSrv = new BackendSrv({
    fromFetch,
    appEvents: { emit: jest.fn(), publish: jest.fn() } as unknown as BackendSrvDependencies['appEvents'],
    contextSrv,
    logout: jest.fn(),
  });
  setBackendSrv(backendSrv);
}

function useDocumentBaseHref() {
  let base = document.querySelector('base');
  if (!base) {
    base = document.createElement('base');
    document.head.appendChild(base);
  }
  base.setAttribute('href', '/');
}

function templateSearch(catalogId: string, kind: 'grafana' | 'community'): string {
  const params = new URLSearchParams();
  params.set('gnetId', catalogId);
  if (kind === 'grafana') {
    params.set('datasource', 'prom');
    params.set('pluginId', 'prometheus');
  } else {
    params.set('mappings', '[]');
  }
  return params.toString();
}

function visitTemplate(search: string) {
  const url = `/dashboard/template?${search}`;
  window.history.pushState({}, '', url);
  locationService.push(url);
}

async function loadTemplate(catalogId: string, kind: 'grafana' | 'community'): Promise<CapturedRequest[]> {
  visitTemplate(templateSearch(catalogId, kind));
  const manager = new UnifiedDashboardScenePageStateManager({});
  return withCatalogFetch(async () => {
    await manager.loadDashboard({ uid: '', route: DashboardRoutes.Template });
  });
}

async function loadImport(catalogId: string): Promise<CapturedRequest[]> {
  const search = `?${new URLSearchParams({ gcomDashboardId: catalogId }).toString()}`;
  const parsed = locationSearchToObject(search);
  const props = getRouteComponentProps({
    queryParams: { gcomDashboardId: parsed.gcomDashboardId as string },
    location: {
      pathname: '/dashboard/import',
      search,
      hash: '',
      state: {},
    },
  });

  return withCatalogFetch(async (captured) => {
    const view = render(<DashboardImportK8s {...props} />);
    try {
      await waitFor(() => {
        expect(captured.length).toBeGreaterThan(0);
      });
    } finally {
      view.unmount();
    }
  });
}

describe('catalog id path injection', () => {
  beforeEach(() => {
    useDocumentBaseHref();
    installBackendSrv();
    jest.spyOn(console, 'error').mockImplementation(() => {});
  });

  afterEach(() => {
    cleanup();
    jest.restoreAllMocks();
  });

  describe('dashboard template page', () => {
    it.each([
      {
        loader: 'grafana template loader',
        kind: 'grafana' as const,
        catalogId: '../../../../logout',
        forbiddenPath: LOGOUT_PATH,
      },
      {
        loader: 'grafana template loader',
        kind: 'grafana' as const,
        catalogId: '../../../../profile/switch-org/2',
        forbiddenPath: `${SWITCH_ORG_PREFIX}2`,
      },
      {
        loader: 'community template loader',
        kind: 'community' as const,
        catalogId: '../../../../logout',
        forbiddenPath: LOGOUT_PATH,
      },
      {
        loader: 'community template loader',
        kind: 'community' as const,
        catalogId: '../../../../profile/switch-org/2',
        forbiddenPath: `${SWITCH_ORG_PREFIX}2`,
      },
    ])('$loader does not follow catalog id $catalogId to $forbiddenPath', async ({ kind, catalogId }) => {
      const captured = await loadTemplate(catalogId, kind);
      const observed = await requestPathsOnTheWire(captured);
      const harmful = observed.filter((url) => isSessionChangingPath(new URL(url, 'http://probe.local').pathname));

      expect(harmful).toEqual([]);
    });

    it('still requests a numeric catalog id under the grafana.com dashboard proxy', async () => {
      const captured = await loadTemplate(CATALOG_DASHBOARD_ID, 'grafana');
      const observed = await requestPathsOnTheWire(captured);
      const pathnames = observed.map((url) => new URL(url, 'http://probe.local').pathname);

      expect(pathnames).toContain(`/api/gnet/dashboards/${CATALOG_DASHBOARD_ID}`);
      expect(pathnames.filter(isSessionChangingPath)).toEqual([]);
    });
  });

  describe('dashboard import page', () => {
    it.each([
      { catalogId: '../../../../logout', forbiddenPath: LOGOUT_PATH },
      { catalogId: '../../../../profile/switch-org/2', forbiddenPath: `${SWITCH_ORG_PREFIX}2` },
    ])(
      'does not follow gcomDashboardId $catalogId from the address to $forbiddenPath',
      async ({ catalogId }) => {
        const captured = await loadImport(catalogId);
        const observed = await requestPathsOnTheWire(captured);
        const harmful = observed.filter((url) => isSessionChangingPath(new URL(url, 'http://probe.local').pathname));

        expect(harmful).toEqual([]);
      }
    );
  });
});
