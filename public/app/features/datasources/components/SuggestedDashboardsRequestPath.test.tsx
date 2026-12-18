import { act, fireEvent, render, screen, waitFor } from 'test/test-utils';

import { type DataSourceInstanceSettings } from '@grafana/data';
import { config, setBackendSrv, setPluginComponentsHook, setPluginLinksHook } from '@grafana/runtime';
import { setDataSourceInstanceSettings } from '@grafana/runtime/internal';
import { backendSrv } from 'app/core/services/backend_srv';
import { fetchProvisionedDashboards } from 'app/features/dashboard/dashgrid/DashboardLibrary/api/dashboardLibraryApi';

import { getMockDataSource } from '../mocks/dataSourcesMocks';

import { BuildDashboardButton } from './BuildDashboardButton';
import { DataSourceTestingStatus } from './DataSourceTestingStatus';
import { clearDashboardCache } from './SuggestedDashboardsLoader';

setPluginLinksHook(() => ({ links: [], isLoading: false }));
setPluginComponentsHook(() => ({ components: [], isLoading: false }));

/**
 * Parent-directory sequence that ends at logout, then a question mark so the
 * trailing "/dashboards" becomes the query instead of part of the path.
 * Backslashes are included because the browser's URL parser treats them as slashes.
 */
const LOGOUT_TYPES = ['../../logout?', '..\\..\\logout?'];

interface CapturedRequest {
  input: RequestInfo | URL;
  init?: RequestInit;
}

const captured: CapturedRequest[] = [];

function installAppBase(href: string) {
  let base = document.querySelector('base');
  if (!base) {
    base = document.createElement('base');
    document.head.prepend(base);
  }
  base.setAttribute('href', href);
}

function requestTarget(input: RequestInfo | URL): string {
  if (typeof input === 'string') {
    return input;
  }
  if (input instanceof URL) {
    return input.toString();
  }
  return input.url;
}

/** Relative URLs are resolved against the document base URL, which `<base href>` sets. */
function resolvedRequest(input: RequestInfo | URL): URL {
  return new URL(requestTarget(input), document.baseURI);
}

function logoutPath(): string {
  return new URL('logout', document.baseURI).pathname;
}

function isPluginDashboardsRequest(input: RequestInfo | URL): boolean {
  return requestTarget(input).includes('api/plugins/');
}

function staysOnPluginDashboards(input: RequestInfo | URL): boolean {
  const resolved = resolvedRequest(input);
  const root = new URL('api/plugins/', document.baseURI);
  if (resolved.origin !== root.origin || !resolved.pathname.startsWith(root.pathname)) {
    return false;
  }
  const remainder = resolved.pathname.slice(root.pathname.length);
  return /^[^/]+\/dashboards$/.test(remainder);
}

function sendsSessionCookie(init?: RequestInit): boolean {
  const credentials = init?.credentials ?? 'same-origin';
  return credentials === 'same-origin' || credentials === 'include';
}

function describeCall(call: CapturedRequest) {
  return {
    pathname: resolvedRequest(call.input).pathname,
    credentials: call.init?.credentials ?? 'same-origin',
    pluginDashboards: isPluginDashboardsRequest(call.input),
    staysOnPluginDashboards: isPluginDashboardsRequest(call.input) ? staysOnPluginDashboards(call.input) : undefined,
  };
}

function expectNoSessionLogout() {
  const described = captured.map(describeCall);
  const sessionLogout = described.filter(
    (call) => call.pathname === logoutPath() && sendsSessionCookie({ credentials: call.credentials })
  );
  expect(sessionLogout).toEqual([]);

  for (const call of described) {
    if (call.pluginDashboards) {
      expect(call.staysOnPluginDashboards).toBe(true);
    }
  }
}

function seedDatasource(uid: string, type: string) {
  const settings = {
    id: 7,
    uid,
    name: uid,
    type,
    access: 'proxy',
    jsonData: {},
    readOnly: false,
    meta: {
      id: type,
      name: type,
      type: 'datasource',
      module: '',
      baseUrl: '',
      info: {
        author: { name: '' },
        description: '',
        links: [],
        logos: { small: '', large: '' },
        screenshots: [],
        updated: '',
        version: '',
      },
    },
  } as DataSourceInstanceSettings;
  setDataSourceInstanceSettings({ [uid]: settings }, uid);
}

describe('suggested dashboards request path', () => {
  const originalFetch = global.fetch;

  beforeEach(() => {
    captured.length = 0;
    clearDashboardCache();
    config.featureToggles.suggestedDashboards = true;
    installAppBase('/');
    // The index document's base URL is what fetch uses for a relative plugin path.
    expect(new URL('api/plugins/../../logout?/dashboards', document.baseURI).pathname).toBe(logoutPath());
    global.fetch = jest.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      captured.push({ input, init });
      const target = requestTarget(input);
      const body = target.includes('api/gnet/') ? { page: 1, pages: 1, items: [] } : [];
      return new Response(JSON.stringify(body), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }) as typeof fetch;
    setBackendSrv(backendSrv);
  });

  afterEach(() => {
    config.featureToggles.suggestedDashboards = false;
    global.fetch = originalFetch;
  });

  describe('fetchProvisionedDashboards', () => {
    it.each(LOGOUT_TYPES)('does not request logout for datasource type %j', async (datasourceType) => {
      await fetchProvisionedDashboards(datasourceType);

      expectNoSessionLogout();
    });

    it('requests plugin dashboards for an ordinary datasource type with the session cookie', async () => {
      await fetchProvisionedDashboards('prometheus');

      const pluginCalls = captured.filter((call) => isPluginDashboardsRequest(call.input));
      expect(pluginCalls).toHaveLength(1);
      expect(staysOnPluginDashboards(pluginCalls[0].input)).toBe(true);
      expect(resolvedRequest(pluginCalls[0].input).pathname).toBe('/api/plugins/prometheus/dashboards');
      expect(pluginCalls[0].init?.credentials).toBe('same-origin');
    });
  });

  describe('Build a dashboard', () => {
    it.each(LOGOUT_TYPES)(
      'does not send the signed-in viewer to logout when the menu opens for type %j',
      async (datasourceType) => {
        const uid = `uid-${datasourceType.length}`;
        seedDatasource(uid, datasourceType);

        render(
          <BuildDashboardButton
            dataSource={getMockDataSource({ uid, type: datasourceType, typeName: 'Unknown' })}
            size="md"
            fill="solid"
            context="datasource_page"
          />
        );

        fireEvent.click(screen.getByRole('button', { name: /Build a dashboard/i }));

        await waitFor(() => {
          expect(screen.getByRole('menuitem', { name: 'From suggestions' })).toBeInTheDocument();
        });
        // The plugin request is issued from the dropdown's open handler. Let that promise settle
        // before asserting, including when the handler refuses to call fetch.
        await act(async () => {
          await new Promise((resolve) => setTimeout(resolve, 0));
        });

        expectNoSessionLogout();
      }
    );
  });

  describe('datasource test success banner', () => {
    it.each(['/', '/grafana/'])(
      'does not send the signed-in viewer to logout when suggested dashboards load under base %s',
      async (baseHref) => {
        installAppBase(baseHref);
        expect(new URL('api/plugins/../../logout?/dashboards', document.baseURI).pathname).toBe(logoutPath());
        const uid = `banner-${baseHref.length}`;
        const datasourceType = '../../logout?';
        seedDatasource(uid, datasourceType);

        render(
          <DataSourceTestingStatus
            exploreUrl="/explore"
            dataSource={getMockDataSource({ uid, type: datasourceType, typeName: 'Unknown' })}
            testingStatus={{ status: 'success', message: 'Data source is working', details: { message: 'ok' } }}
          />
        );

        await waitFor(() => {
          expect(screen.queryByTestId('Spinner')).not.toBeInTheDocument();
        });

        expectNoSessionLogout();
      }
    );
  });
});
