import { render, waitFor } from '@testing-library/react';
import { createBrowserHistory } from 'history';
import { type ReactNode } from 'react';
import { Route, Routes, matchRoutes } from 'react-router-dom-v5-compat';
import { TestProvider } from 'test/helpers/TestProvider';

import { locationService } from '@grafana/runtime';
import { FlagKeys, getFeatureFlagClient } from '@grafana/runtime/internal';
import { configureStore } from 'app/store/configureStore';

import { setPluginFunctionsHook } from '../../../../packages/grafana-runtime/src/services/pluginExtensions/usePluginFunctions';
import { setPluginLinksHook } from '../../../../packages/grafana-runtime/src/services/pluginExtensions/usePluginLinks';
import Connections from '../connections/Connections';
import { ROUTES } from '../connections/constants';
import { DataSourceDashboardsPage } from '../connections/pages/DataSourceDashboardsPage';
import { EditDataSourcePage } from '../connections/pages/EditDataSourcePage';
import { getRoutes } from '../connections/routes';

import { getDataSourceByUid } from './api';
import { DataSourceDashboards } from './components/DataSourceDashboards';
import { EditDataSource } from './components/EditDataSource';
import { loadDataSource } from './state/actions';
import { useInitDataSourceSettings } from './state/hooks';

/**
 * Addresses a signed-in user can open. The id is one path segment; percent-encoding
 * keeps the parent-directory markers from being resolved before the application loads.
 */
const LOGOUT_ADDRESS = '/connections/datasources/edit/..%2F..%2F..%2Flogout';
const ORG_SWITCH_ADDRESS = '/connections/datasources/edit/..%2F..%2F..%2Fprofile%2Fswitch-org%2F2';
const DASHBOARDS_LOGOUT_ADDRESS = '/connections/datasources/edit/..%2F..%2F..%2Flogout/dashboards';
const SAFE_UID = 'abc123';

const EDIT_PATTERN = ROUTES.DataSourcesEdit;
const DASHBOARDS_PATTERN = ROUTES.DataSourcesDashboards;

interface CapturedRequest {
  pathname: string;
  method: string;
  credentials: RequestCredentials | undefined;
}

let captured: CapturedRequest[] = [];
let restoreFetch: (() => void) | undefined;

function installBaseHref() {
  let base = document.querySelector('base');
  if (!base) {
    base = document.createElement('base');
    document.head.appendChild(base);
  }
  base.setAttribute('href', '/');
}

function sendsSessionCookie(credentials: RequestCredentials | undefined) {
  // The Fetch default is same-origin, which attaches this origin's cookies.
  return credentials === undefined || credentials === 'same-origin' || credentials === 'include';
}

function isLogoutOrOrgSwitch(request: CapturedRequest) {
  if (request.method !== 'GET' || !sendsSessionCookie(request.credentials)) {
    return false;
  }
  return request.pathname === '/logout' || request.pathname.startsWith('/profile/switch-org/');
}

function installFetchRecorder() {
  const original = window.fetch;
  window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const raw = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const method = (
      init?.method ?? (typeof input !== 'string' && !(input instanceof URL) ? input.method : 'GET')
    ).toUpperCase();
    const credentials =
      init?.credentials ?? (typeof input !== 'string' && !(input instanceof URL) ? input.credentials : undefined);
    const resolved = new URL(raw, document.baseURI);
    captured.push({ pathname: resolved.pathname, method, credentials });
    return new Response(JSON.stringify({ message: 'not found' }), {
      status: 404,
      headers: { 'content-type': 'application/json' },
    });
  };
  restoreFetch = () => {
    window.fetch = original;
  };
}

/**
 * Same history implementation the running app uses to read the address, then the same
 * route matcher the settings pages use to read the id.
 */
function idFromAddress(address: string, pattern: string): string {
  window.history.pushState(null, '', address);
  const history = createBrowserHistory();
  const matches = matchRoutes([{ path: pattern }], history.location);
  const uid = matches?.[0]?.params.uid;
  if (!uid) {
    throw new Error(`no id matched ${pattern} for ${history.location.pathname}`);
  }
  return uid;
}

async function waitForLoadAttempt(store: ReturnType<typeof configureStore>) {
  await waitFor(() => {
    const loadError = store.getState().dataSourceSettings.loadError;
    const relevant = captured.some(
      (request) =>
        isLogoutOrOrgSwitch(request) ||
        request.pathname.includes('/datasources/') ||
        request.pathname.includes('/apis/')
    );
    expect(relevant || Boolean(loadError)).toBe(true);
  });
}

async function loadByUid(uid: string) {
  try {
    await getDataSourceByUid(uid);
  } catch {
    // The load is expected to fail once the request is refused or the id is not a data source.
  }
}

function SettingsRoutes({ children }: { children?: ReactNode }) {
  return (
    <Routes>
      <Route path={DASHBOARDS_PATTERN} element={<DataSourceDashboardsPage />} />
      <Route path={EDIT_PATTERN} element={<EditDataSourcePage />} />
      {children}
    </Routes>
  );
}

describe('data source settings id request', () => {
  beforeAll(() => {
    setPluginFunctionsHook(() => ({ functions: [], isLoading: false }));
    setPluginLinksHook(() => ({ links: [], isLoading: false }));
  });

  beforeEach(() => {
    captured = [];
    installBaseHref();
    installFetchRecorder();
    jest.spyOn(console, 'error').mockImplementation(() => {});
    jest.spyOn(console, 'log').mockImplementation(() => {});
    jest.spyOn(console, 'warn').mockImplementation(() => {});
    expect(getFeatureFlagClient().getBooleanValue(FlagKeys.DatasourcesConfigUiUseNewDatasourceCRUDAPIs, false)).toBe(
      false
    );
  });

  afterEach(() => {
    restoreFetch?.();
    locationService.push('/');
    window.history.pushState(null, '', '/');
    jest.restoreAllMocks();
  });

  it('requests a normal id on the data source API', async () => {
    await loadByUid(SAFE_UID);

    expect(captured.map((request) => request.pathname)).toContain(`/api/datasources/uid/${SAFE_UID}`);
  });

  it('does not log the user out when the settings id is parent-directory segments', async () => {
    const uid = idFromAddress(LOGOUT_ADDRESS, EDIT_PATTERN);
    expect(uid).toContain('..');

    await loadByUid(uid);

    expect(captured.filter(isLogoutOrOrgSwitch)).toEqual([]);
  });

  it('does not switch organization when the settings id is an organization switch path', async () => {
    const uid = idFromAddress(ORG_SWITCH_ADDRESS, EDIT_PATTERN);
    expect(uid).toContain('..');
    expect(uid).toContain('switch-org');

    await loadByUid(uid);

    expect(captured.filter(isLogoutOrOrgSwitch)).toEqual([]);
  });

  it('does not log the user out when loadDataSource receives that id', async () => {
    const uid = idFromAddress(LOGOUT_ADDRESS, EDIT_PATTERN);
    const store = configureStore();

    try {
      await store.dispatch(loadDataSource(uid));
    } catch {
      // The load is expected to fail once the request is refused or the id is not a data source.
    }

    expect(captured.filter(isLogoutOrOrgSwitch)).toEqual([]);
  });

  it('does not switch organization when the settings hook loads that id', async () => {
    const uid = idFromAddress(ORG_SWITCH_ADDRESS, EDIT_PATTERN);

    function Probe() {
      useInitDataSourceSettings(uid);
      return null;
    }

    const store = configureStore();
    render(
      <TestProvider store={store}>
        <Probe />
      </TestProvider>
    );

    await waitForLoadAttempt(store);
    expect(captured.filter(isLogoutOrOrgSwitch)).toEqual([]);
  });

  it('does not log the user out when the edit page loads', async () => {
    locationService.push(LOGOUT_ADDRESS);
    const store = configureStore();

    render(
      <TestProvider store={store}>
        <SettingsRoutes />
      </TestProvider>
    );

    await waitForLoadAttempt(store);
    expect(captured.filter(isLogoutOrOrgSwitch)).toEqual([]);
  });

  it('does not log the user out when the dashboards page loads', async () => {
    const uid = idFromAddress(DASHBOARDS_LOGOUT_ADDRESS, DASHBOARDS_PATTERN);
    expect(uid).toContain('..');
    locationService.push(DASHBOARDS_LOGOUT_ADDRESS);
    const store = configureStore();

    render(
      <TestProvider store={store}>
        <SettingsRoutes />
      </TestProvider>
    );

    await waitForLoadAttempt(store);
    expect(captured.filter(isLogoutOrOrgSwitch)).toEqual([]);
  });

  it('does not log the user out when the connections routes load the edit page', async () => {
    expect(getRoutes().some((route) => route.path === '/connections/*')).toBe(true);
    locationService.push(LOGOUT_ADDRESS);
    const store = configureStore();

    render(
      <TestProvider store={store}>
        <Routes>
          <Route path="/connections/*" element={<Connections />} />
        </Routes>
      </TestProvider>
    );

    await waitForLoadAttempt(store);
    expect(captured.filter(isLogoutOrOrgSwitch)).toEqual([]);
  });

  it('does not log the user out when the edit or dashboards components load that id', async () => {
    const uid = idFromAddress(LOGOUT_ADDRESS, EDIT_PATTERN);
    const store = configureStore();

    render(
      <TestProvider store={store}>
        <EditDataSource uid={uid} />
        <DataSourceDashboards uid={uid} />
      </TestProvider>
    );

    await waitForLoadAttempt(store);
    expect(captured.filter(isLogoutOrOrgSwitch)).toEqual([]);
  });
});
