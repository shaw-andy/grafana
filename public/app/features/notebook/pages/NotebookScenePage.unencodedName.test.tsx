import { configureStore } from '@reduxjs/toolkit';
import { Route, Routes } from 'react-router-dom-v5-compat';
import { type UnknownAction } from 'redux';
import { act, render, waitFor } from 'test/test-utils';

import { API_GROUP, API_VERSION } from '@grafana/api-clients/rtkq/dashboard/v2beta1';
import { config, setBackendSrv } from '@grafana/runtime';
import { setTestFlags } from '@grafana/test-utils/unstable';
import { dashboardAPIv2beta1 } from 'app/api/clients/dashboard/v2beta1';
import { backendSrv } from 'app/core/services/backend_srv';
import { contextSrv } from 'app/core/services/context_srv';
import { getAppRoutes } from 'app/routes/routes';
import { AccessControlAction } from 'app/types/accessControl';

import { NOTEBOOKS_BASE_URL } from '../urls';

import { getNotebookPageStateManager } from './NotebookPageStateManager';
import { NotebookScenePage } from './NotebookScenePage';

// getAppRoutes pulls plugin routes that read the Redux store. This file only needs the notebook
// route descriptor, which does not.
jest.mock('app/features/plugins/routes', () => ({
  getAppPluginRoutes: () => [],
}));

const NOTEBOOKS_FLAG = 'dashboard.notebooks';
const NOTEBOOK_ROUTE_PATH = `${NOTEBOOKS_BASE_URL}/:uid/:slug?`;

// The api client issues its request through the backend service.
setBackendSrv(backendSrv);

// loadNotebook dispatches through the app store. Route that to a store that actually runs the
// dashboard v2beta1 client, the same way the notebook page does in the app.
const createTestStore = () =>
  configureStore({
    reducer: { [dashboardAPIv2beta1.reducerPath]: dashboardAPIv2beta1.reducer },
    middleware: (getDefaultMiddleware) =>
      getDefaultMiddleware({ serializableCheck: false, immutableCheck: false }).concat(dashboardAPIv2beta1.middleware),
  });

let testStore: ReturnType<typeof createTestStore>;

jest.mock('app/store/store', () => {
  const actual = jest.requireActual('app/store/store');
  return {
    ...actual,
    dispatch: jest.fn((action: UnknownAction) => (testStore ? testStore.dispatch(action) : action)),
  };
});

interface CapturedRequest {
  input: string;
  credentials?: RequestCredentials;
}

/**
 * Parent-directory segments, one URL segment, that climb from the notebooks resource path back to
 * the site root and then continue at `suffix` (`logout`, or `profile/switch-org/<id>`).
 *
 * The depth is the notebooks URL the generated client builds: group, version and namespace are
 * public boot config, so a link can include exactly enough `..` segments.
 */
function encodedNotebookName(suffix: string): string {
  const prefix = `/apis/${API_GROUP}/${API_VERSION}/namespaces/${config.namespace}/notebooks`;
  const depth = prefix.split('/').filter(Boolean).length;
  return encodeURIComponent(`${'../'.repeat(depth)}${suffix}`);
}

/**
 * Resolve a request URL the way the browser resolves `fetch` against the document base.
 * `public/views/index.html` sets `<base href="[[.AppSubUrl]]/" />`. With the default server
 * root (`serve_from_sub_path` off, `AppSubURL` empty) that href is `/`.
 */
function browserUrl(input: string): URL {
  const href = document.querySelector('base')?.getAttribute('href');
  if (!href) {
    throw new Error('document base href is not set');
  }
  return new URL(input, new URL(href, window.location.href));
}

function isSessionEndingPath(pathname: string): boolean {
  if (pathname === '/logout' || pathname === '/logout/') {
    return true;
  }
  return /^\/profile\/switch-org\/[^/]+\/?$/.test(pathname);
}

/** `same-origin` and `include` send the session cookie on a same-origin GET. `omit` does not. */
function carriesSessionCookie(target: URL, credentials?: RequestCredentials): boolean {
  const mode = credentials ?? 'same-origin';
  if (mode === 'omit') {
    return false;
  }
  if (mode === 'include') {
    return true;
  }
  return target.origin === window.location.origin;
}

function sessionEndingTargets(captured: CapturedRequest[]): string[] {
  return captured
    .map((request) => {
      const target = browserUrl(request.input);
      return carriesSessionCookie(target, request.credentials) && isSessionEndingPath(target.pathname)
        ? target.pathname
        : undefined;
    })
    .filter((pathname): pathname is string => pathname !== undefined);
}

describe('NotebookScenePage notebook name', () => {
  let captured: CapturedRequest[];
  let restoreFetch: () => void;
  let removeBase: () => void;
  const previousPermissions = contextSrv.user.permissions;
  const previousSignedIn = contextSrv.isSignedIn;
  const previousUserSignedIn = contextSrv.user.isSignedIn;

  beforeEach(() => {
    testStore = createTestStore();
    captured = [];

    const base = document.createElement('base');
    base.setAttribute('href', '/');
    document.head.appendChild(base);
    removeBase = () => base.remove();

    const previousFetch = global.fetch;
    const capture: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      captured.push({ input: url, credentials: init?.credentials });
      return new Response(JSON.stringify({ message: 'not found' }), {
        status: 404,
        headers: { 'content-type': 'application/json' },
      });
    };
    global.fetch = capture;
    window.fetch = capture;
    restoreFetch = () => {
      global.fetch = previousFetch;
      window.fetch = previousFetch;
    };

    // A signed-in viewer. The notebooks reader role grants notebooks:read to Viewer, and the
    // notebook route allows the page when evaluatePermission returns an empty list.
    contextSrv.user.isSignedIn = true;
    contextSrv.isSignedIn = true;
    contextSrv.user.permissions = { [AccessControlAction.NotebooksRead]: true };
  });

  afterEach(async () => {
    await act(async () => {
      getNotebookPageStateManager().clearState();
      getNotebookPageStateManager().clearSceneCache();
      setTestFlags({});
    });
    contextSrv.user.permissions = previousPermissions;
    contextSrv.isSignedIn = previousSignedIn;
    contextSrv.user.isSignedIn = previousUserSignedIn;
    restoreFetch();
    removeBase();
  });

  function notebookRouteAllowsViewer(): boolean {
    const route = getAppRoutes().find((candidate) => candidate.path === NOTEBOOK_ROUTE_PATH);
    if (!route?.roles) {
      throw new Error(`notebook route ${NOTEBOOK_ROUTE_PATH} is not registered`);
    }
    // Empty means the guard renders the page. ['Reject'] redirects home.
    return route.roles().length === 0;
  }

  function renderNotebook(url: string) {
    expect(notebookRouteAllowsViewer()).toBe(true);

    render(
      <Routes>
        <Route path={NOTEBOOK_ROUTE_PATH} element={<NotebookScenePage />} />
      </Routes>,
      { historyOptions: { initialEntries: [url] } }
    );
  }

  async function waitForLoadToSettle() {
    await waitFor(() => {
      const state = getNotebookPageStateManager().state;
      const attempted = state.loadError !== undefined || state.scene !== undefined || captured.length > 0;
      expect(attempted && state.isLoading === false).toBe(true);
    });
  }

  it('loads an ordinary notebook from the notebooks API', async () => {
    setTestFlags({ [NOTEBOOKS_FLAG]: true });

    renderNotebook(`${NOTEBOOKS_BASE_URL}/nb-safe`);
    await waitForLoadToSettle();

    const paths = captured.map((request) => browserUrl(request.input).pathname);
    expect(paths).toContain(`/apis/${API_GROUP}/${API_VERSION}/namespaces/${config.namespace}/notebooks/nb-safe`);
    expect(sessionEndingTargets(captured)).toEqual([]);
  });

  it('does not send the session cookie to logout when the notebook name climbs out of the API path', async () => {
    setTestFlags({ [NOTEBOOKS_FLAG]: true });

    renderNotebook(`${NOTEBOOKS_BASE_URL}/${encodedNotebookName('logout')}`);
    await waitForLoadToSettle();

    expect(sessionEndingTargets(captured)).toEqual([]);
  });

  it('does not send the session cookie to the organization switch page when the notebook name climbs there', async () => {
    setTestFlags({ [NOTEBOOKS_FLAG]: true });

    renderNotebook(`${NOTEBOOKS_BASE_URL}/${encodedNotebookName('profile/switch-org/2')}`);
    await waitForLoadToSettle();

    expect(sessionEndingTargets(captured)).toEqual([]);
  });

  it('does not request logout or an organization switch when notebooks are disabled', async () => {
    setTestFlags({ [NOTEBOOKS_FLAG]: false });

    renderNotebook(`${NOTEBOOKS_BASE_URL}/${encodedNotebookName('logout')}`);

    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0));
    });

    expect(sessionEndingTargets(captured)).toEqual([]);
    expect(getNotebookPageStateManager().state.scene).toBeUndefined();
  });
});
