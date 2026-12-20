import { Route, Routes, useParams } from 'react-router-dom-v5-compat';
import { render, screen, waitFor } from 'test/test-utils';

import { config, setBackendSrv, setGrafanaLiveSrv } from '@grafana/runtime';
import { GrafanaRouteWrapper } from 'app/core/navigation/GrafanaRoute';
import { backendSrv } from 'app/core/services/backend_srv';
import { contextSrv } from 'app/core/services/context_srv';
import { AccessControlAction } from 'app/types/accessControl';

import { CONNECTIONS_URL } from '../constants';
import { MockGrafanaLiveSrv } from '../mocks/server';
import { getProvisioningRoutes } from '../utils/routes';

import ConnectionFormPage from './ConnectionFormPage';

// One URL path segment. React Router decodes it to a connection name that
// contains slashes, parent-directory segments, and a question mark.
const TRAVERSAL_SEGMENT = '%2F..%2F..%2F..%2F..%2F..%2F..%2F..%2F..%2Flogout%3F';
const TRAVERSAL_NAME = '/../../../../../../../../logout?';

interface IssuedRequest {
  url: string;
  method: string;
  credentials: RequestCredentials;
}

const issued: IssuedRequest[] = [];
const realFetch = window.fetch.bind(window);

function resolvedRequest(request: IssuedRequest): URL {
  return new URL(request.url, document.baseURI);
}

function isSessionLogout(request: IssuedRequest): boolean {
  const resolved = resolvedRequest(request);
  const page = new URL(document.baseURI);
  return request.method === 'GET' && resolved.origin === page.origin && resolved.pathname === '/logout';
}

function EditorUnderTest() {
  const { name = '' } = useParams();
  return (
    <>
      <output data-testid="connection-name">{name}</output>
      <ConnectionFormPage />
    </>
  );
}

function renderEditor(nameSegment: string) {
  const registered = getProvisioningRoutes().find((route) => route.path === `${CONNECTIONS_URL}/:name/edit`);
  if (!registered) {
    throw new Error('connection edit route is not registered');
  }

  const route = { ...registered, component: EditorUnderTest };

  return render(
    <Routes>
      <Route path={route.path} element={<GrafanaRouteWrapper route={route} />} />
    </Routes>,
    { historyOptions: { initialEntries: [`${CONNECTIONS_URL}/${nameSegment}/edit`] } }
  );
}

function grantConnectionWrite() {
  contextSrv.user.isSignedIn = true;
  contextSrv.isSignedIn = true;
  contextSrv.user.orgId = 1;
  contextSrv.user.orgRole = 'Admin';
  contextSrv.user.permissions = {
    ...(contextSrv.user.permissions ?? {}),
    [AccessControlAction.ProvisioningConnectionsWrite]: true,
  };
}

describe('ConnectionFormPage connection name', () => {
  let base: HTMLBaseElement;
  const originalProvisioningEnabled = config.provisioningEnabled;
  const originalNamespace = config.namespace;

  beforeEach(() => {
    issued.length = 0;
    config.provisioningEnabled = true;
    config.namespace = 'default';
    grantConnectionWrite();
    setBackendSrv(backendSrv);
    setGrafanaLiveSrv(new MockGrafanaLiveSrv());

    base = document.createElement('base');
    base.href = '/';
    document.head.appendChild(base);

    window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase();
      const credentials = init?.credentials ?? (input instanceof Request ? input.credentials : 'same-origin');
      issued.push({ url, method, credentials });
      return new Response(JSON.stringify({ items: [] }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };
  });

  afterEach(() => {
    window.fetch = realFetch;
    base.remove();
    config.provisioningEnabled = originalProvisioningEnabled;
    config.namespace = originalNamespace;
  });

  it('requests an ordinary connection repository list without calling logout', async () => {
    renderEditor('github-prod');

    await waitFor(() => {
      expect(
        issued.some((request) => resolvedRequest(request).pathname.endsWith('/connections/github-prod/repositories'))
      ).toBe(true);
    });

    expect(issued.filter(isSessionLogout)).toEqual([]);
    expect(issued.every((request) => request.credentials === 'same-origin')).toBe(true);
  });

  it('does not sign the editor out when the connection name is one encoded path segment', async () => {
    renderEditor(TRAVERSAL_SEGMENT);

    expect((await screen.findByTestId('connection-name')).textContent).toBe(TRAVERSAL_NAME);

    await waitFor(() => {
      expect(issued.length).toBeGreaterThan(0);
    });

    const logout = issued.filter(isSessionLogout);
    expect(logout).toEqual([]);
  });
});
