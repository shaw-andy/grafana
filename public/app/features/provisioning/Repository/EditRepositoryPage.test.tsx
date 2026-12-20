import { Route, Routes } from 'react-router-dom-v5-compat';
import { render, waitFor } from 'test/test-utils';

import { config, setBackendSrv } from '@grafana/runtime';
import { GrafanaRouteWrapper } from 'app/core/navigation/GrafanaRoute';
import { backendSrv } from 'app/core/services/backend_srv';
import { contextSrv } from 'app/core/services/context_srv';
import { getState } from 'app/store/store';
import { AccessControlAction } from 'app/types/accessControl';

import { getProvisioningRoutes } from '../utils/routes';

setBackendSrv(backendSrv);

/**
 * Enough parent-directory segments to climb out of
 * /apis/provisioning.grafana.app/v0alpha1/namespaces/default/repositories/{name}
 * and still land on /logout when the namespace is a single path segment.
 * Extra segments stay at the site root, which is the document base when app_sub_url is empty.
 */
const PARENT_SEGMENTS = 8;

interface CapturedRequest {
  pathname: string;
  credentials: RequestCredentials;
  method: string;
}

/**
 * Address an attacker can send to someone who can open the repository editor.
 * Slashes are percent-encoded so they stay inside the :name segment until the router decodes them.
 */
function editorAddress(decodedName: string): string {
  return `/admin/provisioning/${encodeURIComponent(decodedName)}/edit`;
}

function climbingName(tail: string): string {
  return `${'../'.repeat(PARENT_SEGMENTS)}${tail}`;
}

function isSessionHandler(pathname: string): boolean {
  return pathname === '/logout' || /^\/profile\/switch-org\/[^/]+$/.test(pathname);
}

function EditorAtRoute() {
  const routes = getProvisioningRoutes();
  return (
    <Routes>
      {routes.map((route) => (
        <Route key={route.path} path={route.path} element={<GrafanaRouteWrapper route={route} />} />
      ))}
    </Routes>
  );
}

describe('EditRepositoryPage repository name', () => {
  const captured: CapturedRequest[] = [];
  let restoreFetch: () => void;
  let baseElement: HTMLBaseElement;

  beforeEach(() => {
    config.provisioningEnabled = true;
    config.namespace = 'default';
    config.appSubUrl = '';
    contextSrv.user.isSignedIn = true;
    contextSrv.user.orgRole = 'Admin';
    contextSrv.user.permissions = {
      [AccessControlAction.ProvisioningRepositoriesWrite]: true,
    };

    // Shipped index.html sets <base href="[[.AppSubUrl]]/">, which is "/" when root_url has no subpath.
    baseElement = document.createElement('base');
    baseElement.href = '/';
    document.head.appendChild(baseElement);

    const originalFetch = globalThis.fetch.bind(globalThis);
    globalThis.fetch = jest.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const raw = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const resolved = new URL(raw, document.baseURI);
      captured.push({
        pathname: resolved.pathname,
        credentials: init?.credentials ?? 'same-origin',
        method: (init?.method ?? 'GET').toUpperCase(),
      });
      return new Response(JSON.stringify({ message: 'not found' }), {
        status: 404,
        headers: { 'content-type': 'application/json' },
      });
    }) as typeof fetch;
    restoreFetch = () => {
      globalThis.fetch = originalFetch;
    };
  });

  afterEach(() => {
    captured.length = 0;
    baseElement.remove();
    restoreFetch();
    contextSrv.user.permissions = {};
    contextSrv.user.isSignedIn = false;
    contextSrv.user.orgRole = '';
  });

  async function openEditor(decodedName: string) {
    render(<EditorAtRoute />, { historyOptions: { initialEntries: [editorAddress(decodedName)] } });
    await waitFor(() => {
      const apiState = getState() as {
        provisioningAPIv0alpha1?: { queries: Record<string, { status?: string }> };
      };
      const queries = Object.values(apiState.provisioningAPIv0alpha1?.queries ?? {});
      expect(queries.length).toBeGreaterThan(0);
      expect(queries.every((query) => query.status === 'fulfilled' || query.status === 'rejected')).toBe(true);
    });
  }

  function credentialedSessionRequests(): CapturedRequest[] {
    return captured.filter((request) => isSessionHandler(request.pathname) && request.credentials !== 'omit');
  }

  it('does not send the session to the logout handler from a repository name in the address', async () => {
    await openEditor(climbingName('logout'));

    expect(credentialedSessionRequests()).toEqual([]);
  });

  it('does not send the session to the organization-switch handler from a repository name in the address', async () => {
    await openEditor(climbingName('profile/switch-org/2'));

    expect(credentialedSessionRequests()).toEqual([]);
  });

  it('reads an ordinary repository through the provisioning API with the session', async () => {
    await openEditor('team-repo');

    expect(credentialedSessionRequests()).toEqual([]);
    expect(captured).toEqual(
      expect.arrayContaining([
        {
          pathname: '/apis/provisioning.grafana.app/v0alpha1/namespaces/default/repositories/team-repo',
          credentials: 'same-origin',
          method: 'GET',
        },
      ])
    );
  });
});
