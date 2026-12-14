import { configureStore } from '@reduxjs/toolkit';
import { cleanup, render, waitFor } from '@testing-library/react';
import { type ComponentType, type ReactNode, useEffect } from 'react';
import { MemoryRouter, Route, Routes, useLocation, useParams } from 'react-router-dom-v5-compat';
import { of } from 'rxjs';

import { setBackendSrv } from '@grafana/runtime';
import { provisioningAPIv0alpha1 } from 'app/api/clients/provisioning/v0alpha1';
import { BackendSrv, type BackendSrvDependencies } from 'app/core/services/backend_srv';
import { getProvisioningRoutes } from 'app/features/provisioning/utils/routes';
import { dispatch, setStore } from 'app/store/store';
import { DashboardRoutes } from 'app/types/dashboard';

import {
  DashboardScenePageStateManager,
  DashboardScenePageStateManagerV2,
} from './DashboardScenePageStateManager';

/**
 * Parent-directory segments are percent-encoded inside one URL segment.
 * The browser keeps that segment intact, so the preview route still matches,
 * and the router restores the encoded slashes when it reads the splat.
 */
const TRAVERSAL = '%2e%2e%2f'.repeat(24) + 'logout';

interface CapturedRequest {
  url: string;
  init?: RequestInit;
}

const requests: CapturedRequest[] = [];

function browserPathname(link: string): string {
  return new URL(link, 'http://localhost').pathname;
}

function resolvedPathname(url: string): string {
  return new URL(url, document.baseURI).pathname;
}

function sendsSessionCookie(init?: RequestInit): boolean {
  const credentials = init?.credentials;
  return credentials === undefined || credentials === 'same-origin' || credentials === 'include';
}

function credentialedLogoutRequests(): string[] {
  return requests
    .filter((request) => sendsSessionCookie(request.init) && resolvedPathname(request.url) === '/logout')
    .map((request) => request.url);
}

function routeByPath(fragment: string): string {
  const route = getProvisioningRoutes().find((candidate) => candidate.path.includes(fragment));
  if (!route) {
    throw new Error(`provisioning route containing ${fragment} is not registered`);
  }
  return route.path;
}

function TestRouter({ initialPath, children }: { initialPath: string; children: ReactNode }) {
  return (
    <MemoryRouter
      initialEntries={[initialPath]}
      future={{ v7_startTransition: true, v7_relativeSplatPath: true }}
    >
      {children}
    </MemoryRouter>
  );
}

function readParams(pathname: string, pattern: string): { name: string; path: string } {
  let captured: { name: string; path: string } | undefined;

  function Capture() {
    const params = useParams();
    captured = {
      name: params.slug ?? params.name ?? '',
      path: params['*'] ?? '',
    };
    return null;
  }

  render(
    <TestRouter initialPath={pathname}>
      <Routes>
        <Route path={pattern} element={<Capture />} />
      </Routes>
    </TestRouter>
  );

  if (!captured) {
    throw new Error(`route ${pattern} did not match ${pathname}`);
  }
  return captured;
}

async function loadPreview(manager: 'v1' | 'v2', pathname: string): Promise<void> {
  const previewRoute = getProvisioningRoutes().find((route) => route.routeName === DashboardRoutes.Provisioning);
  if (!previewRoute) {
    throw new Error('provisioning preview route is not registered');
  }
  const params = readParams(pathname, previewRoute.path);
  const stateManager =
    manager === 'v1' ? new DashboardScenePageStateManager({}) : new DashboardScenePageStateManagerV2({});

  try {
    await stateManager.loadDashboard({
      uid: params.path,
      slug: params.name,
      route: DashboardRoutes.Provisioning,
    });
  } catch {
    // A rejected file read is fine. The session is already gone if the request was logout.
  }
}

async function issueFileRequest(
  kind: 'get' | 'put' | 'post' | 'delete' | 'history',
  name: string,
  path: string
): Promise<void> {
  const endpoint = provisioningAPIv0alpha1.endpoints;
  const action =
    kind === 'get'
      ? endpoint.getRepositoryFilesWithPath.initiate({ name, path })
      : kind === 'put'
        ? endpoint.replaceRepositoryFilesWithPath.initiate({ name, path, body: {} })
        : kind === 'post'
          ? endpoint.createRepositoryFilesWithPath.initiate({ name, path, body: {} })
          : kind === 'delete'
            ? endpoint.deleteRepositoryFilesWithPath.initiate({ name, path })
            : endpoint.getRepositoryHistoryWithPath.initiate({ name, path });

  try {
    await dispatch(action);
  } catch {
    // The response body is irrelevant. The request URL is what ends the session.
  }
}

function installStore(): void {
  const store = configureStore({
    reducer: {
      [provisioningAPIv0alpha1.reducerPath]: provisioningAPIv0alpha1.reducer,
    },
    middleware: (getDefaultMiddleware) => getDefaultMiddleware().concat(provisioningAPIv0alpha1.middleware),
  });
  setStore(store);
}

describe('provisioning preview session logout', () => {
  beforeEach(() => {
    requests.length = 0;
    installStore();
    document.head.querySelectorAll('base').forEach((node) => node.remove());
    document.head.appendChild(Object.assign(document.createElement('base'), { href: '/' }));

    const backendSrv = new BackendSrv({
      fromFetch: (input: string | Request, init?: RequestInit) => {
        requests.push({ url: typeof input === 'string' ? input : input.url, init });
        return of(
          new Response(JSON.stringify({ message: 'not found' }), {
            status: 404,
            headers: { 'content-type': 'application/json' },
          })
        );
      },
    } as BackendSrvDependencies);
    setBackendSrv(backendSrv);
  });

  afterEach(() => {
    cleanup();
  });

  it('does not send the session cookie to logout when a preview link encodes parent directories in the file path', async () => {
    const pathname = browserPathname(`/dashboard/provisioning/repo/preview/${TRAVERSAL}`);

    await loadPreview('v1', pathname);
    await loadPreview('v2', pathname);

    expect(credentialedLogoutRequests()).toEqual([]);
  });

  it('does not send the session cookie to logout for other provisioning file and history requests that use the same path', async () => {
    const filePathname = browserPathname(`/admin/provisioning/repo/file/${TRAVERSAL}`);
    const historyPathname = browserPathname(`/admin/provisioning/repo/history/${TRAVERSAL}`);
    const fileParams = readParams(filePathname, routeByPath('/file/*'));
    const historyParams = readParams(historyPathname, routeByPath('/history/*'));

    await issueFileRequest('get', fileParams.name, fileParams.path);
    await issueFileRequest('put', fileParams.name, fileParams.path);
    await issueFileRequest('post', fileParams.name, fileParams.path);
    await issueFileRequest('delete', fileParams.name, fileParams.path);
    await issueFileRequest('history', historyParams.name, historyParams.path);

    expect(credentialedLogoutRequests()).toEqual([]);
  });

  it('still requests the repository file for an ordinary preview path', async () => {
    const pathname = browserPathname('/dashboard/provisioning/repo/preview/dashboards/home.json');

    await loadPreview('v1', pathname);

    const fileRequests = requests.filter((request) => {
      const path = resolvedPathname(request.url);
      return path.startsWith('/apis/') && path.includes('/repositories/repo/files/') && path.includes('home.json');
    });
    expect(fileRequests.length).toBeGreaterThan(0);
    expect(credentialedLogoutRequests()).toEqual([]);
  });

  it('does not navigate a legacy preview link onto the logout endpoint', async () => {
    const pathname = browserPathname(`/admin/provisioning/repo/dashboard/preview/${TRAVERSAL}`);
    const legacyRoute = getProvisioningRoutes().find((route) => route.path.includes('/dashboard/preview/*'));
    if (!legacyRoute) {
      throw new Error('legacy provisioning preview route is not registered');
    }
    const LegacyPreview = legacyRoute.component as ComponentType;
    let pathnameAfterRedirect = '';

    function RecordLocation({ children }: { children: ReactNode }) {
      const location = useLocation();
      useEffect(() => {
        pathnameAfterRedirect = location.pathname;
      }, [location.pathname]);
      return <>{children}</>;
    }

    render(
      <TestRouter initialPath={pathname}>
        <RecordLocation>
          <Routes>
            <Route path={legacyRoute.path} element={<LegacyPreview />} />
            <Route path="*" element={null} />
          </Routes>
        </RecordLocation>
      </TestRouter>
    );

    await waitFor(() => {
      expect(pathnameAfterRedirect).not.toBe('');
      expect(pathnameAfterRedirect).not.toBe(pathname);
    });

    expect(new URL(pathnameAfterRedirect, 'http://localhost/').pathname).not.toBe('/logout');
  });
});
