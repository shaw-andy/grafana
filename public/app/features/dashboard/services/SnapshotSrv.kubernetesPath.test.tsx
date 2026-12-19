import { render, screen, waitFor } from '@testing-library/react';
import { Route, Routes, matchRoutes } from 'react-router-dom-v5-compat';
import { TestProvider } from 'test/helpers/TestProvider';

import { locationService, setBackendSrv } from '@grafana/runtime';
import { FlagKeys, getFeatureFlagClient } from '@grafana/runtime/internal';
import { SceneTimeRange } from '@grafana/scenes';
import { setTestFlags } from '@grafana/test-utils/unstable';
import { backendSrv } from 'app/core/services/backend_srv';
import { contextSrv } from 'app/core/services/context_srv';
import { DashboardScenePage } from 'app/features/dashboard-scene/pages/DashboardScenePage';
import { getDashboardScenePageStateManager } from 'app/features/dashboard-scene/pages/DashboardScenePageStateManager';
import { DashboardScene } from 'app/features/dashboard-scene/scene/DashboardScene';
import { DefaultGridLayoutManager } from 'app/features/dashboard-scene/scene/layout-default/DefaultGridLayoutManager';
import { ShareSnapshot } from 'app/features/dashboard-scene/sharing/ShareButton/share-snapshot/ShareSnapshot';
import { configureStore } from 'app/store/configureStore';
import { DashboardRoutes } from 'app/types/dashboard';

import { DashboardLoaderSrvV2, dashboardLoaderSrv } from './DashboardLoaderSrv';
import { getDashboardSnapshotSrv } from './SnapshotSrv';

// Enough parent segments to climb out of
// /apis/dashboard.grafana.app/v0alpha1/namespaces/<namespace>/snapshots/<name>
// even when the namespace itself contains a segment. Extra segments above the
// root stay at the root, so the resolved path is still the target route.
const PARENT_SEGMENTS = 8;

const SNAPSHOT_ROUTE = '/dashboard/:type/:slug';

interface IssuedRequest {
  method: string;
  credentials: RequestCredentials;
  resolvedPath: string;
}

const issued: IssuedRequest[] = [];
const originalFetch = window.fetch;
let unhandledRejectionListeners: Array<(...args: unknown[]) => void> = [];

function resolvedPath(input: string): string {
  return new URL(input, document.baseURI).pathname;
}

function isSessionRoute(pathname: string): boolean {
  return pathname === '/logout' || pathname.startsWith('/profile/switch-org/');
}

function snapshotLocation(target: 'logout' | 'switch-org'): string {
  const tail = target === 'logout' ? 'logout' : 'profile%2Fswitch-org%2F2';
  return `/dashboard/snapshot/${'..%2F'.repeat(PARENT_SEGMENTS)}${tail}`;
}

function slugFromSnapshotLocation(pathname: string): string {
  const matches = matchRoutes([{ path: SNAPSHOT_ROUTE }], pathname);
  const slug = matches?.[0]?.params.slug;
  if (!slug) {
    throw new Error(`snapshot route did not match ${pathname}`);
  }
  return slug;
}

function assertNoSessionRoute(requests: IssuedRequest[]) {
  const sessionRoutes = requests.filter((request) => isSessionRoute(request.resolvedPath));
  expect(sessionRoutes).toEqual([]);
}

// loadSnapshot attaches a follow-up .then() whose rejection is not returned to the caller.
// Handle those follow-ups so a rejected snapshot read does not fail the test on its own.
async function withHandledFollowUps(run: () => Promise<unknown>) {
  const originalThen = Promise.prototype.then;
  Promise.prototype.then = function <TResult1 = unknown, TResult2 = never>(
    this: Promise<unknown>,
    onFulfilled?: ((value: unknown) => TResult1 | PromiseLike<TResult1>) | null,
    onRejected?: ((reason: unknown) => TResult2 | PromiseLike<TResult2>) | null
  ) {
    const derived = originalThen.call(this, onFulfilled, onRejected);
    originalThen.call(derived, undefined, () => undefined);
    return derived;
  };
  try {
    await run();
  } finally {
    Promise.prototype.then = originalThen;
  }
}

beforeAll(() => {
  const base = document.createElement('base');
  base.href = '/';
  document.head.appendChild(base);

  configureStore();
  setBackendSrv(backendSrv);
  contextSrv.user.isSignedIn = true;
  contextSrv.user.orgId = 1;
  contextSrv.isSignedIn = true;
  setTestFlags({ 'snapshots.kubernetesSnapshots': true });
});

beforeEach(() => {
  issued.length = 0;
  // Snapshot loading attaches a follow-up .then() that rejects with the fetch error.
  // Jest's setup turns that into a thrown unhandled rejection and kills the worker
  // before the assertion can see the request that was already issued.
  unhandledRejectionListeners = process.listeners('unhandledRejection') as Array<(...args: unknown[]) => void>;
  process.removeAllListeners('unhandledRejection');
  window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const method = init?.method ?? (typeof input === 'string' || input instanceof URL ? 'GET' : input.method);
    const credentials = init?.credentials ?? 'same-origin';
    issued.push({ method, credentials, resolvedPath: resolvedPath(url) });
    return new Response(JSON.stringify({ message: 'not found' }), {
      status: 404,
      headers: { 'content-type': 'application/json' },
    });
  };
});

afterEach(async () => {
  await new Promise((resolve) => setTimeout(resolve, 0));
  window.fetch = originalFetch;
  process.removeAllListeners('unhandledRejection');
  for (const listener of unhandledRejectionListeners) {
    process.on('unhandledRejection', listener);
  }
});

afterAll(() => {
  setTestFlags({});
});

describe('kubernetes snapshot names', () => {
  it('loads an ordinary snapshot key through the kubernetes snapshots API', async () => {
    expect(getFeatureFlagClient().getBooleanValue(FlagKeys.SnapshotsKubernetesSnapshots, false)).toBe(true);

    await withHandledFollowUps(() =>
      getDashboardSnapshotSrv()
        .getSnapshot('abc123')
        .catch(() => undefined)
    );

    expect(issued.length).toBeGreaterThan(0);
    expect(issued.every((request) => request.resolvedPath.includes('/apis/dashboard.grafana.app/'))).toBe(true);
    expect(issued.some((request) => request.resolvedPath.endsWith('/snapshots/abc123'))).toBe(true);
    expect(issued.some((request) => request.resolvedPath.endsWith('/snapshots/abc123/dashboard'))).toBe(true);
    expect(issued.every((request) => request.credentials === 'same-origin')).toBe(true);
    assertNoSessionRoute(issued);
  });

  it('does not request logout when a signed-in user opens a snapshot address with parent-directory segments', async () => {
    const slug = slugFromSnapshotLocation(snapshotLocation('logout'));

    await withHandledFollowUps(() => dashboardLoaderSrv.loadSnapshot(slug).catch(() => undefined));

    expect(issued.every((request) => request.credentials === 'same-origin')).toBe(true);
    assertNoSessionRoute(issued);
  });

  it('does not request the organization switch page when a snapshot address contains parent-directory segments', async () => {
    const slug = slugFromSnapshotLocation(snapshotLocation('switch-org'));

    await withHandledFollowUps(() => dashboardLoaderSrv.loadSnapshot(slug).catch(() => undefined));

    expect(issued.every((request) => request.credentials === 'same-origin')).toBe(true);
    assertNoSessionRoute(issued);
  });

  it('does not request logout from the v2 snapshot loader', async () => {
    const slug = slugFromSnapshotLocation(snapshotLocation('logout'));

    await withHandledFollowUps(() => new DashboardLoaderSrvV2().loadSnapshot(slug).catch(() => undefined));

    assertNoSessionRoute(issued);
  });

  it('does not request logout when the dashboard scene page loads that snapshot address', async () => {
    const pathname = snapshotLocation('logout');
    locationService.push(pathname);

    await withHandledFollowUps(async () => {
      render(
        <TestProvider>
          <Routes>
            <Route
              path={SNAPSHOT_ROUTE}
              element={
                <DashboardScenePage
                  route={{ routeName: DashboardRoutes.Normal, path: SNAPSHOT_ROUTE, component: () => null }}
                  queryParams={{}}
                  location={locationService.getLocation()}
                />
              }
            />
          </Routes>
        </TestProvider>
      );

      await waitFor(() => {
        const settled =
          issued.length > 0 ||
          screen.queryByTestId('dashboard-page-error') !== null ||
          screen.queryByText(/not found/i) !== null;
        expect(settled).toBe(true);
      });
    });
    assertNoSessionRoute(issued);
  });

  it('does not request logout when the scene state manager loads a parent-directory snapshot key', async () => {
    const slug = slugFromSnapshotLocation(snapshotLocation('logout'));

    await withHandledFollowUps(() =>
      getDashboardScenePageStateManager()
        .loadSnapshot(slug)
        .catch(() => undefined)
    );

    assertNoSessionRoute(issued);
  });

  it('does not request logout or an organization switch when deleting a parent-directory snapshot key', async () => {
    const logoutKey = slugFromSnapshotLocation(snapshotLocation('logout'));
    const switchOrgKey = slugFromSnapshotLocation(snapshotLocation('switch-org'));

    await withHandledFollowUps(async () => {
      await getDashboardSnapshotSrv()
        .deleteSnapshot(logoutKey)
        .catch(() => undefined);
      await getDashboardSnapshotSrv()
        .deleteSnapshot(switchOrgKey)
        .catch(() => undefined);
    });

    expect(issued.every((request) => request.method === 'DELETE')).toBe(true);
    expect(issued.every((request) => request.credentials === 'same-origin')).toBe(true);
    assertNoSessionRoute(issued);
  });

  it('does not request logout when the share dialog deletes the key it was given', async () => {
    const scene = new DashboardScene({
      title: 'snapshot',
      uid: 'dash-1',
      meta: { canEdit: true },
      $timeRange: new SceneTimeRange({}),
      body: DefaultGridLayoutManager.fromVizPanels([]),
    });
    const share = new ShareSnapshot({ dashboardRef: scene.getRef() });
    const key = slugFromSnapshotLocation(snapshotLocation('logout'));

    await withHandledFollowUps(() => share.onSnapshotDelete(key).catch(() => undefined));

    expect(issued.every((request) => request.credentials === 'same-origin')).toBe(true);
    assertNoSessionRoute(issued);
  });
});
