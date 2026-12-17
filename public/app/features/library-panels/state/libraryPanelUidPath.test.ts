import { fromFetch } from 'rxjs/fetch';

import { getPanelPlugin } from '@grafana/data/test';
import { setBackendSrv, setPluginImportUtils } from '@grafana/runtime';
import { FlagKeys, getFeatureFlagClient } from '@grafana/runtime/internal';
import { sceneGraph, type SceneObject, VizPanel } from '@grafana/scenes';
import { defaultDashboard } from '@grafana/schema';
import { setTestFlags } from '@grafana/test-utils/unstable';
import { backendSrv } from 'app/core/services/backend_srv';
import { LibraryPanelBehavior } from 'app/features/dashboard-scene/scene/LibraryPanelBehavior';
import { transformSaveModelToScene } from 'app/features/dashboard-scene/serialization/transformSaveModelToScene';

import { deleteLibraryPanel } from './api';

setPluginImportUtils({
  importPanelPlugin: () => Promise.resolve(getPanelPlugin({})),
  getPanelPluginFromCache: () => undefined,
});

/**
 * Grafana serves the app under <base href="/"> (empty app sub URL). Fetch resolves
 * relative URLs against that document base, then removes parent-directory segments.
 */
const APP_BASE = 'http://grafana.example/';

const PARENT_SEGMENTS = 12;

function parentDirectoryUid(tail: string): string {
  return `${'../'.repeat(PARENT_SEGMENTS)}${tail}`;
}

function encodedParentDirectoryUid(tail: string): string {
  return `${Array.from({ length: PARENT_SEGMENTS }, () => '%2e%2e').join('/')}/${tail}`;
}

interface CapturedRequest {
  raw: string;
  url: URL;
  method: string;
  credentials: RequestCredentials;
}

const captured: CapturedRequest[] = [];
const originalFetch = globalThis.fetch;

function isViewerSessionEndpoint(url: URL): boolean {
  return url.pathname === '/logout' || url.pathname.startsWith('/profile/switch-org/');
}

function installDocumentBase(): void {
  document.querySelectorAll('base').forEach((node) => node.remove());
  const base = document.createElement('base');
  // Mirrors public/views/index.html when AppSubUrl is empty.
  base.href = APP_BASE;
  document.head.appendChild(base);
}

function installFetch(): void {
  globalThis.fetch = jest.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const raw = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    // Browser fetch parses a string against the document base URL (the <base> element).
    const url = new URL(raw, document.baseURI);
    const method = (init?.method ?? 'GET').toUpperCase();
    const credentials = init?.credentials ?? 'same-origin';
    captured.push({ raw, url, method, credentials });

    const body = responseBody(url);
    return new Response(JSON.stringify(body), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  }) as typeof fetch;
}

function responseBody(url: URL): unknown {
  if (url.pathname === '/apis' || url.pathname === '/apis/') {
    return {
      metadata: {},
      items: [
        {
          metadata: { name: 'dashboard.grafana.app' },
          versions: [
            {
              version: 'v0alpha1',
              freshness: 'Current',
              resources: [
                {
                  resource: 'librarypanels',
                  responseKind: { group: '', version: '', kind: 'LibraryPanel' },
                  scope: 'Namespaced',
                  singularResource: 'librarypanel',
                  verbs: ['get', 'list', 'create', 'update', 'delete'],
                },
              ],
            },
          ],
        },
      ],
    };
  }

  if (url.pathname.includes('/librarypanels/') || isViewerSessionEndpoint(url)) {
    return {
      apiVersion: 'dashboard.grafana.app/v0alpha1',
      kind: 'LibraryPanel',
      metadata: {
        name: 'panel-uid',
        resourceVersion: '1',
        generation: 1,
        creationTimestamp: '2024-01-01T00:00:00Z',
        annotations: {},
      },
      spec: { type: 'timeseries', title: 'Library panel' },
    };
  }

  if (url.pathname.includes('/connections')) {
    return { result: [] };
  }

  if (url.pathname.includes('/display')) {
    return { display: [] };
  }

  if (url.pathname.includes('/folders/')) {
    return { spec: { title: 'Folder' } };
  }

  return {};
}

function sessionRequests(requests: CapturedRequest[]): CapturedRequest[] {
  return requests.filter((request) => isViewerSessionEndpoint(request.url));
}

/**
 * A library panel id may only be requested as one path segment under the
 * librarypanels collection, or the client must refuse before sending.
 * Resolving the id onto logout or org-switch is the failure.
 */
function expectUidStaysInLibraryPanelCollection(requests: CapturedRequest[], error: unknown): void {
  const hijacked = sessionRequests(requests).map(
    (request) => `${request.method} ${request.url.pathname} credentials=${request.credentials}`
  );
  expect(hijacked).toEqual([]);

  const libraryRequests = requests.filter((request) => request.raw.includes('librarypanels/'));
  if (libraryRequests.length === 0) {
    expect(error).toBeTruthy();
    return;
  }

  for (const request of libraryRequests) {
    const marker = '/librarypanels/';
    const at = request.url.pathname.indexOf(marker);
    expect(at).toBeGreaterThanOrEqual(0);
    const name = request.url.pathname.slice(at + marker.length);
    expect(name.length).toBeGreaterThan(0);
    expect(name.includes('/')).toBe(false);
    expect(request.credentials === 'same-origin' || request.credentials === 'include').toBe(true);
  }
}

async function openDashboardLibraryPanel(uid: string): Promise<{ requests: CapturedRequest[]; error?: unknown }> {
  const start = captured.length;
  const scene = transformSaveModelToScene({
    dashboard: {
      ...defaultDashboard,
      title: 'Library panel dashboard',
      uid: 'dash-uid',
      panels: [
        {
          id: 1,
          type: 'timeseries',
          title: 'Panel',
          gridPos: { h: 8, w: 12, x: 0, y: 0 },
          libraryPanel: { uid, name: 'Saved library panel' },
        },
      ],
    },
    meta: {},
  });

  const behavior = sceneGraph.findObject(scene, (obj: SceneObject) => obj instanceof LibraryPanelBehavior);
  expect(behavior).toBeInstanceOf(LibraryPanelBehavior);
  expect((behavior as LibraryPanelBehavior).state.uid).toBe(uid);
  expect(behavior?.parent).toBeInstanceOf(VizPanel);

  let error: unknown;
  behavior?.activate();

  // Activation loads asynchronously. Wait until the client has either requested
  // the panel or the panel has recorded a load failure.
  const deadline = Date.now() + 3000;
  while (Date.now() < deadline) {
    const requests = captured.slice(start);
    const panel = behavior?.parent;
    const loadError = panel instanceof VizPanel ? panel.state._pluginLoadError : undefined;
    if (
      requests.some((request) => request.raw.includes('librarypanels/') || isViewerSessionEndpoint(request.url)) ||
      loadError
    ) {
      if (loadError && error === undefined) {
        error = new Error(loadError);
      }
      break;
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
  }

  return { requests: captured.slice(start), error };
}

describe('kubernetes library panel uid path', () => {
  beforeAll(() => {
    // Production wires this same BackendSrv, whose fromFetch is rxjs fromFetch.
    const dependencies = (backendSrv as unknown as { dependencies: { fromFetch: typeof fromFetch } }).dependencies;
    expect(dependencies.fromFetch).toBe(fromFetch);
    setBackendSrv(backendSrv);
  });

  beforeEach(() => {
    captured.length = 0;
    installDocumentBase();
    installFetch();
    setTestFlags({ [FlagKeys.LibraryelementsKubernetesLibraryPanels]: true });
    expect(getFeatureFlagClient().getBooleanValue(FlagKeys.LibraryelementsKubernetesLibraryPanels, false)).toBe(true);
    expect(new URL(document.baseURI).pathname).toBe('/');
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    setTestFlags({});
  });

  it('requests a normal library panel uid as a single path segment', async () => {
    const { requests, error } = await openDashboardLibraryPanel('panel-uid');

    expect(error).toBeUndefined();
    expectUidStaysInLibraryPanelCollection(requests, error);
    expect(requests.some((request) => request.url.pathname.endsWith('/librarypanels/panel-uid'))).toBe(true);
  });

  it('does not log the viewer out when the saved library panel uid contains parent-directory segments', async () => {
    const uid = parentDirectoryUid('logout');
    const { requests, error } = await openDashboardLibraryPanel(uid);

    expectUidStaysInLibraryPanelCollection(requests, error);
    expect(
      sessionRequests(requests).some((request) => request.method === 'GET' && request.url.pathname === '/logout')
    ).toBe(false);
  });

  it('does not switch the viewer organization when the saved library panel uid points at switch-org', async () => {
    const uid = parentDirectoryUid('profile/switch-org/1');
    const { requests, error } = await openDashboardLibraryPanel(uid);

    expectUidStaysInLibraryPanelCollection(requests, error);
  });

  it('does not follow percent-encoded parent-directory segments out of the library panel API', async () => {
    const uid = encodedParentDirectoryUid('logout');
    const { requests, error } = await openDashboardLibraryPanel(uid);

    expectUidStaysInLibraryPanelCollection(requests, error);
  });

  it('does not let delete send the library panel uid outside the library panel API', async () => {
    const uid = parentDirectoryUid('logout');
    const start = captured.length;
    let error: unknown;
    try {
      await deleteLibraryPanel(uid);
    } catch (err) {
      error = err;
    }

    const requests = captured.slice(start);
    expectUidStaysInLibraryPanelCollection(requests, error);
  });
});
