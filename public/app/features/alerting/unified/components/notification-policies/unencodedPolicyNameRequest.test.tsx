import { type Store } from '@reduxjs/toolkit';
import { Route, Routes } from 'react-router-dom-v5-compat';
import { render, waitFor } from 'test/test-utils';

import {
  BASE_URL,
  type Receiver,
  type RoutingTree,
  type TemplateGroup,
  generatedAPI,
} from '@grafana/api-clients/rtkq/notifications.alerting/v1beta1';
import { setBackendSrv } from '@grafana/runtime';
import { backendSrv } from 'app/core/services/backend_srv';
import { configureStore } from 'app/store/configureStore';
import { AccessControlAction } from 'app/types/accessControl';

import { grantUserPermissions } from '../../mocks';
import DuplicateMessageTemplate from '../contact-points/DuplicateMessageTemplate';
import EditContactPoint from '../contact-points/EditContactPoint';
import EditMessageTemplate from '../contact-points/EditMessageTemplate';

import PolicyPage from './PolicyPage';

jest.mock('app/features/alerting/unified/useRouteGroupsMatcher', () => ({
  useRouteGroupsMatcher: () => ({
    getRouteGroupsMap: async () => new Map(),
    matchInstancesToRoutes: async () => [],
  }),
}));

/**
 * Parent-directory count that climbs out of the notifications API prefix
 * (`/apis/<group>/<version>/namespaces/<namespace>/<resource>`) and back to
 * the document base (`<base href>` in `public/views/index.html`).
 */
function traversalTarget(target: string): string {
  const prefix = `${BASE_URL.replace(/^\//, '')}/routingtrees`;
  const depth = prefix.split('/').filter(Boolean).length;
  return `${'../'.repeat(depth)}${target}`;
}

/** Two encodings of the same traversal. React Router rewrites uppercase %2F; the page decodes lowercase %2f. */
function routeSegment(target: string, hex: 'upper' | 'lower'): string {
  const encoded = encodeURIComponent(encodeURIComponent(traversalTarget(target)));
  return hex === 'lower' ? encoded.toLowerCase() : encoded;
}

type CapturedRequest = {
  url: string;
  method: string;
  credentials: string;
  pathname: string;
};

const captured: CapturedRequest[] = [];

function isSessionRoute(pathname: string): boolean {
  const path = pathname.replace(/^\/grafana(?=\/)/, '');
  return path === '/logout' || path.startsWith('/logout/') || /^\/profile\/switch-org\/[^/]+/.test(path);
}

function installFetchCapture() {
  captured.length = 0;
  jest.spyOn(global, 'fetch').mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
    let url = '';
    let method = 'GET';
    let credentials: RequestCredentials = 'same-origin';
    if (typeof input === 'string') {
      url = input;
    } else if (input instanceof URL) {
      url = input.toString();
    } else {
      url = input.url;
      method = input.method;
      credentials = input.credentials;
    }
    if (init?.method) {
      method = init.method;
    }
    if (init?.credentials) {
      credentials = init.credentials;
    }
    method = method.toUpperCase();
    const pathname = new URL(url, document.baseURI).pathname;
    captured.push({ url, method, credentials, pathname });
    return new Response(JSON.stringify(bodyFor(url)), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  });
}

function bodyFor(url: string): unknown {
  // The HTTP client strips the leading slash, so the request string starts with "apis/".
  const notificationsApi = url.includes('notifications.alerting.grafana.app');
  if (!notificationsApi) {
    return [];
  }
  if (/\/templategroups\/[^?]/.test(url)) {
    return { metadata: { name: 'captured' }, spec: { title: 'captured', content: 'tpl' } };
  }
  if (url.includes('/templategroups')) {
    return { items: [] };
  }
  if (/\/receivers\/[^?]/.test(url)) {
    return { metadata: { name: 'captured' }, spec: { title: 'captured', integrations: [] } };
  }
  if (url.includes('/receivers')) {
    return { items: [] };
  }
  if (url.includes('/routingtrees')) {
    return {
      apiVersion: 'notifications.alerting.grafana.app/v1beta1',
      kind: 'RoutingTree',
      metadata: { name: 'captured' },
      spec: { defaults: { receiver: 'none' }, routes: [] },
    };
  }
  return { items: [] };
}

function setBaseHref(href: string) {
  let base = document.head.querySelector('base');
  if (!base) {
    base = document.createElement('base');
    document.head.appendChild(base);
  }
  base.setAttribute('href', href);
}

type ApiState = {
  notificationsAlertingAPIv1beta1?: {
    queries: Record<string, { status: string }>;
    mutations: Record<string, { status: string }>;
  };
};

type ApiEntry = { status: string; endpointName?: string };

async function waitForEndpoint(store: Store, endpoint: string) {
  await waitFor(() => {
    const api = (store.getState() as ApiState).notificationsAlertingAPIv1beta1;
    const entries = [...Object.values(api?.queries ?? {}), ...Object.values(api?.mutations ?? {})] as ApiEntry[];
    const matched = entries.filter((entry) => entry.endpointName === endpoint);
    const settled = matched.length > 0 && matched.every((entry) => entry.status !== 'pending');
    expect(settled).toBe(true);
  });
}

function sessionHits(): CapturedRequest[] {
  return captured.filter((request) => isSessionRoute(request.pathname));
}

function mountPage(pattern: string, path: string, element: JSX.Element) {
  const store = configureStore();
  render(
    <Routes>
      <Route path={pattern} element={element} />
    </Routes>,
    { store, historyOptions: { initialEntries: [path] } }
  );
  return store;
}

beforeEach(() => {
  setBaseHref('/');
  setBackendSrv(backendSrv);
  installFetchCapture();
  grantUserPermissions([
    AccessControlAction.AlertingNotificationsRead,
    AccessControlAction.ActionAlertingManagedRoutesRead,
    AccessControlAction.AlertingReceiversRead,
    AccessControlAction.AlertingTemplatesRead,
  ]);
});

afterEach(() => {
  jest.restoreAllMocks();
  document.head.querySelector('base')?.remove();
});

describe('notification name path encoding', () => {
  it('requests an ordinary policy name on the routing tree API with the session credential mode', async () => {
    const store = mountPage(
      '/alerting/routes/policy/:name/edit',
      '/alerting/routes/policy/team-a/edit',
      <PolicyPage />
    );
    await waitForEndpoint(store, 'getRoutingTree');

    const treeRequests = captured.filter((request) => request.url.includes('/routingtrees/'));
    expect(treeRequests).toEqual([
      expect.objectContaining({
        method: 'GET',
        credentials: 'same-origin',
        pathname: `${BASE_URL}/routingtrees/team-a`,
      }),
    ]);
    expect(sessionHits()).toEqual([]);
  });

  it.each([
    ['uppercase %2F', 'upper' as const],
    ['lowercase %2f', 'lower' as const],
  ])('does not issue a credentialed request to logout for a double-encoded policy name (%s)', async (_label, hex) => {
    const segment = routeSegment('logout', hex);
    const store = mountPage(
      '/alerting/routes/policy/:name/edit',
      `/alerting/routes/policy/${segment}/edit`,
      <PolicyPage />
    );
    await waitForEndpoint(store, 'getRoutingTree');
    expect(sessionHits()).toEqual([]);
  });

  it('does not issue a credentialed request to the organization switch page for a double-encoded policy name', async () => {
    const segment = routeSegment('profile/switch-org/2', 'upper');
    const store = mountPage(
      '/alerting/routes/policy/:name/edit',
      `/alerting/routes/policy/${segment}/edit`,
      <PolicyPage />
    );
    await waitForEndpoint(store, 'getRoutingTree');
    expect(sessionHits()).toEqual([]);
  });

  it('does not issue a credentialed request to logout when the app is hosted under a subpath', async () => {
    setBaseHref('/grafana/');
    const segment = routeSegment('logout', 'upper');
    const store = mountPage(
      '/alerting/routes/policy/:name/edit',
      `/alerting/routes/policy/${segment}/edit`,
      <PolicyPage />
    );
    await waitForEndpoint(store, 'getRoutingTree');
    expect(sessionHits()).toEqual([]);
  });

  it('does not issue a credentialed request to logout for a double-encoded contact point name', async () => {
    const segment = routeSegment('logout', 'upper');
    const store = mountPage(
      '/alerting/notifications/receivers/:name/edit',
      `/alerting/notifications/receivers/${segment}/edit`,
      <EditContactPoint />
    );
    await waitForEndpoint(store, 'getReceiver');
    expect(sessionHits()).toEqual([]);
  });

  it('does not issue a credentialed request to logout for a double-encoded template name', async () => {
    const segment = routeSegment('logout', 'lower');
    const store = mountPage(
      '/alerting/notifications/templates/:name/edit',
      `/alerting/notifications/templates/${segment}/edit`,
      <EditMessageTemplate />
    );
    await waitForEndpoint(store, 'getTemplateGroup');
    expect(sessionHits()).toEqual([]);
  });

  it('does not issue a credentialed request to the organization switch page for a double-encoded duplicated template name', async () => {
    const segment = routeSegment('profile/switch-org/2', 'lower');
    const store = mountPage(
      '/alerting/notifications/templates/:name/duplicate',
      `/alerting/notifications/templates/${segment}/duplicate`,
      <DuplicateMessageTemplate />
    );
    await waitForEndpoint(store, 'getTemplateGroup');
    expect(sessionHits()).toEqual([]);
  });
});

describe('notification name path encoding for writes', () => {
  const name = traversalTarget('logout');

  it.each<
    [
      string,
      (
        store: ReturnType<typeof configureStore>,
        resourceName: string
      ) => Promise<unknown> & { unsubscribe: () => void },
    ]
  >([
    [
      'deleteRoutingTree',
      (store, resourceName) =>
        store.dispatch(generatedAPI.endpoints.deleteRoutingTree.initiate({ name: resourceName })),
    ],
    [
      'replaceRoutingTree',
      (store, resourceName) =>
        store.dispatch(
          generatedAPI.endpoints.replaceRoutingTree.initiate({
            name: resourceName,
            routingTree: {} as RoutingTree,
          })
        ),
    ],
    [
      'updateRoutingTree',
      (store, resourceName) =>
        store.dispatch(generatedAPI.endpoints.updateRoutingTree.initiate({ name: resourceName, patch: {} })),
    ],
    [
      'deleteReceiver',
      (store, resourceName) => store.dispatch(generatedAPI.endpoints.deleteReceiver.initiate({ name: resourceName })),
    ],
    [
      'replaceReceiver',
      (store, resourceName) =>
        store.dispatch(
          generatedAPI.endpoints.replaceReceiver.initiate({ name: resourceName, receiver: {} as Receiver })
        ),
    ],
    [
      'updateReceiver',
      (store, resourceName) =>
        store.dispatch(generatedAPI.endpoints.updateReceiver.initiate({ name: resourceName, patch: {} })),
    ],
    [
      'createReceiverTest',
      (store, resourceName) =>
        store.dispatch(generatedAPI.endpoints.createReceiverTest.initiate({ name: resourceName })),
    ],
    [
      'deleteTemplateGroup',
      (store, resourceName) =>
        store.dispatch(generatedAPI.endpoints.deleteTemplateGroup.initiate({ name: resourceName })),
    ],
    [
      'replaceTemplateGroup',
      (store, resourceName) =>
        store.dispatch(
          generatedAPI.endpoints.replaceTemplateGroup.initiate({
            name: resourceName,
            templateGroup: {} as TemplateGroup,
          })
        ),
    ],
    [
      'updateTemplateGroup',
      (store, resourceName) =>
        store.dispatch(generatedAPI.endpoints.updateTemplateGroup.initiate({ name: resourceName, patch: {} })),
    ],
  ])('%s does not send a parent-directory name to a session route', async (_label, start) => {
    const store = configureStore();
    const started = start(store, name);
    try {
      await started;
    } catch {
      // Path validation rejects inside the client, before fetch. A request that was sent is still recorded.
    }
    if (
      started &&
      typeof started === 'object' &&
      'unsubscribe' in started &&
      typeof started.unsubscribe === 'function'
    ) {
      started.unsubscribe();
    }
    await waitForEndpoint(store, _label);
    expect(sessionHits()).toEqual([]);
  });
});
