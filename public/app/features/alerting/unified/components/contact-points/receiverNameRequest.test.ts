import http from 'node:http';
import type { AddressInfo } from 'node:net';

import { configureStore } from '@reduxjs/toolkit';
import { matchRoutes } from 'react-router-dom-v5-compat';
import { from, type Observable } from 'rxjs';

import { generatedAPI } from '@grafana/api-clients/rtkq/notifications.alerting/v1beta1';
import { setBackendSrv } from '@grafana/runtime';

import { BackendSrv } from 'app/core/services/backend_srv';

// Applies the production query override for receiver tests, which also interpolates the name.
import 'app/features/alerting/unified/api/testReceiversApi';

/**
 * Browser pathname for the contact point editor. Percent-encoded slashes stay in one
 * segment (URL.pathname does not treat %2F as a separator). The signed-in app shell is
 * served for this path, and the editor loads the receiver named by the route.
 */
const CONTACT_POINT_PATH = '/alerting/notifications/receivers/..%2F..%2F..%2F..%2F..%2F..%2Flogout/edit';
const POLICY_PATH = '/alerting/routes/policy/..%2F..%2F..%2F..%2F..%2F..%2Flogout/edit';
const TEMPLATE_PATH = '/alerting/notifications/templates/..%2F..%2F..%2F..%2F..%2F..%2Flogout/edit';

const NOTIFICATIONS_API_ROOT = '/apis/notifications.alerting.grafana.app/v1beta1/namespaces/';

// Obvious placeholder. The session cookie name is login_cookie_name in conf/defaults.ini.
const SESSION_COOKIE = 'grafana_session=placeholder-session';

interface RecordedRequest {
  method: string;
  pathname: string;
  cookie?: string;
  credentials?: RequestCredentials;
}

const clientRequests: RecordedRequest[] = [];
const serverRequests: Array<Pick<RecordedRequest, 'method' | 'pathname' | 'cookie'>> = [];
let pageOrigin = 'http://127.0.0.1';

function receiverNameFromRoute(pathname: string, routes: Parameters<typeof matchRoutes>[0]): string {
  const matches = matchRoutes(routes, pathname);
  const name = [...(matches ?? [])].reverse().find((match) => match.params.name)?.params.name;
  if (!name) {
    throw new Error(`no :name param matched ${pathname}`);
  }
  // EditContactPoint, PolicyPage, and EditMessageTemplate each decode the route param again.
  return decodeURIComponent(name);
}

function assertNameCannotEscape(requests: RecordedRequest[], resource: string, name: string) {
  const logout = requests.filter((request) => request.pathname === '/logout');
  expect(logout).toEqual([]);

  // Refusing before a request is sent keeps the browser off the logout endpoint.
  if (requests.length === 0) {
    return;
  }

  const marker = `/${resource}/`;
  for (const request of requests) {
    expect(request).toEqual(
      expect.objectContaining({
        pathname: expect.stringMatching(new RegExp(`^${NOTIFICATIONS_API_ROOT}`)),
      })
    );
    const at = request.pathname.indexOf(marker);
    expect(at).toBeGreaterThan(-1);
    const segment = request.pathname.slice(at + marker.length).split('/')[0];
    expect(decodeURIComponent(segment)).toBe(name);
    expect(request.pathname.split('/')).not.toContain('..');
  }
}

describe('receiver names from the address bar', () => {
  let server: http.Server;

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      const url = new URL(req.url ?? '/', pageOrigin);
      serverRequests.push({
        method: req.method ?? 'GET',
        pathname: url.pathname,
        cookie: req.headers.cookie,
      });
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ message: 'not found' }));
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as AddressInfo;
    pageOrigin = `http://127.0.0.1:${port}`;

    // index.html sets <base href="/"> when server.root_url has no subpath.
    // Relative API URLs then resolve against the site root, the same way fetch does.
    document.head.querySelector('base')?.remove();
    const base = document.createElement('base');
    base.href = `${pageOrigin}/`;
    document.head.appendChild(base);
    document.cookie = SESSION_COOKIE;

    const backendSrv = new BackendSrv({
      fromFetch: (input, init) => browserFetch(input, init),
      appEvents: {
        publish: () => undefined,
        emit: () => undefined,
        subscribe: () => ({ unsubscribe: () => undefined }),
      } as never,
      contextSrv: { user: { orgId: 1, isSignedIn: true } } as never,
      logout: () => undefined,
    });
    setBackendSrv(backendSrv);
  });

  afterAll(async () => {
    await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
  });

  beforeEach(() => {
    clientRequests.length = 0;
    serverRequests.length = 0;
  });

  const store = configureStore({
    reducer: { [generatedAPI.reducerPath]: generatedAPI.reducer },
    middleware: (getDefaultMiddleware) =>
      getDefaultMiddleware({ serializableCheck: false }).concat(generatedAPI.middleware),
  });

  async function callEndpoint(endpointName: string, name: string) {
    const endpoint = generatedAPI.endpoints[endpointName as keyof typeof generatedAPI.endpoints];
    const subscription = store.dispatch(
      endpoint.initiate({ name } as never, { forceRefetch: true, subscribe: false } as never)
    );
    const started = clientRequests.length;
    try {
      await subscription.unwrap();
    } catch {
      // A refusal, or the 404 from the local server, both end the attempt.
    } finally {
      if (typeof subscription.unsubscribe === 'function') {
        subscription.unsubscribe();
      }
    }
    const requests = clientRequests.slice(started);
    const arrived = serverRequests.slice(started);
    // The path the local server accepted is the path the browser requested.
    expect(arrived.map((request) => request.pathname)).toEqual(requests.map((request) => request.pathname));
    return requests;
  }

  it('loads an ordinary receiver inside the notifications API', async () => {
    const requests = await callEndpoint('getReceiver', 'primary-email');
    expect(requests).toHaveLength(1);
    expect(requests[0].method).toBe('GET');
    expect(requests[0].credentials).toBe('same-origin');
    assertNameCannotEscape(requests, 'receivers', 'primary-email');
  });

  it('does not let the contact point editor name request logout', async () => {
    const name = receiverNameFromRoute(CONTACT_POINT_PATH, [{ path: '/alerting/notifications/receivers/:name/edit' }]);
    const requests = await callEndpoint('getReceiver', name);

    expect(requests.some((request) => request.pathname === '/logout' && request.method === 'GET')).toBe(false);
    expect(requests.some((request) => request.cookie === SESSION_COOKIE && request.pathname === '/logout')).toBe(false);
    assertNameCannotEscape(requests, 'receivers', name);
  });

  it.each([
    ['getReceiver', 'receivers'],
    ['replaceReceiver', 'receivers'],
    ['deleteReceiver', 'receivers'],
    ['updateReceiver', 'receivers'],
    ['createReceiverTest', 'receivers'],
    ['getConfig', 'configs'],
    ['replaceConfig', 'configs'],
    ['deleteConfig', 'configs'],
    ['updateConfig', 'configs'],
    ['getConfigStatus', 'configs'],
    ['replaceConfigStatus', 'configs'],
    ['updateConfigStatus', 'configs'],
    ['getInhibitionRule', 'inhibitionrules'],
    ['replaceInhibitionRule', 'inhibitionrules'],
    ['deleteInhibitionRule', 'inhibitionrules'],
    ['updateInhibitionRule', 'inhibitionrules'],
    ['getRoutingTree', 'routingtrees'],
    ['replaceRoutingTree', 'routingtrees'],
    ['deleteRoutingTree', 'routingtrees'],
    ['updateRoutingTree', 'routingtrees'],
    ['getTemplateGroup', 'templategroups'],
    ['replaceTemplateGroup', 'templategroups'],
    ['deleteTemplateGroup', 'templategroups'],
    ['updateTemplateGroup', 'templategroups'],
    ['getTimeInterval', 'timeintervals'],
    ['replaceTimeInterval', 'timeintervals'],
    ['deleteTimeInterval', 'timeintervals'],
    ['updateTimeInterval', 'timeintervals'],
  ] as const)('%s keeps the route name inside %s', async (endpointName, resource) => {
    const name = receiverNameFromRoute(CONTACT_POINT_PATH, [{ path: '/alerting/notifications/receivers/:name/edit' }]);
    const requests = await callEndpoint(endpointName, name);
    assertNameCannotEscape(requests, resource, name);
  });

  it('does not let the notification policy route name request logout', async () => {
    const name = receiverNameFromRoute(POLICY_PATH, [{ path: '/alerting/routes/policy/:name/edit' }]);
    const requests = await callEndpoint('getRoutingTree', name);
    assertNameCannotEscape(requests, 'routingtrees', name);
  });

  it('does not let the notification template route name request logout', async () => {
    // Templates renders <Route path=":name/edit"> under /alerting/notifications/templates.
    const name = receiverNameFromRoute(TEMPLATE_PATH, [{ path: '/alerting/notifications/templates/:name/edit' }]);
    const requests = await callEndpoint('getTemplateGroup', name);
    assertNameCannotEscape(requests, 'templategroups', name);
  });
});

/**
 * Resolve the URL the way the browser resolves a relative fetch against <base href>,
 * then perform the request. Node's fetch does not apply document cookies; same-origin
 * credentials do, so the cookie is attached only in that case.
 */
function browserFetch(input: RequestInfo | URL, init?: RequestInit): Observable<Response> {
  const raw = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
  const resolved = new URL(raw, document.baseURI);
  const credentials = init?.credentials ?? 'same-origin';
  const headers = new Headers(init?.headers);
  const sameOrigin = resolved.origin === new URL(document.baseURI).origin;
  if ((credentials === 'same-origin' || credentials === 'include') && sameOrigin && document.cookie) {
    headers.set('cookie', document.cookie);
  }

  clientRequests.push({
    method: (init?.method ?? 'GET').toUpperCase(),
    pathname: resolved.pathname,
    credentials,
    cookie: headers.get('cookie') ?? undefined,
  });

  // Same-origin Grafana requests are not subject to CORS. jsdom's fetch treats this
  // test server as another origin and drops the call, so the bytes go out with node:http.
  return from(sendResolvedRequest(resolved, init?.method, headers, init?.body));
}

function sendResolvedRequest(
  resolved: URL,
  method: string | undefined,
  headers: Headers,
  body: BodyInit | null | undefined
): Promise<Response> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      resolved,
      { method: method ?? 'GET', headers: Object.fromEntries(headers.entries()) },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => {
          const headerPairs = Object.entries(res.headers).flatMap(([key, value]) => {
            if (value === undefined) {
              return [];
            }
            return Array.isArray(value)
              ? value.map((entry) => [key, entry] as [string, string])
              : [[key, value] as [string, string]];
          });
          resolve(
            new Response(Buffer.concat(chunks), {
              status: res.statusCode ?? 0,
              headers: headerPairs,
            })
          );
        });
      }
    );
    req.on('error', reject);
    if (typeof body === 'string') {
      req.write(body);
    }
    req.end();
  });
}
