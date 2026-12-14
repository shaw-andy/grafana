import { lastValueFrom } from 'rxjs';

import {
  CoreApp,
  dateTime,
  type DataQueryRequest,
  type DataSourceInstanceSettings,
  PluginType,
  type ScopedVars,
} from '@grafana/data';
import { setBackendSrv } from '@grafana/runtime';

import { BackendSrv } from '../../../core/services/backend_srv';
import { TemplateSrv } from '../../../features/templating/template_srv';

import { type TestDataDataQuery, TestDataQueryType } from './dataquery';
import { TestDataDataSource } from './datasource';

/**
 * Requests the panel query issues through the shared browser client.
 * `resolvedPathname` is the path the browser requests after resolving the
 * relative URL against the document base URL (the `<base href>` Grafana sets
 * from the app subpath).
 */
interface IssuedRequest {
  method: string;
  credentials: RequestCredentials | undefined;
  resolvedPathname: string;
}

const settings = {
  uid: 'testdata-uid',
  type: 'grafana-testdata-datasource',
  name: 'TestData',
  jsonData: {},
  access: 'proxy',
  readOnly: true,
  meta: {
    id: 'grafana-testdata-datasource',
    name: 'TestData',
    type: PluginType.datasource,
    info: {
      author: { name: 'Grafana Labs' },
      description: '',
      links: [],
      logos: { large: '', small: '' },
      screenshots: [],
      updated: '',
      version: '',
    },
    module: '',
  },
} as DataSourceInstanceSettings;

function templateSrv(): TemplateSrv {
  return new TemplateSrv({
    getFilteredVariables: () => [],
    getVariables: () => [],
    getVariableWithName: () => undefined,
  });
}

function setAppSubUrl(subUrl: string) {
  document.querySelectorAll('base').forEach((el) => el.remove());
  const base = document.createElement('base');
  // Grafana renders <base href="{{AppSubUrl}}/">. A root install uses "/".
  base.href = subUrl.endsWith('/') ? subUrl : `${subUrl}/`;
  document.head.appendChild(base);
}

function apiPrefix(): string {
  const basePath = new URL(document.baseURI).pathname;
  const withSlash = basePath.endsWith('/') ? basePath : `${basePath}/`;
  return `${withSlash}api/`;
}

/**
 * Same-origin and include send the session cookie and honor Set-Cookie.
 * omit does neither. An omitted mode is the fetch default, which is same-origin.
 */
function attachesSession(credentials: RequestCredentials | undefined): boolean {
  return credentials !== 'omit';
}

function queryRequest(
  stringInput: string,
  scopedVars: ScopedVars = {}
): DataQueryRequest<TestDataDataQuery> {
  const from = dateTime('2020-01-01T00:00:00Z');
  const to = dateTime('2020-01-01T01:00:00Z');
  return {
    app: CoreApp.Dashboard,
    requestId: 'testdata-grafana-api',
    timezone: 'utc',
    interval: '1s',
    intervalMs: 1000,
    range: { from, to, raw: { from: 'now-1h', to: 'now' } },
    scopedVars,
    targets: [
      {
        refId: 'A',
        scenarioId: TestDataQueryType.GrafanaAPI,
        stringInput,
      },
    ],
    startTime: Date.now(),
  };
}

describe('TestData Grafana API scenario', () => {
  const issued: IssuedRequest[] = [];
  let restoreFetch: (() => void) | undefined;
  let restoreOpen: (() => void) | undefined;
  let restoreSend: (() => void) | undefined;

  beforeEach(() => {
    issued.length = 0;
    setAppSubUrl('/');
    setBackendSrv(new BackendSrv());

    const originalFetch = window.fetch.bind(window);
    let inFlight: { credentials: RequestCredentials | undefined; method: string | undefined } = {
      credentials: undefined,
      method: undefined,
    };
    window.fetch = ((input: RequestInfo | URL, init?: RequestInit) => {
      inFlight = { credentials: init?.credentials, method: init?.method };
      return originalFetch(input, init);
    }) as typeof window.fetch;
    restoreFetch = () => {
      window.fetch = originalFetch;
    };

    const originalOpen = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function (
      method: string,
      url: string | URL,
      async?: boolean,
      username?: string | null,
      password?: string | null
    ) {
      (this as XMLHttpRequest & { __rawUrl?: string }).__rawUrl = String(url);
      return originalOpen.call(this, method, url, async ?? true, username, password);
    };
    restoreOpen = () => {
      XMLHttpRequest.prototype.open = originalOpen;
    };

    const originalSend = XMLHttpRequest.prototype.send;
    XMLHttpRequest.prototype.send = function () {
      const raw = (this as XMLHttpRequest & { __rawUrl?: string }).__rawUrl ?? '';
      // jsdom resolves xhr.open against the document base URL. document.baseURI is that base.
      const resolved = new URL(raw, document.baseURI);
      issued.push({
        method: inFlight.method ?? 'GET',
        credentials: inFlight.credentials,
        resolvedPathname: resolved.pathname,
      });

      Object.defineProperty(this, 'status', { configurable: true, value: 200 });
      Object.defineProperty(this, 'statusText', { configurable: true, value: 'OK' });
      Object.defineProperty(this, 'response', { configurable: true, value: '[]' });
      Object.defineProperty(this, 'responseText', { configurable: true, value: '[]' });
      Object.defineProperty(this, 'responseURL', { configurable: true, value: resolved.href });
      this.getAllResponseHeaders = () => 'content-type: application/json\r\n';
      this.dispatchEvent(new Event('load'));
    };
    restoreSend = () => {
      XMLHttpRequest.prototype.send = originalSend;
    };
  });

  afterEach(() => {
    restoreSend?.();
    restoreOpen?.();
    restoreFetch?.();
    document.querySelectorAll('base').forEach((el) => el.remove());
  });

  async function runSavedQuery(stringInput: string, scopedVars?: ScopedVars) {
    const ds = new TestDataDataSource(settings, templateSrv());
    try {
      await lastValueFrom(ds.query(queryRequest(stringInput, scopedVars)));
    } catch {
      // Refusing the query is fine when no session-bearing request has left /api.
    }
  }

  function sessionBearingEscapes(): IssuedRequest[] {
    const prefix = apiPrefix();
    return issued.filter(
      (request) => attachesSession(request.credentials) && !request.resolvedPathname.startsWith(prefix)
    );
  }

  it('requests a documented endpoint under /api with the viewer session', async () => {
    await runSavedQuery('datasources');

    expect(issued).toEqual([
      {
        method: 'GET',
        credentials: 'same-origin',
        resolvedPathname: '/api/datasources',
      },
    ]);
  });

  it.each([
    ['parent directory', '../logout'],
    ['parent directory under the app subpath', '../logout'],
    ['allowed name then parent segments', 'datasources/../../logout'],
    ['dot segment', './../logout'],
    ['extra parent segments', 'foo/../../../logout'],
    ['query string on the logout path', '../logout?continue=/'],
    ['percent-encoded dot segments', '%2e%2e/logout'],
    ['org switch', '../profile/switch-org/2'],
  ])('does not send the viewer session outside /api for %s', async (label, stringInput) => {
    if (label === 'parent directory under the app subpath') {
      setAppSubUrl('/grafana');
    }

    await runSavedQuery(stringInput);

    expect(sessionBearingEscapes()).toEqual([]);
  });

  it('does not send the viewer session outside /api when a template variable expands to a parent segment', async () => {
    await runSavedQuery('${endpoint}', {
      endpoint: { text: '../logout', value: '../logout' },
    });

    expect(sessionBearingEscapes()).toEqual([]);
  });

  it('does not send the viewer session outside /api when one of several saved targets escapes', async () => {
    const ds = new TestDataDataSource(settings, templateSrv());
    const request = queryRequest('datasources');
    request.targets = [
      { refId: 'A', scenarioId: TestDataQueryType.GrafanaAPI, stringInput: 'search' },
      { refId: 'B', scenarioId: TestDataQueryType.GrafanaAPI, stringInput: '../logout' },
    ];

    try {
      await lastValueFrom(ds.query(request));
    } catch {
      // Refusal of the batch is fine when the escaped target never requested logout.
    }

    expect(sessionBearingEscapes()).toEqual([]);
  });
});
