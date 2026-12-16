import { type Observable, firstValueFrom, of } from 'rxjs';

import { CoreApp, type DataQueryRequest, type DataQueryResponse, dateTime, PluginType } from '@grafana/data';
import {
  type BackendSrv,
  config,
  type FetchResponse,
  getTemplateSrv,
  setBackendSrv,
  type TemplateSrv,
} from '@grafana/runtime';

import { GraphiteDatasource } from './datasource';
import { type GraphiteQuery, GraphiteType } from './types';

const fetchMock = jest.fn();

jest.mock('@grafana/runtime', () => ({
  ...(jest.requireActual('@grafana/runtime') as unknown as object),
  getBackendSrv: () => ({
    fetch: fetchMock,
  }),
  getTemplateSrv: () => {
    return {
      replace: (value: string) => value,
    };
  },
}));

/**
 * These fixtures contain only a handful of series references. A terminating expansion
 * substitutes each reference a small number of times. A walk that reaches the JavaScript
 * call stack performs orders of magnitude more substitutions before the engine aborts.
 * The ceiling is there so a handler that catches the overflow after the stack has already
 * grown still fails. It is not a supported recursion budget.
 */
const SERIES_REF_SUBSTITUTION_CEILING = 1000;

const createFetchResponse = <T>(data: T): FetchResponse<T> => ({
  data,
  status: 200,
  url: 'http://localhost:3000/api/query',
  config: { url: 'http://localhost:3000/api/query' },
  type: 'basic',
  statusText: 'Ok',
  redirected: false,
  headers: new Headers(),
  ok: true,
});

const instanceSettings = {
  uid: 'graphiteUid',
  type: 'graphite',
  readOnly: false,
  access: 'proxy' as const,
  meta: {
    id: '1',
    name: 'graphite',
    type: PluginType.datasource,
    info: {
      description: 'Graphite datasource',
      author: {
        name: 'Grafana Labs',
        url: 'https://grafana.com',
      },
      keywords: ['graphite', 'datasource'],
      links: [],
      logos: { large: '', small: '' },
      screenshots: [],
      updated: '',
      version: '',
    },
    module: '',
    baseUrl: '',
  },
  url: '/api/datasources/proxy/1',
  name: 'graphiteProd',
  jsonData: {
    rollupIndicatorEnabled: true,
    graphiteType: GraphiteType.Default,
  },
};

function panelRequest(targets: GraphiteQuery[]): DataQueryRequest<GraphiteQuery> {
  return {
    panelId: 3,
    dashboardUID: 'dash',
    range: {
      from: dateTime('2022-04-01T00:00:00'),
      to: dateTime('2022-07-01T00:00:00'),
      raw: { from: '1648789200', to: '1656655200' },
    },
    targets: targets.map((target) => ({ ...target })),
    maxDataPoints: 500,
    requestId: 'panel',
    interval: '1m',
    intervalMs: 60000,
    scopedVars: {},
    timezone: 'utc',
    app: CoreApp.Dashboard,
    startTime: 0,
  };
}

function isSeriesRefPattern(pattern: unknown): boolean {
  return pattern instanceof RegExp && pattern.source.includes('#') && pattern.source.includes('([A-Z])');
}

function isStackOverflow(error: unknown): boolean {
  if (error instanceof RangeError) {
    return true;
  }
  const message = error instanceof Error ? error.message : String(error ?? '');
  return /maximum call stack size exceeded/i.test(message);
}

/**
 * Counts series-reference substitutions performed while the panel query is built.
 * The counter wraps String.prototype.replace, which is what both expanders use, and
 * restores it before returning. Callers still observe a thrown RangeError.
 */
async function runPanelQuery(
  ds: GraphiteDatasource,
  targets: GraphiteQuery[],
  backendMode: boolean
): Promise<{ thrown: unknown; substitutions: number; posted: string }> {
  const previous = config.featureToggles.graphiteBackendMode;
  config.featureToggles.graphiteBackendMode = backendMode;
  const originalReplace = String.prototype.replace;
  let substitutions = 0;

  String.prototype.replace = function (this: string, ...args: Parameters<string['replace']>) {
    if (typeof this === 'string' && /#[A-Z]/.test(this) && isSeriesRefPattern(args[0])) {
      substitutions += 1;
    }
    return originalReplace.apply(this, args);
  };

  let thrown: unknown;
  let response: Observable<DataQueryResponse> | undefined;
  try {
    try {
      response = ds.query(panelRequest(targets));
    } catch (error) {
      thrown = error;
    }

    if (response) {
      try {
        await firstValueFrom(response);
      } catch (error) {
        thrown = error;
      }
    }
  } finally {
    String.prototype.replace = originalReplace;
    config.featureToggles.graphiteBackendMode = previous;
  }

  const posted = fetchMock.mock.calls.map((call) => JSON.stringify(call[0]?.data ?? '')).join('\n');
  return { thrown, substitutions, posted };
}

function expectBoundedExpansion(result: { thrown: unknown; substitutions: number; posted: string }) {
  expect(isStackOverflow(result.thrown)).toBe(false);
  expect(result.substitutions).toBeLessThan(SERIES_REF_SUBSTITUTION_CEILING);
  // A request issued after expansion must stay proportional to the saved queries.
  // Unbounded recursion either throws before the request or would post a giant target.
  expect(result.posted.length).toBeLessThan(SERIES_REF_SUBSTITUTION_CEILING * 100);
}

describe('Graphite series reference cycles', () => {
  let templateSrv: TemplateSrv;
  let ds: GraphiteDatasource;
  let backendModeBefore: boolean | undefined;

  beforeEach(() => {
    jest.clearAllMocks();
    backendModeBefore = config.featureToggles.graphiteBackendMode;
    fetchMock.mockImplementation(() => of(createFetchResponse([])));
    // Browser query building uses the mocked getBackendSrv. Backend mode hands the
    // expanded queries to DataSourceWithBackend, which reads the real singleton.
    setBackendSrv({ fetch: fetchMock } as unknown as BackendSrv);
    templateSrv = getTemplateSrv();
    ds = new GraphiteDatasource(instanceSettings, templateSrv);
  });

  afterEach(() => {
    config.featureToggles.graphiteBackendMode = backendModeBefore;
  });

  describe('acyclic references still expand', () => {
    const targets: GraphiteQuery[] = [
      { refId: 'A', target: 'series1' },
      { refId: 'B', target: 'sumSeries(#A)' },
    ];

    it('expands a nested reference in the browser when backend mode is off', async () => {
      const result = await runPanelQuery(ds, targets, false);

      expectBoundedExpansion(result);
      expect(result.thrown).toBeUndefined();
      expect(result.posted).toContain('sumSeries(series1)');
      expect(result.posted).not.toContain('#A');
    });

    it('expands a nested reference before the backend request when backend mode is on', async () => {
      const result = await runPanelQuery(ds, targets, true);

      expectBoundedExpansion(result);
      expect(result.thrown).toBeUndefined();
      expect(result.posted).toContain('sumSeries(series1)');
      expect(result.posted).not.toContain('#A');
    });
  });

  describe('a cycle that does not include the query being expanded', () => {
    // A refers to B, and B and C refer to each other. The stop check compares the
    // reference only with the query currently being built (A), so B and C never match it.
    const targets: GraphiteQuery[] = [
      { refId: 'A', target: '#B' },
      { refId: 'B', target: '#C' },
      { refId: 'C', target: '#B' },
    ];

    it('does not overflow the stack while building the browser query', async () => {
      expectBoundedExpansion(await runPanelQuery(ds, targets, false));
    });

    it('does not overflow the stack while building the backend-mode query', async () => {
      expectBoundedExpansion(await runPanelQuery(ds, targets, true));
    });
  });

  describe('a nested query that references itself', () => {
    // Expanding A enters B. B points at itself. The stop check still compares against A.
    const targets: GraphiteQuery[] = [
      { refId: 'A', target: 'sumSeries(#B)' },
      { refId: 'B', target: '#B' },
    ];

    it('does not overflow the stack while building the browser query', async () => {
      expectBoundedExpansion(await runPanelQuery(ds, targets, false));
    });

    it('does not overflow the stack while building the backend-mode query', async () => {
      expectBoundedExpansion(await runPanelQuery(ds, targets, true));
    });
  });
});
