import { of } from 'rxjs';
import { act, render, waitFor } from 'test/test-utils';

import { type DataSourceApi, type DataSourceInstanceSettings, type DataSourceJsonData } from '@grafana/data';
import { type TraceToLogsOptionsV2 } from '@grafana/o11y-ds-frontend';
import { FlagKeys } from '@grafana/runtime/internal';
import { getDataSourceInstance, useDataSourceInstanceList } from '@grafana/runtime/unstable';
import { setTestFlags } from '@grafana/test-utils/unstable';
import { type LokiQuery } from 'app/features/loki-helpers/types';

import { LogsLinkButton } from './TraceTimelineViewer/SpanDetail/LogsLink';
import { getTraceToLogsSpanQuery, getTraceToLogsTraceQuery } from './logsLink';
import { type Trace, type TraceSpan } from './types/trace';

jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  reportInteraction: jest.fn(),
  usePluginLinks: jest.fn().mockReturnValue({ links: [], isLoading: false }),
}));

jest.mock('@grafana/runtime/unstable', () => ({
  ...jest.requireActual('@grafana/runtime/unstable'),
  getDataSourceInstance: jest.fn(),
  useDataSourceInstanceSettings: jest.fn().mockReturnValue({ isLoading: false, settings: undefined }),
  useDataSourceInstanceList: jest.fn().mockReturnValue({ isLoading: false, items: [] }),
}));

const getDataSourceInstanceMock = jest.mocked(getDataSourceInstance);
const useDataSourceInstanceListMock = jest.mocked(useDataSourceInstanceList);

/**
 * Service name that closes the LogQL string and adds a matcher Loki keeps as the
 * index selector. `=~".+"` matches every non-empty job. The empty `service_name`
 * and `foo` matchers match a missing label, so the index lookup uses only `job`.
 */
const SERVICE_NAME = '",job=~".+",foo="';

const lokiSettings = {
  uid: 'loki-uid',
  name: 'Loki',
  type: 'loki',
} as DataSourceInstanceSettings<DataSourceJsonData>;

const defaultOptions: TraceToLogsOptionsV2 = {
  customQuery: false,
  datasourceUid: 'loki-uid',
};

type Matcher = { name: string; op: string; value: string };

const MATCHER_OPS = ['=~', '!~', '!=', '='];

/**
 * Splits the leading `{...}` selector using LogQL's double-quoted string rules:
 * `\"` and `\\` are escapes, and any other backslash stays inside the string.
 * A raw double quote ends the string, which is what lets a service name add matchers.
 */
function parseStreamSelector(expr: string): Matcher[] {
  if (!expr.startsWith('{')) {
    throw new Error(`expected a stream selector, got ${expr}`);
  }

  let index = 1;
  const matchers: Matcher[] = [];
  const skipSpace = () => {
    while (expr[index] === ' ' || expr[index] === '\t') {
      index++;
    }
  };

  while (index < expr.length) {
    skipSpace();
    if (expr[index] === '}') {
      return matchers;
    }
    if (matchers.length > 0) {
      if (expr[index] !== ',') {
        throw new Error(`expected a comma in ${expr} at ${index}`);
      }
      index++;
      skipSpace();
    }

    const nameStart = index;
    if (!/[A-Za-z_]/.test(expr[index] ?? '')) {
      throw new Error(`expected a label name in ${expr} at ${index}`);
    }
    index++;
    while (/[A-Za-z0-9_]/.test(expr[index] ?? '')) {
      index++;
    }
    const name = expr.slice(nameStart, index);
    skipSpace();
    const op = MATCHER_OPS.find((candidate) => expr.startsWith(candidate, index));
    if (!op) {
      throw new Error(`expected a matcher operator in ${expr} at ${index}`);
    }
    index += op.length;
    skipSpace();
    if (expr[index] !== '"') {
      throw new Error(`expected a quoted value in ${expr} at ${index}`);
    }
    index++;

    let value = '';
    let closed = false;
    while (index < expr.length) {
      const character = expr[index];
      if (character === '\\') {
        const escaped = expr[index + 1];
        if (escaped === undefined) {
          throw new Error(`trailing backslash in ${expr}`);
        }
        value += escaped === '"' || escaped === '\\' ? escaped : `\\${escaped}`;
        index += 2;
        continue;
      }
      if (character === '"') {
        index++;
        closed = true;
        break;
      }
      value += character;
      index++;
    }
    if (!closed) {
      throw new Error(`unterminated string in ${expr}`);
    }
    matchers.push({ name, op, value });
  }

  throw new Error(`unterminated selector in ${expr}`);
}

function expectSelectorStaysClosed(expr: string, allowedNames: string[]) {
  const matchers = parseStreamSelector(expr);
  const widened = matchers.filter((matcher) => matcher.value === '.+' || matcher.value === '.*');
  expect(widened).toEqual([]);
  expect(matchers.every((matcher) => allowedNames.includes(matcher.name))).toBe(true);
}

function asLokiQueries(query: unknown): LokiQuery[] {
  expect(Array.isArray(query)).toBe(true);
  return query as LokiQuery[];
}

function createSpan(serviceName: string, tags: Array<{ key: string; value: string }> = []): TraceSpan {
  return {
    spanID: '6605c7b08e715d6c',
    traceID: '7946b05c2e2e4e5a',
    processID: 'processId',
    operationName: 'operation',
    logs: [],
    startTime: new Date('2020-10-14T01:00:00Z').valueOf() * 1000,
    duration: 1000 * 1000,
    flags: 0,
    hasChildren: false,
    dataFrameRowIndex: 0,
    tags: [],
    process: {
      serviceName,
      tags,
    },
  } as TraceSpan;
}

describe('related logs LogQL built from service names', () => {
  beforeEach(() => {
    setTestFlags({ [FlagKeys.GrafanaDynamicTraceToLogs]: true });
  });

  afterEach(() => {
    setTestFlags({});
  });

  it('does not let a service.name attribute add a match-all job matcher', () => {
    const span = createSpan(SERVICE_NAME, [{ key: 'service.name', value: SERVICE_NAME }]);
    const { query } = getTraceToLogsSpanQuery(span, lokiSettings, defaultOptions);

    for (const lokiQuery of asLokiQueries(query)) {
      const allowedNames = lokiQuery.refId?.startsWith('t2l:job:') ? ['job'] : ['service_name'];
      expectSelectorStaysClosed(lokiQuery.expr, allowedNames);
    }
  });

  it('does not let the trace-level service.name attribute add a match-all job matcher', () => {
    const span = createSpan(SERVICE_NAME, [{ key: 'service.name', value: SERVICE_NAME }]);
    const trace = {
      traceID: span.traceID,
      spans: [span],
      processes: { p1: span.process },
    } as unknown as Trace;
    const { query } = getTraceToLogsTraceQuery(trace, lokiSettings, defaultOptions);

    for (const lokiQuery of asLokiQueries(query)) {
      const allowedNames = lokiQuery.refId?.startsWith('t2l:job:') ? ['job'] : ['service_name'];
      expectSelectorStaysClosed(lokiQuery.expr, allowedNames);
    }
  });

  it('does not let a service name close the job regex when another mapped tag is present', () => {
    const span = createSpan(SERVICE_NAME, [{ key: 'cluster', value: 'prod' }]);
    const { query } = getTraceToLogsSpanQuery(span, lokiSettings, defaultOptions);

    for (const lokiQuery of asLokiQueries(query)) {
      const allowedNames = lokiQuery.refId?.startsWith('t2l:job:') ? ['job'] : ['cluster'];
      expectSelectorStaysClosed(lokiQuery.expr, allowedNames);
    }
  });

  it('does not let other default trace tags close the LogQL string', () => {
    const span = createSpan('checkout', [
      { key: 'service.name', value: 'checkout' },
      { key: 'cluster', value: SERVICE_NAME },
      { key: 'hostname', value: SERVICE_NAME },
      { key: 'namespace', value: SERVICE_NAME },
      { key: 'pod', value: SERVICE_NAME },
      { key: 'service.namespace', value: SERVICE_NAME },
    ]);
    const { query } = getTraceToLogsSpanQuery(span, lokiSettings, defaultOptions);

    for (const lokiQuery of asLokiQueries(query)) {
      const allowedNames = lokiQuery.refId?.startsWith('t2l:job:')
        ? ['job']
        : ['service_name', 'cluster', 'hostname', 'namespace', 'pod', 'service_namespace'];
      expectSelectorStaysClosed(lokiQuery.expr, allowedNames);
    }
  });
});

describe('LogsLinkButton related-logs probe', () => {
  beforeEach(async () => {
    jest.clearAllMocks();
    useDataSourceInstanceListMock.mockReturnValue({
      isLoading: false,
      items: [{ uid: 'loki-uid', type: 'loki', name: 'Loki' }],
    });
    await act(async () => {
      setTestFlags({ [FlagKeys.GrafanaDynamicTraceToLogs]: true });
    });
  });

  afterEach(async () => {
    await act(async () => {
      setTestFlags({});
    });
  });

  it('does not send a widened job selector when the trace header probes related logs', async () => {
    const queryFn = jest.fn().mockReturnValue(of({ data: [] }));
    getDataSourceInstanceMock.mockResolvedValue({ query: queryFn, type: 'loki' } as unknown as DataSourceApi);

    const span = createSpan(SERVICE_NAME, [{ key: 'service.name', value: SERVICE_NAME }]);
    const trace = {
      traceID: span.traceID,
      spans: [span],
      processes: { p1: span.process },
    } as unknown as Trace;
    const { query } = getTraceToLogsTraceQuery(trace, lokiSettings, defaultOptions);
    const queries = asLokiQueries(query).map((lokiQuery) => ({
      ...lokiQuery,
      datasource: { type: 'loki', uid: 'loki-uid' },
    }));

    render(
      <LogsLinkButton
        forTrace
        traceDatasourceUid="tempo-uid"
        linkModel={{
          href: '/explore',
          title: 'Logs for this trace',
          target: '_blank',
          origin: {},
          interpolatedParams: { query: queries[0], alternativeQueries: queries },
        }}
      />
    );

    await waitFor(() => expect(queryFn).toHaveBeenCalled());
    for (const [request] of queryFn.mock.calls) {
      const expr = request.targets[0].expr as string;
      expectSelectorStaysClosed(expr, ['service_name', 'job']);
    }
  });
});
