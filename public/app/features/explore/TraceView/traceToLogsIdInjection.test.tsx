import { of } from 'rxjs';
import { act, render, waitFor } from 'test/test-utils';

import {
  createDataFrame,
  type DataQuery,
  type DataSourceApi,
  type DataSourceInstanceSettings,
  type DataSourceJsonData,
  type LinkModel,
  store,
  toDataFrame,
} from '@grafana/data';
import { type TraceToLogsOptionsV2 } from '@grafana/o11y-ds-frontend';
import { reportInteraction, setTemplateSrv } from '@grafana/runtime';
import { FlagKeys } from '@grafana/runtime/internal';
import { getDataSourceInstance, useDataSourceInstanceList } from '@grafana/runtime/unstable';
import { setTestFlags } from '@grafana/test-utils/unstable';

import { TemplateSrv } from '../../templating/template_srv';

import { LogsLinkButton, lokiQueryMatchStorageKey } from './components/TraceTimelineViewer/SpanDetail/LogsLink';
import { type SpanLinkDef, SpanLinkType } from './components/types/links';
import { type Trace } from './components/types/trace';
import { createSpanLinkFactory } from './createSpanLink';
import { createTraceLogsLink } from './createTraceLink';
import { transformDataFrames } from './utils/transform';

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
const reportInteractionMock = jest.mocked(reportInteraction);

const LOGS_DATASOURCE_UID = 'logs-uid';
const TRACE_DATASOURCE_UID = 'trace-ds';
const HEX_TRACE_ID = '7946b05c2e2e4e5a';
const HEX_SPAN_ID = '6605c7b08e715d6c';
// A token that is not part of any tag, service name, or query the builder writes on its own.
// It is only present when a trace id or span id is copied into the query.
const INJECTED_SYNTAX = 'injected_selector';

const LOG_DATASOURCES: Array<{ type: string; name: string }> = [
  { type: 'loki', name: 'Loki' },
  { type: 'elasticsearch', name: 'Elasticsearch' },
  { type: 'grafana-opensearch-datasource', name: 'OpenSearch' },
  { type: 'grafana-splunk-datasource', name: 'Splunk' },
  { type: 'googlecloud-logging-datasource', name: 'Google Cloud Logging' },
  { type: 'grafana-falconlogscale-datasource', name: 'Falcon LogScale' },
  { type: 'victoriametrics-logs-datasource', name: 'VictoriaLogs' },
];

// Closes the double-quoted literal the builders wrap around an id, then adds a selector.
const QUOTE_BREAKOUT = `abc" or ${INJECTED_SYNTAX} or "`;
// A backslash before that quote. Escaping only the quote (and not the backslash) still lets the
// backslash consume the escape, so the same selector lands outside the literal.
const BACKSLASH_BREAKOUT = `abc\\" or ${INJECTED_SYNTAX} or "`;

function textOutsideLiterals(input: string): string {
  let out = '';
  for (let i = 0; i < input.length; i++) {
    const quote = input[i];
    if (quote !== '"' && quote !== "'" && quote !== '`') {
      out += quote;
      continue;
    }
    i++;
    while (i < input.length) {
      if (input[i] === '\\') {
        i += 2;
        continue;
      }
      if (input[i] === quote) {
        break;
      }
      i++;
    }
    out += ' ';
  }
  return out;
}

function queryText(query: DataQuery): string {
  const record = query as DataQuery & { expr?: unknown; query?: unknown; lsql?: unknown };
  return [record.expr, record.query, record.lsql].filter((part): part is string => typeof part === 'string').join('\n');
}

function queriesFromExploreHref(href: string): DataQuery[] {
  const encoded = href.split('left=')[1];
  if (!encoded) {
    return [];
  }
  try {
    const state = JSON.parse(decodeURIComponent(encoded)) as { queries?: DataQuery[] };
    return Array.isArray(state.queries) ? state.queries : [];
  } catch {
    return [];
  }
}

function assertIdsStayInsideLiterals(queries: DataQuery[]) {
  for (const query of queries) {
    const outside = textOutsideLiterals(queryText(query)).toLowerCase();
    expect(outside).not.toContain(INJECTED_SYNTAX);
  }
}

function traceFromIds(traceID: string, spanID: string): Trace {
  // Same shape Azure Monitor and the Jaeger datasource put on a trace frame: the id columns are
  // the strings stored for the span, with no hex check in this transform.
  const frame = createDataFrame({
    fields: [
      { name: 'traceID', values: [traceID] },
      { name: 'spanID', values: [spanID] },
      { name: 'operationName', values: ['GET /checkout'] },
      { name: 'serviceName', values: ['checkout'] },
      { name: 'startTime', values: [1_602_637_200_000] },
      { name: 'duration', values: [15] },
      { name: 'serviceTags', values: [[{ key: 'cluster', value: 'prod' }]] },
      { name: 'tags', values: [[]] },
    ],
  });
  const trace = transformDataFrames(frame);
  if (!trace || trace.spans.length === 0 || !trace.spans[0].process) {
    throw new Error('transformDataFrames did not produce a span');
  }
  return trace;
}

function logsSettings(type: string): DataSourceInstanceSettings<DataSourceJsonData> {
  return {
    uid: LOGS_DATASOURCE_UID,
    name: 'logs',
    type,
    jsonData: {},
  } as DataSourceInstanceSettings<DataSourceJsonData>;
}

function spanLogsLink(
  trace: Trace,
  type: string,
  options: Partial<TraceToLogsOptionsV2>
): { link?: SpanLinkDef; open: jest.Mock } {
  const open = jest.fn();
  const createLink = createSpanLinkFactory({
    splitOpenFn: open,
    traceToLogsOptions: { customQuery: false, datasourceUid: LOGS_DATASOURCE_UID, ...options },
    trace,
    dataFrame: createDataFrame({ fields: [{ name: 'traceID', values: [trace.traceID] }] }),
    logsDataSourceSettings: logsSettings(type),
  });
  const link = createLink?.(trace.spans[0])?.find((item) => item.type === SpanLinkType.Logs);
  return { link, open };
}

function queriesOpenedFromLink(link: SpanLinkDef, open: jest.Mock): DataQuery[] {
  link.onClick?.({ preventDefault() {} });
  const opened = open.mock.calls.flatMap((call) => {
    const queries = call[0]?.queries;
    return Array.isArray(queries) ? (queries as DataQuery[]) : [];
  });
  const params = link.linkModel?.interpolatedParams;
  const carried = [
    ...(params?.query ? [params.query as DataQuery] : []),
    ...(Array.isArray(params?.alternativeQueries) ? (params.alternativeQueries as DataQuery[]) : []),
  ];
  return [...opened, ...carried, ...queriesFromExploreHref(link.href)];
}

async function queriesProbedBySpanDetail(linkModel: LinkModel): Promise<DataQuery[]> {
  const captured: DataQuery[] = [];
  const query = jest.fn().mockImplementation((request: { targets?: DataQuery[] }) => {
    captured.push(...(request.targets ?? []));
    return of({ data: [toDataFrame({ fields: [{ name: 'line', values: [] }] })] });
  });
  getDataSourceInstanceMock.mockResolvedValue({ query, type: 'loki' } as unknown as DataSourceApi);
  reportInteractionMock.mockClear();

  render(<LogsLinkButton linkModel={linkModel} traceDatasourceUid={TRACE_DATASOURCE_UID} />);

  await waitFor(() => expect(reportInteractionMock).toHaveBeenCalled());
  return captured;
}

describe('related logs keep trace and span ids inside query literals', () => {
  beforeEach(async () => {
    jest.clearAllMocks();
    store.delete(lokiQueryMatchStorageKey(TRACE_DATASOURCE_UID, LOGS_DATASOURCE_UID));
    useDataSourceInstanceListMock.mockReturnValue({
      isLoading: false,
      items: [{ uid: LOGS_DATASOURCE_UID, type: 'loki', name: 'Loki' }] as never,
    });
    setTemplateSrv(new TemplateSrv());
    await act(async () => {
      setTestFlags({});
    });
  });

  afterEach(async () => {
    await act(async () => {
      setTestFlags({});
    });
  });

  describe('Loki preview when grafana.dynamicTraceToLogs is on', () => {
    beforeEach(async () => {
      await act(async () => {
        setTestFlags({ [FlagKeys.GrafanaDynamicTraceToLogs]: true });
      });
    });

    it('runs the span queries for a hexadecimal trace id and span id', async () => {
      const trace = traceFromIds(HEX_TRACE_ID, HEX_SPAN_ID);
      const { link } = spanLogsLink(trace, 'loki', {});
      expect(link?.linkModel).toBeDefined();

      const probed = await queriesProbedBySpanDetail(link!.linkModel!);

      expect(probed.length).toBeGreaterThan(0);
      expect(probed.map(queryText).join('\n')).toContain(HEX_TRACE_ID);
      expect(probed.map(queryText).join('\n')).toContain(HEX_SPAN_ID);
    });

    it.each([QUOTE_BREAKOUT, BACKSLASH_BREAKOUT])(
      'does not run a span query whose syntax comes from trace id %j',
      async (craftedId) => {
        const trace = traceFromIds(craftedId, craftedId);
      const { link, open } = spanLogsLink(trace, 'loki', {});
      if (!link?.linkModel) {
        return;
      }

      const probed = await queriesProbedBySpanDetail(link.linkModel);
      const opened = queriesOpenedFromLink(link, open);

      expect(probed.length + opened.length).toBeGreaterThan(0);
      assertIdsStayInsideLiterals(probed);
      assertIdsStayInsideLiterals(opened);
    }
    );

    it.each([QUOTE_BREAKOUT, BACKSLASH_BREAKOUT])(
      'does not run a trace query whose syntax comes from trace id %j',
      async (craftedId) => {
        const trace = traceFromIds(craftedId, HEX_SPAN_ID);
        const open = jest.fn();
        const linkModel = createTraceLogsLink({
          splitOpenFn: open,
          traceToLogsOptions: { customQuery: false, datasourceUid: LOGS_DATASOURCE_UID },
          trace,
          dataFrame: createDataFrame({ fields: [{ name: 'traceID', values: [trace.traceID] }] }),
          logsDataSourceSettings: logsSettings('loki'),
        });
        if (!linkModel) {
          return;
        }

        const probed = await queriesProbedBySpanDetail(linkModel);

        expect(probed.length).toBeGreaterThan(0);
        assertIdsStayInsideLiterals(probed);
      }
    );
  });

  describe('opening related logs with filter by trace id and span id', () => {
    const filterOptions: Partial<TraceToLogsOptionsV2> = { filterByTraceID: true, filterBySpanID: true };

    it.each(LOG_DATASOURCES)('includes a hexadecimal id in the $name query Explore runs', ({ type }) => {
      const trace = traceFromIds(HEX_TRACE_ID, HEX_SPAN_ID);
      const { link, open } = spanLogsLink(trace, type, filterOptions);
      expect(link).toBeDefined();

      const queries = queriesOpenedFromLink(link!, open);
      const text = queries.map(queryText).join('\n');

      expect(queries.length).toBeGreaterThan(0);
      expect(text).toContain(HEX_TRACE_ID);
      expect(text).toContain(HEX_SPAN_ID);
    });

    it.each(LOG_DATASOURCES.flatMap((ds) => [QUOTE_BREAKOUT, BACKSLASH_BREAKOUT].map((craftedId) => ({ ...ds, craftedId }))))(
      'does not let $name run syntax taken from trace id $craftedId',
      ({ type, craftedId }) => {
        const trace = traceFromIds(craftedId, craftedId);
        const { link, open } = spanLogsLink(trace, type, filterOptions);
        if (!link) {
          return;
        }

        const queries = queriesOpenedFromLink(link, open);
        expect(queries.length).toBeGreaterThan(0);
        assertIdsStayInsideLiterals(queries);
      }
    );
  });
});
