import { lastValueFrom, of, type Observable } from 'rxjs';

import {
  dataFrameToJSON,
  type DataFrame,
  type DataQueryResponse,
  type DataSourceInstanceSettings,
  FieldType,
  PluginType,
  type PluginMetaInfo,
  type DataSourcePluginMeta,
} from '@grafana/data';
import {
  config,
  getBackendSrv,
  setBackendSrv,
  type BackendSrv,
  type TemplateSrv,
  type BackendSrvRequest,
} from '@grafana/runtime';
import { setDataSourceInstanceSettings } from '@grafana/runtime/internal';

import { type CloudWatchLogsQuery } from '../dataquery.gen';
import { CloudWatchDatasource } from '../datasource';
import { TimeRangeMock } from '../mocks/timeRange';
import { CloudWatchLogsQueryStatus, type CloudWatchJsonData } from '../types';

const startedQueryIds = {
  A: 'insights-query-a',
  B: 'insights-query-b',
} as const;

const expressions = {
  A: 'fields @timestamp, @message | limit 20',
  B: 'fields @timestamp, @message | limit 50',
} as const;

interface SentQuery {
  subtype?: string;
  queryId?: string;
  queryString?: string;
  region?: string;
  refId?: string;
  type?: string;
}

interface RecordedRequest {
  url: string;
  method?: string;
  queries: SentQuery[];
}

function templateService(): TemplateSrv {
  return {
    replace: (target?: string) => target ?? '',
    getVariables: () => [],
    containsTemplate: () => false,
    updateTimeRange: () => undefined,
  } as unknown as TemplateSrv;
}

function instanceSettings(logsTimeout: string): DataSourceInstanceSettings<CloudWatchJsonData> {
  const info: PluginMetaInfo = {
    author: { name: '' },
    description: '',
    links: [],
    logos: { large: '', small: '' },
    screenshots: [],
    updated: '',
    version: '',
  };
  const meta: DataSourcePluginMeta<CloudWatchJsonData> = {
    id: 'cloudwatch',
    name: 'CloudWatch',
    type: PluginType.datasource,
    info,
    module: '',
    baseUrl: '',
  };

  return {
    id: 1,
    uid: 'cw-logs',
    type: 'cloudwatch',
    name: 'CloudWatch Logs',
    meta,
    jsonData: { defaultRegion: 'us-east-2', logsTimeout, logGroups: [] },
    readOnly: false,
    access: 'proxy',
  };
}

function queryIdFrame(refId: string, queryId: string): DataFrame {
  return {
    refId,
    name: refId,
    length: 1,
    fields: [{ name: 'queryId', type: FieldType.string, config: {}, values: [queryId] }],
    meta: { custom: { Region: 'us-east-2' } },
  };
}

function resultsFrame(refId: string, status: CloudWatchLogsQueryStatus): DataFrame {
  return {
    refId,
    name: refId,
    length: 1,
    fields: [{ name: '@message', type: FieldType.string, config: {}, values: ['log line'] }],
    meta: {
      custom: { Status: status, Region: 'us-east-2' },
      stats: [{ displayName: 'Records scanned', value: 1 }],
    },
  };
}

describe('CloudWatch logs query cancellation', () => {
  let requests: RecordedRequest[];

  beforeEach(() => {
    requests = [];
    expect(config.publicDashboardAccessToken).toBeFalsy();
  });

  function installDatasource(logsTimeout: string, results: 'running' | 'error' | 'mixed') {
    const settings = instanceSettings(logsTimeout);
    setDataSourceInstanceSettings({ [settings.name]: settings }, settings.name);

    const fetch = jest.fn((options: BackendSrvRequest) => {
      const queries = ((options.data?.queries ?? []) as SentQuery[]).map((query) => ({ ...query }));
      requests.push({ url: options.url, method: options.method, queries });
      const subtype = queries[0]?.subtype;
      if (subtype === 'StartQuery') {
        return ofFrames(
          queries.map((query) => queryIdFrame(query.refId || 'A', startedQueryIds[query.refId as 'A' | 'B']))
        );
      }
      if (subtype === 'GetQueryResults') {
        if (results === 'error') {
          return ofError(queries.map((query) => query.refId || 'A'));
        }
        return ofFrames(
          queries.map((query) =>
            resultsFrame(
              query.refId || 'A',
              results === 'mixed' && query.refId === 'A'
                ? CloudWatchLogsQueryStatus.Complete
                : CloudWatchLogsQueryStatus.Running
            )
          )
        );
      }
      return ofFrames([]);
    });

    setBackendSrv({
      ...getBackendSrv(),
      fetch,
      get: jest.fn(),
    } as unknown as BackendSrv);

    return new CloudWatchDatasource(settings, templateService());
  }

  function logsRequest(): Parameters<CloudWatchDatasource['query']>[0] {
    const targets: CloudWatchLogsQuery[] = (['A', 'B'] as const).map((refId) => ({
      queryMode: 'Logs',
      refId,
      id: '',
      region: 'us-east-2',
      hide: false,
      expression: expressions[refId],
      logGroups: [{ arn: `arn:aws:logs:us-east-2:000000000000:log-group:${refId}`, name: refId }],
      datasource: { type: 'cloudwatch', uid: 'cw-logs' },
    }));

    return {
      targets,
      requestId: 'panel-request',
      interval: '',
      intervalMs: 0,
      range: TimeRangeMock,
      scopedVars: {},
      timezone: '',
      app: 'explore',
      startTime: 0,
    };
  }

  function stopRequests() {
    return requests.filter((request) => request.queries.some((query) => query.subtype === 'StopQuery'));
  }

  async function flushStopRequest() {
    await new Promise((resolve) => setTimeout(resolve, 0));
  }

  it('sends StopQuery for every still-running insights query when the panel unsubscribes', async () => {
    const datasource = installDatasource('30m', 'running');
    const received = await firstEmission(datasource.query(logsRequest()));
    received.unsubscribe();
    await flushStopRequest();

    expect(startedExpressions()).toEqual([expressions.A, expressions.B]);
    expect(stopRequests()).toEqual([
      expect.objectContaining({
        method: 'POST',
        url: expect.stringContaining('/api/ds/query'),
        queries: expect.arrayContaining([
          expect.objectContaining({
            type: 'logAction',
            subtype: 'StopQuery',
            queryId: startedQueryIds.A,
            region: 'us-east-2',
          }),
          expect.objectContaining({
            type: 'logAction',
            subtype: 'StopQuery',
            queryId: startedQueryIds.B,
            region: 'us-east-2',
          }),
        ]),
      }),
    ]);
  });

  it('sends StopQuery only for the query that is still running when another query in the request has completed', async () => {
    const datasource = installDatasource('30m', 'mixed');
    const received = await firstEmission(datasource.query(logsRequest()));
    received.unsubscribe();
    await flushStopRequest();

    const stopped = stopRequests();
    expect(stopped).toHaveLength(1);
    expect(stopped[0].queries.map((query) => query.queryId)).toEqual([startedQueryIds.B]);
    expect(stopped[0].queries[0]).toEqual(
      expect.objectContaining({
        type: 'logAction',
        subtype: 'StopQuery',
        region: 'us-east-2',
      })
    );
    expect(stopped[0].url).toContain('/api/ds/query');
  });

  it('sends StopQuery when the configured logs timeout is reached before the insights query completes', async () => {
    const datasource = installDatasource('1ms', 'running');
    await lastValueFrom(datasource.query(logsRequest()));
    await flushStopRequest();

    expect(startedExpressions()).toEqual([expressions.A, expressions.B]);
    expect(stoppedQueryIds()).toEqual([startedQueryIds.A, startedQueryIds.B].sort());
  });

  it('sends StopQuery when fetching results fails after the insights query has started', async () => {
    const datasource = installDatasource('30m', 'error');
    await lastValueFrom(datasource.query(logsRequest()));
    await flushStopRequest();

    expect(startedExpressions()).toEqual([expressions.A, expressions.B]);
    expect(stoppedQueryIds()).toEqual([startedQueryIds.A, startedQueryIds.B].sort());
  });

  function startedExpressions() {
    const start = requests.find((request) => request.queries.some((query) => query.subtype === 'StartQuery'));
    return start?.queries.map((query) => query.queryString).sort();
  }

  function stoppedQueryIds() {
    return stopRequests()
      .flatMap((request) => request.queries)
      .filter((query) => query.subtype === 'StopQuery')
      .map((query) => query.queryId)
      .sort();
  }
});

function ofFrames(frames: DataFrame[]) {
  const results: Record<string, { frames: unknown[] }> = {};
  for (const frame of frames) {
    const refId = frame.refId ?? 'A';
    results[refId] = { frames: [dataFrameToJSON(frame)] };
  }
  return of({ ok: true, status: 200, data: { results } });
}

function ofError(refIds: string[]) {
  const results: Record<string, { error: string; status: number }> = {};
  for (const refId of refIds) {
    results[refId] = {
      error: 'failed to execute log action with subtype: GetQueryResults: AWS is down',
      status: 500,
    };
  }
  return of({ ok: true, status: 200, data: { results } });
}

function firstEmission(observable: Observable<DataQueryResponse>) {
  return new Promise<{ value: DataQueryResponse; unsubscribe: () => void }>((resolve, reject) => {
    const timeout = setTimeout(() => {
      subscription.unsubscribe();
      reject(new Error('timed out waiting for the logs query to emit a running result'));
    }, 5000);
    const subscription = observable.subscribe({
      next: (value) => {
        clearTimeout(timeout);
        resolve({ value, unsubscribe: () => subscription.unsubscribe() });
      },
      error: (error) => {
        clearTimeout(timeout);
        reject(error);
      },
    });
  });
}
