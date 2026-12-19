import { lastValueFrom } from 'rxjs';

import { dateTime, type DataQueryRequest, type DataSourceInstanceSettings, type TimeRange } from '@grafana/data';
import { config, type TemplateSrv } from '@grafana/runtime';

import { type TestDataDataQuery, TestDataQueryType } from './dataquery';
import { TestDataDataSource } from './datasource';

// nodeGraphUtils pulls d3-random, which this plugin's Jest config does not transform.
// The annotations scenario does not use it.
jest.mock('./nodeGraphUtils', () => ({
  generateRandomEdges: jest.fn(),
  generateRandomNodes: jest.fn(),
  generateShowcaseData: jest.fn(),
  savedNodesResponse: jest.fn(),
}));

// The logs scenario in this plugin already refuses to emit more than this many
// rows for the same lines field. The browser annotations path must not exceed it.
const ANNOTATION_EVENT_CEILING = 10_000;
const MODEST_ANNOTATION_COUNT = 10;
const EXCESSIVE_ANNOTATION_COUNT = 100_000;

const templateSrv = {
  replace: (target?: string) => target ?? '',
} as TemplateSrv;

function createDatasource() {
  config.bootData.user = {
    ...config.bootData.user,
    id: 1,
    uid: 'viewer',
    isSignedIn: true,
  };

  const instanceSettings = {
    id: 1,
    uid: 'testdata',
    type: 'grafana-testdata-datasource',
    name: 'TestData',
    jsonData: {},
    meta: {},
    access: 'proxy',
    readOnly: false,
  } as DataSourceInstanceSettings;

  return new TestDataDataSource(instanceSettings, templateSrv);
}

function timeRange(): TimeRange {
  return {
    from: dateTime('2020-01-01T00:00:00Z'),
    to: dateTime('2020-01-01T01:00:00Z'),
    raw: { from: '2020-01-01T00:00:00Z', to: '2020-01-01T01:00:00Z' },
  };
}

function annotationRequest(lines: number): DataQueryRequest<TestDataDataQuery> {
  return {
    requestId: 'A',
    interval: '1s',
    intervalMs: 1000,
    range: timeRange(),
    targets: [
      {
        refId: 'A',
        scenarioId: TestDataQueryType.Annotations,
        lines,
      },
    ],
    scopedVars: {},
    timezone: 'utc',
    app: 'dashboard',
    startTime: Date.now(),
    maxDataPoints: 300,
  };
}

describe('TestData annotations scenario', () => {
  const datasource = createDatasource();

  it('builds the saved annotation count when that count is small', async () => {
    const response = await lastValueFrom(datasource.query(annotationRequest(MODEST_ANNOTATION_COUNT)));

    expect(response.data[0].length).toBe(MODEST_ANNOTATION_COUNT);
  });

  it('does not allocate one annotation event per saved lines value when that value is excessive', async () => {
    let eventCount = 0;

    try {
      const response = await lastValueFrom(datasource.query(annotationRequest(EXCESSIVE_ANNOTATION_COUNT)));
      eventCount = response.data?.[0]?.length ?? 0;
    } catch {
      eventCount = 0;
    }

    expect(eventCount).toBeLessThan(EXCESSIVE_ANNOTATION_COUNT);
    expect(eventCount).toBeLessThanOrEqual(ANNOTATION_EVENT_CEILING);
  });
});
