import { lastValueFrom } from 'rxjs';

import {
  dateTime,
  MutableDataFrame,
  type DataQueryRequest,
  type DataQueryResponse,
  type DataSourceInstanceSettings,
  type TimeRange,
} from '@grafana/data';
import type { TemplateSrv } from '@grafana/runtime';

import { TestDataQueryType, type TestDataDataQuery } from './dataquery';
import { TestDataDataSource } from './datasource';

// d3-random is ESM-only. The node-graph loop bound does not depend on the PRNG.
jest.mock('d3-random', () => ({
  randomLcg: () => () => 0.5,
}));

/**
 * Logs and predictable series already refuse to emit more than this many rows.
 * A saved TestData count must not force the viewer's browser past that bound.
 */
const MAX_GENERATED_ROWS = 10_000;

/** Node graph adds extra edges on top of one edge per node. */
const MAX_NODE_GRAPH_EDGES = MAX_GENERATED_ROWS * 2;

const ALLOCATION_GUARD = 'test guard: row allocation passed the generator limit';

const range: TimeRange = {
  from: dateTime(0),
  to: dateTime(60_000),
  raw: { from: '0', to: '60000' },
};

const templateSrv = {
  replace: (value: string) => value,
} as TemplateSrv;

function createDatasource() {
  return new TestDataDataSource(
    {
      name: 'TestData',
      type: 'grafana-testdata-datasource',
      uid: 'testdata',
      meta: { id: 'grafana-testdata-datasource' },
      jsonData: {},
      access: 'proxy',
    } as DataSourceInstanceSettings,
    templateSrv
  );
}

function request(target: TestDataDataQuery): DataQueryRequest<TestDataDataQuery> {
  return {
    requestId: 'span-count',
    interval: '1s',
    intervalMs: 1000,
    range,
    scopedVars: {},
    targets: [target],
    timezone: 'utc',
    app: 'dashboard',
    startTime: 0,
  };
}

function rows(response: DataQueryResponse): number[] {
  return response.data.map((frame) => frame.length);
}

/**
 * Runs the datasource query.
 * `stopRunaway` aborts a loop that would not terminate (spanCount past the
 * safe integer range) so the test can fail instead of hanging.
 */
async function queryRows(ds: TestDataDataSource, target: TestDataDataQuery, stopRunaway = false): Promise<number[]> {
  const originalAdd = MutableDataFrame.prototype.add;
  let added = 0;
  if (stopRunaway) {
    MutableDataFrame.prototype.add = function (this: MutableDataFrame, value: unknown) {
      added += 1;
      if (added > MAX_GENERATED_ROWS) {
        throw new Error(ALLOCATION_GUARD);
      }
      return originalAdd.call(this, value);
    };
  }

  try {
    const response = await lastValueFrom(ds.query(request(target)));
    return rows(response);
  } catch (error) {
    if (error instanceof Error && error.message === ALLOCATION_GUARD) {
      throw new Error(
        `query allocated more than ${MAX_GENERATED_ROWS} rows for scenario ${target.scenarioId} (stopped after ${added})`
      );
    }
    // Refusing the query before that many rows are built is a safe outcome.
    return [];
  } finally {
    MutableDataFrame.prototype.add = originalAdd;
  }
}

describe('TestData client-side generators', () => {
  let ds: TestDataDataSource;

  beforeEach(() => {
    ds = createDatasource();
  });

  describe('trace spanCount', () => {
    it('keeps a modest spanCount', async () => {
      const [spanRows] = await queryRows(ds, {
        refId: 'A',
        scenarioId: TestDataQueryType.Trace,
        spanCount: 4,
      });

      expect(spanRows).toBe(4);
    });

    it.each([
      [100_000, false],
      ['100000', false],
      // Past Number.MAX_SAFE_INTEGER the loop counter stops advancing, so the generator never returns.
      [1e20, true],
    ] as const)('does not allocate one span per saved spanCount (%p)', async (spanCount, stopRunaway) => {
      const lengths = await queryRows(
        ds,
        {
          refId: 'A',
          scenarioId: TestDataQueryType.Trace,
          spanCount: spanCount as number,
        },
        stopRunaway
      );
      const spanRows = lengths[0] ?? 0;

      expect(spanRows).toBeLessThanOrEqual(MAX_GENERATED_ROWS);
      expect(spanRows).toBeLessThan(Number(spanCount));
    });
  });

  describe('annotation lines', () => {
    it.each([100_000, '100000'])('does not allocate one annotation per saved lines count (%p)', async (lines) => {
      const lengths = await queryRows(ds, {
        refId: 'A',
        scenarioId: TestDataQueryType.Annotations,
        lines: lines as number,
      });
      const eventRows = lengths[0] ?? 0;

      expect(eventRows).toBeLessThanOrEqual(MAX_GENERATED_ROWS);
      expect(eventRows).toBeLessThan(Number(lines));
    });
  });

  describe('node graph count', () => {
    it.each([
      ['random', 100_000],
      ['random', '100000'],
      ['random edges', 100_000],
      ['random edges', '100000'],
    ] as const)('does not allocate one node per saved count for %s (%p)', async (type, requested) => {
      const lengths = await queryRows(ds, {
        refId: 'A',
        scenarioId: TestDataQueryType.NodeGraph,
        nodes: { type, count: requested as number },
      });

      const bounded = lengths.length > 0 ? lengths : [0];
      for (const length of bounded) {
        expect(length).toBeLessThan(Number(requested));
        expect(length).toBeLessThanOrEqual(type === 'random edges' ? MAX_NODE_GRAPH_EDGES : MAX_GENERATED_ROWS);
      }
    });
  });
});
