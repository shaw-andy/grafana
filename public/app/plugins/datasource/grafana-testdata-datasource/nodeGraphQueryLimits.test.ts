import { lastValueFrom, of } from 'rxjs';
import { catchError } from 'rxjs/operators';

import { type DataFrame, type DataQueryRequest, type DataSourceInstanceSettings } from '@grafana/data';
import { type TemplateSrv } from '@grafana/runtime';

import { type TestDataDataQuery, TestDataQueryType } from './dataquery';
import { TestDataDataSource } from './datasource';

/**
 * A saved node_graph query is executed in the viewer's browser. The count stored
 * on that query must not decide how many nodes and edges are allocated.
 */
const MODEST_COUNT = 400;
const HUGE_COUNT = 20_000;
// Headroom over a modest graph so a cap of a few hundred or a couple thousand
// still passes, while one row per requested count does not.
const GROWTH_LIMIT = 8;

jest.setTimeout(30_000);

const templateSrv = {
  getVariables: () => [],
  replace: (target?: string) => target ?? '',
  containsTemplate: () => false,
  updateTimeRange: () => {},
} as TemplateSrv;

function createDatasource() {
  const settings = {
    id: 1,
    uid: 'testdata',
    type: 'grafana-testdata-datasource',
    name: 'TestData',
    access: 'proxy',
    jsonData: {},
    readOnly: false,
    meta: { id: 'grafana-testdata-datasource', name: 'TestData', type: 'datasource' },
  } as DataSourceInstanceSettings;

  return new TestDataDataSource(settings, templateSrv);
}

function idLength(frame: DataFrame | undefined): number {
  if (!frame) {
    return 0;
  }
  const idField = frame.fields.find((field) => field.name === 'id');
  return idField ? idField.values.length : frame.length;
}

async function runSavedNodeGraphQuery(type: 'random' | 'random edges', count: number) {
  const datasource = createDatasource();
  const request = {
    targets: [
      {
        refId: 'A',
        scenarioId: TestDataQueryType.NodeGraph,
        nodes: { type, count, seed: 1 },
      },
    ],
    scopedVars: {},
  } as DataQueryRequest<TestDataDataQuery>;

  try {
    const response = await lastValueFrom(
      datasource.query(request).pipe(catchError(() => of({ data: [] as DataFrame[] })))
    );
    const frames = response.data ?? [];
    return {
      nodes: idLength(frames.find((frame) => frame.name === 'nodes')),
      edges: idLength(frames.find((frame) => frame.name === 'edges')),
    };
  } catch {
    // Rejecting the query before building the graph is a successful bound.
    return { nodes: 0, edges: 0 };
  }
}

describe('TestData node graph query', () => {
  it('keeps a normal saved count', async () => {
    const graph = await runSavedNodeGraphQuery('random', 6);

    expect(graph.nodes).toBeGreaterThanOrEqual(6);
    expect(graph.nodes).toBeLessThan(20);
    expect(graph.edges).toBeGreaterThan(0);
  });

  it('does not allocate a node and an edge for every saved random count', async () => {
    const modest = await runSavedNodeGraphQuery('random', MODEST_COUNT);
    const huge = await runSavedNodeGraphQuery('random', HUGE_COUNT);

    expect(modest.nodes).toBeGreaterThan(1);
    expect(modest.edges).toBeGreaterThan(1);
    expect(huge.nodes).toBeLessThanOrEqual(modest.nodes * GROWTH_LIMIT);
    expect(huge.edges).toBeLessThanOrEqual(modest.edges * GROWTH_LIMIT);
    expect(huge.nodes).toBeLessThan(HUGE_COUNT);
  });

  it('does not allocate an edge for every saved random-edges count', async () => {
    const modest = await runSavedNodeGraphQuery('random edges', MODEST_COUNT);
    const huge = await runSavedNodeGraphQuery('random edges', HUGE_COUNT);

    expect(modest.edges).toBeGreaterThan(1);
    expect(huge.edges).toBeLessThanOrEqual(modest.edges * GROWTH_LIMIT);
  });
});
