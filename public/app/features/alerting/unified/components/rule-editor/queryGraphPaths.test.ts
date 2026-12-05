import { type DataSourceInstanceSettings, ThresholdsMode } from '@grafana/data';
import { DataSourceWithBackend, config } from '@grafana/runtime';
import { ExpressionDatasourceRef } from '@grafana/runtime/internal';
import { type DataQuery, GraphThresholdsStyleMode } from '@grafana/schema';
import { Graph } from 'app/core/utils/dag';
import { ExpressionQueryType } from 'app/features/expressions/types';
import { type AlertQuery } from 'app/types/unified-alerting-dto';

import { AlertingQueryRunner } from '../../state/AlertingQueryRunner';

import { _getDescendants, _getOriginsOfRefId, createDagFromQueries, getDescendants, getOriginOfRefId } from './dag';
import { getThresholdsForQueries } from './util';

const mockGetDataSourceInstance = jest.fn();
jest.mock('@grafana/runtime/unstable', () => ({
  ...jest.requireActual('@grafana/runtime/unstable'),
  getDataSourceInstance: (...args: unknown[]) => mockGetDataSourceInstance(...args),
}));

// Deep enough that enumerating every path is far larger than a linear scan of the nodes,
// and shallow enough that the unbounded walk still returns inside the test timeout.
const LATTICE_LAYERS = 14;
const THRESHOLD_VALUE = 5;
const CONDITION_REF = 'C';
const KEPT_QUERY_REF = 'Z';

type EdgeProperty = 'inputEdges' | 'outputEdges';

/**
 * A path-enumerating walk re-reads edges once per path. Construction, the memoize
 * fingerprint, and one expansion per node stay within a small multiple of the node count.
 */
function linearEdgeReadBudget(nodeCount: number): number {
  return nodeCount * 20;
}

function clearWalkCaches() {
  for (const walk of [getOriginOfRefId, getDescendants]) {
    const cache = (walk as { cache?: { clear?: () => void } }).cache;
    cache?.clear?.();
  }
}

function instrumentEdgeReads(graph: Graph, property: EdgeProperty): () => number {
  let reads = 0;
  for (const node of Object.values(graph.nodes)) {
    const edges = node[property];
    Object.defineProperty(node, property, {
      configurable: true,
      enumerable: true,
      get() {
        reads += 1;
        return edges;
      },
    });
  }
  return () => reads;
}

function withEdgeReads<T>(property: EdgeProperty, run: () => T): { result: T; reads: number } {
  const original = Graph.prototype.createNode;
  let reads = 0;
  Graph.prototype.createNode = function (name: string) {
    const node = original.call(this, name);
    const edges = node[property];
    Object.defineProperty(node, property, {
      configurable: true,
      enumerable: true,
      get() {
        reads += 1;
        return edges;
      },
    });
    return node;
  };

  try {
    return { result: run(), reads };
  } finally {
    Graph.prototype.createNode = original;
  }
}

async function withEdgeReadsAsync<T>(
  property: EdgeProperty,
  run: () => Promise<T>
): Promise<{ result: T; reads: number }> {
  const original = Graph.prototype.createNode;
  let reads = 0;
  Graph.prototype.createNode = function (name: string) {
    const node = original.call(this, name);
    const edges = node[property];
    Object.defineProperty(node, property, {
      configurable: true,
      enumerable: true,
      get() {
        reads += 1;
        return edges;
      },
    });
    return node;
  };

  try {
    const result = await run();
    return { result, reads };
  } finally {
    Graph.prototype.createNode = original;
  }
}

function dataQuery(refId: string, hide = false): AlertQuery {
  return {
    refId,
    queryType: '',
    datasourceUid: 'mysql-uid',
    relativeTimeRange: { from: 600, to: 0 },
    model: {
      refId,
      hide,
      datasource: { type: 'mysql', uid: 'mysql-uid' },
    },
  };
}

function mathQuery(refId: string, parents: string[]): AlertQuery {
  return {
    refId,
    queryType: '',
    datasourceUid: ExpressionDatasourceRef.uid,
    model: {
      refId,
      type: ExpressionQueryType.math,
      datasource: ExpressionDatasourceRef,
      expression: parents.map((parent) => `$${parent}`).join(' + '),
    },
  };
}

function thresholdQuery(topRefId: string): AlertQuery {
  return {
    refId: CONDITION_REF,
    queryType: '',
    datasourceUid: ExpressionDatasourceRef.uid,
    model: {
      refId: CONDITION_REF,
      type: ExpressionQueryType.threshold,
      datasource: ExpressionDatasourceRef,
      expression: topRefId,
      conditions: [
        {
          type: 'query',
          evaluator: { params: [THRESHOLD_VALUE], type: 'gt' },
        },
      ],
    },
  };
}

function classicConditionQuery(topRefId: string): AlertQuery {
  return {
    refId: CONDITION_REF,
    queryType: '',
    datasourceUid: ExpressionDatasourceRef.uid,
    model: {
      refId: CONDITION_REF,
      type: ExpressionQueryType.classic,
      datasource: ExpressionDatasourceRef,
      expression: '',
      conditions: [
        {
          type: 'query',
          evaluator: { params: [THRESHOLD_VALUE], type: 'gt' },
          operator: { type: 'and' },
          query: { params: [topRefId] },
          reducer: { params: [], type: 'last' },
        },
      ],
    },
  };
}

/**
 * One data query, then pairs of math expressions. Each expression references every
 * expression in the previous layer, which is the lattice a saved alert rule can store.
 */
function latticeQueries(
  layers: number,
  sources: string[] = ['A']
): {
  queries: AlertQuery[];
  sources: string[];
  topRefId: string;
  expressionRefIds: string[];
} {
  const queries = sources.map((refId) => dataQuery(refId));
  const expressionRefIds: string[] = [];
  let previous = [...sources];
  let topRefId = sources[0];

  for (let layer = 1; layer <= layers; layer++) {
    const left = `L${layer}a`;
    const right = `L${layer}b`;
    for (const refId of [left, right]) {
      queries.push(mathQuery(refId, previous));
      expressionRefIds.push(refId);
    }
    previous = [left, right];
    topRefId = left;
  }

  return { queries, sources, topRefId, expressionRefIds };
}

function expectSingleThreshold(thresholds: ReturnType<typeof getThresholdsForQueries>, refId: string) {
  expect(thresholds[refId]).toEqual({
    config: {
      mode: ThresholdsMode.Absolute,
      steps: [
        { value: Number.NEGATIVE_INFINITY, color: 'transparent' },
        { value: THRESHOLD_VALUE, color: config.theme2.colors.error.main },
      ],
    },
    mode: GraphThresholdsStyleMode.Line,
  });
}

function expectBoundedReads(reads: number, nodeCount: number) {
  expect(reads).toBeGreaterThan(0);
  expect(reads).toBeLessThanOrEqual(linearEdgeReadBudget(nodeCount));
}

beforeEach(() => {
  clearWalkCaches();
  mockGetDataSourceInstance.mockReset();
});

describe('alert query graph path walks', () => {
  it('returns each data query once when ancestor paths reconverge', () => {
    const { queries, sources, topRefId } = latticeQueries(LATTICE_LAYERS, ['A', 'B']);
    const graph = createDagFromQueries(queries);
    const readsOf = instrumentEdgeReads(graph, 'inputEdges');

    const origins = _getOriginsOfRefId(topRefId, graph);

    expect(origins).toHaveLength(sources.length);
    expect([...origins].sort()).toEqual([...sources].sort());
    expectBoundedReads(readsOf(), Object.keys(graph.nodes).length);

    clearWalkCaches();
    const memoizedGraph = createDagFromQueries(queries);
    const memoizedReads = instrumentEdgeReads(memoizedGraph, 'inputEdges');
    const memoized = getOriginOfRefId(topRefId, memoizedGraph);
    expect(memoized).toHaveLength(sources.length);
    expect([...memoized].sort()).toEqual([...sources].sort());
    expectBoundedReads(memoizedReads(), Object.keys(memoizedGraph.nodes).length);
  });

  it('returns each dependent node once when descendant paths reconverge', () => {
    const { queries, expressionRefIds } = latticeQueries(LATTICE_LAYERS);
    const graph = createDagFromQueries(queries);
    const readsOf = instrumentEdgeReads(graph, 'outputEdges');

    const descendants = _getDescendants('A', graph);

    expect(descendants).toHaveLength(expressionRefIds.length);
    expect([...descendants].sort()).toEqual([...expressionRefIds].sort());
    expectBoundedReads(readsOf(), Object.keys(graph.nodes).length);

    clearWalkCaches();
    const memoizedGraph = createDagFromQueries(queries);
    const memoizedReads = instrumentEdgeReads(memoizedGraph, 'outputEdges');
    const memoized = getDescendants('A', memoizedGraph);
    expect(memoized).toHaveLength(expressionRefIds.length);
    expect([...memoized].sort()).toEqual([...expressionRefIds].sort());
    expectBoundedReads(memoizedReads(), Object.keys(memoizedGraph.nodes).length);
  });

  it('builds one threshold marker per data query when the rule condition is a threshold on the lattice', () => {
    const { queries, sources, topRefId } = latticeQueries(LATTICE_LAYERS);
    const ruleQueries = [...queries, thresholdQuery(topRefId)];

    const { result, reads } = withEdgeReads('inputEdges', () => getThresholdsForQueries(ruleQueries, CONDITION_REF));

    expect(Object.keys(result).sort()).toEqual([...sources].sort());
    for (const source of sources) {
      expectSingleThreshold(result, source);
    }
    expectBoundedReads(reads, ruleQueries.length);
  });

  it('builds one threshold marker per data query when the rule condition is a classic condition on the lattice', () => {
    const { queries, sources, topRefId } = latticeQueries(LATTICE_LAYERS);
    const ruleQueries = [...queries, classicConditionQuery(topRefId)];

    const { result, reads } = withEdgeReads('inputEdges', () => getThresholdsForQueries(ruleQueries, CONDITION_REF));

    expect(Object.keys(result).sort()).toEqual([...sources].sort());
    for (const source of sources) {
      expectSingleThreshold(result, source);
    }
    expectBoundedReads(reads, ruleQueries.length);
  });

  it('drops a hidden data query and its dependents without walking every path', async () => {
    const ds = new DataSourceWithBackend({} as unknown as DataSourceInstanceSettings);
    // SqlDatasource.filterQuery drops hidden queries, and the preview then walks dependents.
    ds.filterQuery = (query: DataQuery) => !query.hide;
    mockGetDataSourceInstance.mockResolvedValue(ds);

    const { queries, topRefId } = latticeQueries(LATTICE_LAYERS);
    const hiddenSource = dataQuery('A', true);
    const kept = dataQuery(KEPT_QUERY_REF);
    const ruleQueries = [hiddenSource, ...queries.slice(1), thresholdQuery(topRefId), kept];

    const runner = new AlertingQueryRunner();
    const { result, reads } = await withEdgeReadsAsync('outputEdges', () => runner.prepareQueries(ruleQueries));

    expect(result).toEqual([kept]);
    expectBoundedReads(reads, ruleQueries.length);
  });
});
