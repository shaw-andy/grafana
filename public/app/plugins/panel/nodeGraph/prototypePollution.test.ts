import {
  type CoreApp,
  type DataFrame,
  type DataQuery,
  type DataQueryRequest,
  dateTime,
  FieldType,
  toDataFrame,
} from '@grafana/data';
import { queryIsEmpty } from 'app/core/utils/query';
import { getMockDataSource, type TestQuery } from 'app/features/query/state/mocks/mockDataSource';
import { callQueryMethodWithMigration } from 'app/features/query/state/runRequest';

import { getGraphFrame, processNodes } from './utils';

// JSON shape that TestDataDataSource.rawFrameQuery hands to toDataFrame.
const EDGES_ONLY_RAW = JSON.stringify([
  {
    name: 'edges',
    fields: [
      { name: 'id', type: FieldType.string, values: ['api--db', 'api--__proto__'] },
      { name: 'source', type: FieldType.string, values: ['api', 'api'] },
      { name: 'target', type: FieldType.string, values: ['db', '__proto__'] },
      { name: 'mainstat', type: FieldType.number, values: [1, 5] },
      { name: 'secondarystat', type: FieldType.number, values: [2, 7] },
    ],
  },
]);

const NODES_AND_EDGES_RAW = JSON.stringify([
  {
    name: 'nodes',
    fields: [{ name: 'id', type: FieldType.string, values: ['api'] }],
  },
  {
    name: 'edges',
    fields: [
      { name: 'id', type: FieldType.string, values: ['api--__proto__'] },
      { name: 'source', type: FieldType.string, values: ['api'] },
      { name: 'target', type: FieldType.string, values: ['__proto__'] },
      { name: 'mainstat', type: FieldType.number, values: [5] },
      { name: 'secondarystat', type: FieldType.number, values: [7] },
    ],
  },
]);

// id is required by processEdges, which runs after the edges-only writes.
const EDGES_MISSING_ID_RAW = JSON.stringify([
  {
    name: 'edges',
    fields: [
      { name: 'source', type: FieldType.string, values: ['api'] },
      { name: 'target', type: FieldType.string, values: ['__proto__'] },
      { name: 'mainstat', type: FieldType.number, values: [5] },
      { name: 'secondarystat', type: FieldType.number, values: [7] },
    ],
  },
]);

const PROTO_KEYS = ['incoming', 'mainStatNumeric', 'secondaryStatNumeric'] as const;

function framesFromRawQuery(rawFrameContent: string): DataFrame[] {
  return JSON.parse(rawFrameContent).map((frame: unknown) => toDataFrame(frame));
}

// NodeGraph categorizes frames and then calls processNodes. A later error must not leave the write behind.
function draw(rawFrameContent: string) {
  const { nodes, edges } = getGraphFrame(framesFromRawQuery(rawFrameContent));
  try {
    return processNodes(nodes[0], edges[0]);
  } catch {
    return undefined;
  }
}

function sessionAfterDraw() {
  const ownPrototypeKeys = PROTO_KEYS.filter((key) => Object.prototype.hasOwnProperty(key));
  const enumerablePrototypeKeys = PROTO_KEYS.filter((key) => Object.prototype.propertyIsEnumerable(key));

  const query: DataQuery = { refId: 'A' };
  const seen: string[] = [];
  for (const key in query) {
    seen.push(key);
  }

  const datasource = getMockDataSource();
  datasource.getDefaultQuery = (_app: CoreApp) => ({ q: 'sum(up)' });
  const querySpy = jest.spyOn(datasource, 'query').mockResolvedValue({ data: [] });
  const request: DataQueryRequest<TestQuery> = {
    range: {
      from: dateTime(),
      to: dateTime(),
      raw: { from: 'now-1h', to: 'now' },
    },
    targets: [{ refId: 'A' }],
    requestId: 'proto',
    interval: '',
    intervalMs: 0,
    scopedVars: {},
    timezone: 'utc',
    app: '',
    startTime: 0,
  };
  callQueryMethodWithMigration(datasource, request);
  const sent = querySpy.mock.calls[0]?.[0]?.targets;

  return {
    ownPrototypeKeys,
    enumerablePrototypeKeys,
    forInKeys: seen,
    queryIsEmpty: queryIsEmpty(query),
    sentTargets: sent,
  };
}

function expectSessionUnchanged() {
  expect(sessionAfterDraw()).toEqual({
    ownPrototypeKeys: [],
    enumerablePrototypeKeys: [],
    forInKeys: ['refId'],
    queryIsEmpty: true,
    sentTargets: [{ refId: 'A', q: 'sum(up)' }],
  });
}

describe('node graph edge targets', () => {
  afterEach(() => {
    for (const key of PROTO_KEYS) {
      delete (Object.prototype as unknown as Record<string, unknown>)[key];
    }
  });

  it('does not publish an edges-only __proto__ target onto Object.prototype', () => {
    const drawn = draw(EDGES_ONLY_RAW);

    expectSessionUnchanged();

    const db = drawn?.nodes.find((node) => node.id === 'db');
    expect(db?.incoming).toBe(1);
    expect(db?.mainStat?.values[db.dataFrameRowIndex]).toBe(1);
    expect(db?.secondaryStat?.values[db.dataFrameRowIndex]).toBe(2);
  });

  it('does not publish a missing node-frame target of __proto__ onto Object.prototype', () => {
    const drawn = draw(NODES_AND_EDGES_RAW);

    expectSessionUnchanged();

    const api = drawn?.nodes.find((node) => node.id === 'api');
    expect(api?.incoming).toBe(0);
  });

  it('does not publish __proto__ when the edges frame later fails the id check', () => {
    const drawn = draw(EDGES_MISSING_ID_RAW);

    expect(drawn).toBeUndefined();
    expectSessionUnchanged();
  });
});
