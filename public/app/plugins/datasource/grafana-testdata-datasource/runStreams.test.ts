// These tests fail while a saved band count allocates one Min/Max pair per band.
// They pass once the signal stream and the bands editor cap that count at 10.

// nodeGraphUtils pulls in d3-random, which this package's Jest config does not transform.
// The signal stream never calls it.
jest.mock('./nodeGraphUtils', () => ({
  generateRandomEdges: () => [],
  generateRandomNodes: () => [],
  generateShowcaseData: () => [],
  savedNodesResponse: { nodes: [], edges: [] },
}));

import { type DataFrame, type DataQueryRequest, type DataSourceInstanceSettings } from '@grafana/data';
import { type TemplateSrv } from '@grafana/runtime';

import { type TestDataDataQuery, TestDataQueryType } from './dataquery';
import { TestDataDataSource } from './datasource';
import { runStream } from './runStreams';

interface AllocationCounts {
  bandFields: number;
  bandValueColumns: number;
  randomCalls: number;
}

/**
 * Counts work the signal loops do before a frame is emitted.
 * bandFields: schema objects named Min/Max pushed while building the frame.
 * bandValueColumns: one-element numeric columns pushed while filling rows.
 * A fix that builds every requested band and then trims the frame still counts here.
 */
function withAllocationCounts(run: () => void): AllocationCounts {
  let bandFields = 0;
  let bandValueColumns = 0;
  let randomCalls = 0;
  const originalPush = Array.prototype.push;
  const originalRandom = Math.random;

  Array.prototype.push = function (this: unknown[], ...items: unknown[]) {
    for (const item of items) {
      if (isBandField(item)) {
        bandFields += 1;
      }
      if (Array.isArray(item) && item.length === 1 && typeof item[0] === 'number') {
        bandValueColumns += 1;
      }
    }
    return originalPush.apply(this, items);
  } as typeof Array.prototype.push;

  Math.random = () => {
    randomCalls += 1;
    return originalRandom();
  };

  try {
    run();
  } finally {
    Array.prototype.push = originalPush;
    Math.random = originalRandom;
  }

  return { bandFields, bandValueColumns, randomCalls };
}

function isBandField(item: unknown): boolean {
  if (!item || typeof item !== 'object' || Array.isArray(item)) {
    return false;
  }
  const name = (item as { name?: unknown }).name;
  return (
    name === 'Min' ||
    name === 'Max' ||
    (typeof name === 'string' && (name.startsWith('Min ') || name.startsWith('Max ')))
  );
}

function signalTarget(bands: number): TestDataDataQuery {
  return {
    refId: 'A',
    scenarioId: TestDataQueryType.StreamingClient,
    stream: {
      type: 'signal',
      speed: 250,
      spread: 3.5,
      noise: 2.2,
      bands,
    },
  };
}

function collectFrame(subscribe: (onFrame: (frame: DataFrame) => void) => { unsubscribe: () => void }): {
  frame: DataFrame;
  allocations: AllocationCounts;
} {
  let frame: DataFrame | undefined;
  const allocations = withAllocationCounts(() => {
    jest.useFakeTimers();
    try {
      const subscription = subscribe((next) => {
        frame = next;
      });
      jest.advanceTimersByTime(5);
      subscription.unsubscribe();
    } finally {
      jest.clearAllTimers();
      jest.useRealTimers();
    }
  });

  if (!frame) {
    throw new Error('signal stream did not emit a frame');
  }
  return { frame, allocations };
}

function runSignal(target: TestDataDataQuery, maxDataPoints: number) {
  return collectFrame((onFrame) => {
    const observable = runStream(target, {
      maxDataPoints,
      panelId: 7,
      targets: [],
    } as unknown as DataQueryRequest<TestDataDataQuery>);
    return observable.subscribe((response) => {
      onFrame(response.data[0]);
    });
  });
}

describe('signal stream band cap', () => {
  const maxDataPoints = 4;

  it('keeps two saved bands as time, value, and two Min/Max pairs', () => {
    const { frame, allocations } = runSignal(signalTarget(2), maxDataPoints);

    expect(frame.fields.map((field) => field.name)).toEqual(['time', 'value', 'Min 1', 'Max 1', 'Min 2', 'Max 2']);
    expect(frame.length).toBe(4);
    expect(frame.fields[0].values.length).toBe(4);
    // 4 buffered rows plus the first tick. Each row draws one step and two samples per band.
    expect(allocations).toEqual({ bandFields: 4, bandValueColumns: 20, randomCalls: 26 });
  });

  it('keeps a single saved band named Min and Max', () => {
    const { frame, allocations } = runSignal(signalTarget(1), maxDataPoints);

    expect(frame.fields.map((field) => field.name)).toEqual(['time', 'value', 'Min', 'Max']);
    expect(frame.length).toBe(4);
    expect(allocations).toEqual({ bandFields: 2, bandValueColumns: 10, randomCalls: 16 });
  });

  it('caps eleven saved bands at ten Min/Max pairs before filling rows', () => {
    const { frame, allocations } = runSignal(signalTarget(11), maxDataPoints);

    expect(frame.fields).toHaveLength(22);
    expect(frame.fields[0].name).toBe('time');
    expect(frame.fields[1].name).toBe('value');
    expect(frame.fields[2].name).toBe('Min 1');
    expect(frame.fields[3].name).toBe('Max 1');
    expect(frame.fields[20].name).toBe('Min 10');
    expect(frame.fields[21].name).toBe('Max 10');
    expect(frame.length).toBe(4);
    for (const field of frame.fields) {
      expect(field.values.length).toBe(4);
    }
    // 10 bands, not 11: 20 schema fields, 100 value columns, 106 random samples.
    expect(allocations).toEqual({ bandFields: 20, bandValueColumns: 100, randomCalls: 106 });
  });

  it('caps a very large saved band count at ten Min/Max pairs', () => {
    const { frame, allocations } = runSignal(signalTarget(100), maxDataPoints);

    expect(frame.fields).toHaveLength(22);
    expect(frame.fields[21].name).toBe('Max 10');
    expect(frame.length).toBe(4);
    expect(allocations).toEqual({ bandFields: 20, bandValueColumns: 100, randomCalls: 106 });
  });

  it('caps a signal stream when the saved query omits the stream type', () => {
    const target = signalTarget(50);
    delete target.stream?.type;

    const { frame, allocations } = runSignal(target, maxDataPoints);

    expect(frame.fields).toHaveLength(22);
    expect(frame.fields[21].name).toBe('Max 10');
    expect(allocations).toEqual({ bandFields: 20, bandValueColumns: 100, randomCalls: 106 });
  });
});

describe('TestDataDataSource streaming client query', () => {
  it('runs a saved streaming client signal query through the same band cap', () => {
    const saved = JSON.parse(
      JSON.stringify({
        refId: 'A',
        scenarioId: 'streaming_client',
        stream: { type: 'signal', speed: 250, spread: 3.5, noise: 2.2, bands: 80 },
      })
    ) as TestDataDataQuery;
    const settings = {
      id: 1,
      uid: 'testdata',
      type: 'grafana-testdata-datasource',
      name: 'TestData',
      jsonData: {},
      meta: { id: 'grafana-testdata-datasource' },
    } as DataSourceInstanceSettings;
    // resolveTemplateVariables interpolates string fields only. This query has no
    // variables, and TemplateSrv.replace returns such strings unchanged.
    const templateSrv = {
      replace: (target?: string) => target ?? '',
    } as TemplateSrv;
    const ds = new TestDataDataSource(settings, templateSrv);

    const { frame, allocations } = collectFrame((onFrame) => {
      const observable = ds.query({
        maxDataPoints: 4,
        panelId: 7,
        scopedVars: {},
        targets: [saved],
      } as unknown as DataQueryRequest<TestDataDataQuery>);
      return observable.subscribe((response) => {
        onFrame(response.data[0]);
      });
    });

    expect(frame.fields).toHaveLength(22);
    expect(frame.fields[21].name).toBe('Max 10');
    expect(frame.length).toBe(4);
    expect(allocations).toEqual({ bandFields: 20, bandValueColumns: 100, randomCalls: 106 });
  });
});
