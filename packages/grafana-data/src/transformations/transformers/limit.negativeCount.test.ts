import { lastValueFrom } from 'rxjs';

import { toDataFrame } from '../../dataframe/processDataFrame';
import { type DataFrame, FieldType } from '../../types/dataFrame';
import { type DataTransformerConfig } from '../../types/transformations';
import { mockTransformationsRegistry } from '../../utils/tests/mockTransformationsRegistry';
import { ReducerID } from '../fieldReducer';
import { transformDataFrame } from '../transformDataFrame';

import { CalculateFieldMode, calculateFieldTransformer } from './calculateField';
import { GroupByOperationID, groupByTransformer } from './groupBy';
import { DataTransformerID } from './ids';
import { limitTransformer } from './limit';
import { seriesToRowsTransformer } from './seriesToRows';

const KEPT_ROWS = 3;
const TIMES = [1000, 2000, 3000];
const HOSTS = ['a', 'b', 'c'];
const VALUES = [10, 20, 30];
// Large enough that a frame length equal to the absolute count is the bug, and small enough
// that the following transformers finish if they walk that length.
const WALK_COUNT = 5000;

function smallFrame(): DataFrame {
  return toDataFrame({
    name: 'A',
    refId: 'A',
    fields: [
      { name: 'time', type: FieldType.time, values: [...TIMES] },
      { name: 'host', type: FieldType.string, values: [...HOSTS] },
      { name: 'value', type: FieldType.number, values: [...VALUES] },
    ],
  });
}

function limitConfig(limitField: number | string): DataTransformerConfig {
  return {
    id: DataTransformerID.limit,
    options: { limitField },
  };
}

function valueField(frame: DataFrame) {
  const field = frame.fields.find((f) => f.name === 'value');
  if (!field) {
    throw new Error('value field missing');
  }
  return field;
}

function assertFrameMatchesKeptValues(frame: DataFrame, keptValues: number[]) {
  const values = Array.from(valueField(frame).values);
  expect(values).toEqual(keptValues);
  expect(Number.isFinite(frame.length)).toBe(true);
  expect(frame.length).toBe(values.length);
  for (const field of frame.fields) {
    expect(Array.from(field.values).length).toBe(values.length);
  }
}

describe('negative limit counts', () => {
  beforeAll(() => {
    mockTransformationsRegistry([
      limitTransformer,
      calculateFieldTransformer,
      groupByTransformer,
      seriesToRowsTransformer,
    ]);
  });

  it('keeps the trailing rows when the negative count is within the series', async () => {
    const [frame] = await lastValueFrom(transformDataFrame([limitConfig(-2)], [smallFrame()]));
    assertFrameMatchesKeptValues(frame, [20, 30]);
  });

  it('does not publish a frame longer than the rows a negative limit actually keeps', async () => {
    const [asNumber] = await lastValueFrom(transformDataFrame([limitConfig(-1_000_000_000)], [smallFrame()]));
    assertFrameMatchesKeptValues(asNumber, VALUES);

    const [asString] = await lastValueFrom(transformDataFrame([limitConfig(String(-WALK_COUNT))], [smallFrame()]));
    assertFrameMatchesKeptValues(asString, VALUES);
  });

  it('ignores a limit that is not a finite count', async () => {
    for (const limitField of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 'not-a-count'] as const) {
      const [frame] = await lastValueFrom(transformDataFrame([limitConfig(limitField)], [smallFrame()]));
      assertFrameMatchesKeptValues(frame, VALUES);
    }
  });

  it('does not let a following cumulative calculation walk the absolute count', async () => {
    const frames = await lastValueFrom(
      transformDataFrame(
        [
          limitConfig(-WALK_COUNT),
          {
            id: DataTransformerID.calculateField,
            options: {
              mode: CalculateFieldMode.CumulativeFunctions,
              cumulative: { reducer: ReducerID.sum, field: 'value' },
            },
          },
        ],
        [smallFrame()]
      )
    );

    expect(frames).toHaveLength(1);
    assertFrameMatchesKeptValues(frames[0], VALUES);
    const calculated = frames[0].fields[frames[0].fields.length - 1];
    expect(Array.from(calculated.values)).toEqual([10, 30, 60]);
  });

  it('does not let a following group by allocate one entry per absolute count', async () => {
    const frames = await lastValueFrom(
      transformDataFrame(
        [
          limitConfig(-WALK_COUNT),
          {
            id: DataTransformerID.groupBy,
            options: {
              fields: {
                host: { operation: GroupByOperationID.groupBy, aggregations: [] },
                value: { operation: GroupByOperationID.aggregate, aggregations: [ReducerID.countAll] },
              },
            },
          },
        ],
        [smallFrame()]
      )
    );

    expect(frames).toHaveLength(1);
    const counts = frames[0].fields.find((field) => field.name.includes(ReducerID.countAll));
    expect(counts).toBeDefined();
    const countValues = Array.from(counts!.values).map((value) => Number(value));
    expect(countValues.length).toBeGreaterThan(0);
    expect(Math.max(...countValues)).toBeLessThanOrEqual(KEPT_ROWS);
    expect(countValues.reduce((sum, value) => sum + value, 0)).toBe(KEPT_ROWS);
  });

  it('does not let a following series to rows emit one row per absolute count', async () => {
    const frames = await lastValueFrom(
      transformDataFrame(
        [limitConfig(-WALK_COUNT), { id: DataTransformerID.seriesToRows, options: {} }],
        [smallFrame()]
      )
    );

    expect(frames).toHaveLength(1);
    expect(frames[0].length).toBe(KEPT_ROWS);
    for (const field of frames[0].fields) {
      expect(Array.from(field.values)).toHaveLength(KEPT_ROWS);
    }
  });
});
