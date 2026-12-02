import { dateTime, FieldType, toDataFrame, type TimeRange } from '@grafana/data';

import { preparePlotFrame } from './utils';

const MAX_INSERTED_POINTS = 10_000;
const ORIGIN = 1_700_000_000_000;
const WIDE_GAP_MS = 200_000;

const matchers = {
  x: (field: { type: FieldType }) => field.type === FieldType.time || field.type === FieldType.number,
  y: (field: { name: string }) => field.name === 'value',
};

function timeRange(from: number, to: number): TimeRange {
  return {
    from: dateTime(from),
    to: dateTime(to),
    raw: { from: dateTime(from), to: dateTime(to) },
  };
}

describe('preparePlotFrame gap filling bounds', () => {
  it('caps nulls inserted for a 1ms disconnect threshold across the visible range', () => {
    const frame = toDataFrame({
      fields: [
        { name: 'time', type: FieldType.time, values: [ORIGIN], config: {} },
        {
          name: 'value',
          type: FieldType.number,
          values: [1],
          config: { custom: { insertNulls: 1 } },
        },
      ],
    });

    const aligned = preparePlotFrame([frame], matchers, timeRange(ORIGIN, ORIGIN + WIDE_GAP_MS));

    expect(aligned?.length).toBeGreaterThan(1);
    expect(aligned?.length).toBeLessThanOrEqual(1 + MAX_INSERTED_POINTS);
  });

  it('caps nulls inserted between numeric x values when no time range is passed', () => {
    const frame = toDataFrame({
      fields: [
        { name: 'x', type: FieldType.number, values: [0, WIDE_GAP_MS], config: {} },
        {
          name: 'value',
          type: FieldType.number,
          values: [1, 2],
          config: { custom: { insertNulls: 1 } },
        },
      ],
    });

    const aligned = preparePlotFrame([frame], {
      x: (field) => field.name === 'x',
      y: (field) => field.name === 'value',
    });

    expect(aligned?.length).toBeGreaterThan(2);
    expect(aligned?.length).toBeLessThanOrEqual(2 + MAX_INSERTED_POINTS);
  });
});
