import { dateTime, type FieldSparkline, FieldType, type TimeRange } from '@grafana/data';

import { preparePlotFrame } from './utils';

const MAX_INSERTED_POINTS = 10_000;
const ORIGIN = 1_700_000_000_000;
const WIDE_GAP_MS = 200_000;

function timeRange(from: number, to: number): TimeRange {
  return {
    from: dateTime(from),
    to: dateTime(to),
    raw: { from: dateTime(from), to: dateTime(to) },
  };
}

describe('sparkline preparePlotFrame gap filling bounds', () => {
  it('caps points inserted from the first sample step across the visible range', () => {
    const sparkline: FieldSparkline = {
      x: {
        name: 'time',
        type: FieldType.time,
        config: { interval: 1 },
        values: [ORIGIN, ORIGIN + 1],
      },
      y: {
        name: 'value',
        type: FieldType.number,
        config: {},
        values: [1, 2],
      },
      timeRange: timeRange(ORIGIN, ORIGIN + WIDE_GAP_MS),
    };

    const frame = preparePlotFrame(sparkline);

    expect(frame.length).toBeGreaterThan(2);
    expect(frame.length).toBeLessThanOrEqual(2 + MAX_INSERTED_POINTS);
  });

  it('caps points inserted for a 1ms disconnect threshold across the visible range', () => {
    const sparkline: FieldSparkline = {
      x: {
        name: 'time',
        type: FieldType.time,
        config: {},
        values: [ORIGIN],
      },
      y: {
        name: 'value',
        type: FieldType.number,
        config: { custom: { insertNulls: 1 } },
        values: [1],
      },
      timeRange: timeRange(ORIGIN, ORIGIN + WIDE_GAP_MS),
    };

    const frame = preparePlotFrame(sparkline);

    expect(frame.length).toBeGreaterThan(1);
    expect(frame.length).toBeLessThanOrEqual(1 + MAX_INSERTED_POINTS);
  });
});
