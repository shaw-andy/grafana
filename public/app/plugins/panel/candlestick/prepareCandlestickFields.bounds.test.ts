import { createTheme, dateTime, FieldType, toDataFrame, type TimeRange } from '@grafana/data';

import { prepareCandlestickFields } from './fields';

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

describe('prepareCandlestickFields gap filling bounds', () => {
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

    const prepared = prepareCandlestickFields([frame], {}, createTheme(), timeRange(ORIGIN, ORIGIN + WIDE_GAP_MS));

    expect(prepared?.frame.length).toBeGreaterThan(1);
    expect(prepared?.frame.length).toBeLessThanOrEqual(1 + MAX_INSERTED_POINTS);
  });
});
