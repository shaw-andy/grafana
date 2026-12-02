import { createTheme, dateTime, FieldType, toDataFrame, type TimeRange } from '@grafana/data';

import { prepareTimelineFields } from './utils';

const MAX_INSERTED_POINTS = 10_000;
const ORIGIN = 1_700_000_000_000;
const WIDE_GAP_MS = 200_000;
const theme = createTheme();

function timeRange(from: number, to: number): TimeRange {
  return {
    from: dateTime(from),
    to: dateTime(to),
    raw: { from: dateTime(from), to: dateTime(to) },
  };
}

describe('prepareTimelineFields gap filling bounds', () => {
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

    const { frames } = prepareTimelineFields([frame], false, timeRange(ORIGIN, ORIGIN + WIDE_GAP_MS), theme);

    expect(frames?.[0].length).toBeGreaterThan(1);
    expect(frames?.[0].length).toBeLessThanOrEqual(1 + MAX_INSERTED_POINTS);
  });
});
