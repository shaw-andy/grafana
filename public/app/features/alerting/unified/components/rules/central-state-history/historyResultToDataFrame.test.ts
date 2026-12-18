import { type DataFrameJSON } from '@grafana/data';

import {
  getHistoryResponse,
  time_0,
  time_plus_10,
  time_plus_15,
  time_plus_30,
  time_plus_5,
} from '../../../mocks/grafanaRulerApi';

import { historyResultToDataFrame } from './utils';

const validTransition = {
  previous: 'Normal',
  current: 'Alerting',
  labels: { alertname: 'cpu' },
};

// Same columnar shape GET /api/v1/rules/history returns to the central history chart.
function historyWithLines(lines: Array<{ at: number; line: Record<string, unknown> }>): DataFrameJSON {
  return {
    schema: { fields: [] },
    data: {
      values: [lines.map((entry) => entry.at), lines.map((entry) => entry.line)],
    },
  };
}

describe('historyResultToDataFrame', () => {
  it('should return correct result grouping by 10 seconds', async () => {
    const result = historyResultToDataFrame(getHistoryResponse([time_0, time_0, time_plus_30, time_plus_30]));
    expect(result[0].length).toBe(2);
    expect(result[0].fields[0].name).toBe('time');
    expect(result[0].fields[1].name).toBe('value');
    expect(result[0].fields[0].values).toStrictEqual([time_0, time_plus_30]);
    expect(result[0].fields[1].values).toStrictEqual([2, 2]);

    const result2 = historyResultToDataFrame(getHistoryResponse([time_0, time_plus_5, time_plus_30, time_plus_30]));
    expect(result2[0].length).toBe(2);
    expect(result2[0].fields[0].name).toBe('time');
    expect(result2[0].fields[1].name).toBe('value');
    expect(result2[0].fields[0].values).toStrictEqual([time_0, time_plus_30]);
    expect(result2[0].fields[1].values).toStrictEqual([2, 2]);

    const result3 = historyResultToDataFrame(getHistoryResponse([time_0, time_plus_15, time_plus_10, time_plus_30]));
    expect(result3[0].length).toBe(3);
    expect(result3[0].fields[0].name).toBe('time');
    expect(result3[0].fields[1].name).toBe('value');
    expect(result3[0].fields[0].values).toStrictEqual([time_0, time_plus_10, time_plus_30]);
    expect(result3[0].fields[1].values).toStrictEqual([1, 2, 1]);
  });

  it.each([
    { name: 'null', line: { previous: 'Pending', current: 'Alerting', labels: null } },
    { name: 'missing', line: { previous: 'Pending', current: 'Alerting' } },
  ])('still counts the legitimate transition when another line in the range has $name labels', ({ line }) => {
    const result = historyResultToDataFrame(
      historyWithLines([
        { at: time_0, line: validTransition },
        { at: time_plus_30, line },
      ]),
      { labels: 'alertname="cpu"' }
    );

    const time = result[0].fields[0].values as number[];
    const counts = result[0].fields[1].values as number[];
    expect(time).toContain(time_0);
    expect(counts[time.indexOf(time_0)]).toBe(1);
  });
});
