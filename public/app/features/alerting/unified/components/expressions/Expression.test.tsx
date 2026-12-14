import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { times } from 'lodash';

import { FieldType, type DataFrame, toDataFrame } from '@grafana/data';

import { ExpressionResult, getGroupedByStateAndSeriesCount } from './Expression';

describe('TestResult', () => {
  it('should be able to render', () => {
    expect(() => {
      render(<ExpressionResult series={[]} />);
    }).not.toThrow();
  });

  it('should show labels and values', () => {
    const series: DataFrame[] = [
      toDataFrame({ fields: [{ name: 'temp', values: [0.1234], labels: { label1: 'value1', label2: 'value2' } }] }),
      toDataFrame({ fields: [{ name: 'temp', values: [0.5678], labels: { label1: 'value3', label2: 'value4' } }] }),
    ];
    render(<ExpressionResult series={series} />);

    expect(screen.getByTitle('{label1=value1, label2=value2}')).toBeInTheDocument();
    expect(screen.getByText('0.1234')).toBeInTheDocument();

    expect(screen.getByTitle('{label1=value3, label2=value4}')).toBeInTheDocument();
    expect(screen.getByText('0.5678')).toBeInTheDocument();
  });

  it('should not paginate with less than PAGE_SIZE', () => {
    const series: DataFrame[] = [
      toDataFrame({
        fields: [
          {
            name: 'temp',
            values: [23, 11, 10],
          },
        ],
      }),
    ];

    render(<ExpressionResult series={series} />);
    expect(screen.queryByTestId('paginate-expression')).not.toBeInTheDocument();
  });

  it('should paginate with greater than PAGE_SIZE', async () => {
    const series: DataFrame[] = makeSeries(50);

    render(<ExpressionResult series={series} />);
    expect(screen.getByTestId('paginate-expression')).toBeInTheDocument();
    expect(screen.getByText(`1 - 20 of ${50}`)).toBeInTheDocument();

    // click previous page
    await userEvent.click(screen.getByLabelText('previous-page'));
    expect(screen.getByText(`1 - 20 of ${50}`)).toBeInTheDocument();

    // keep clicking next page, should clamp
    await userEvent.click(screen.getByLabelText('next-page'));
    expect(screen.getByText(`21 - 40 of ${50}`)).toBeInTheDocument();
    await userEvent.click(screen.getByLabelText('next-page'));
    expect(screen.getByText(`41 - 50 of ${50}`)).toBeInTheDocument();
    // click one more time, should still be on the last page
    await userEvent.click(screen.getByLabelText('next-page'));
    expect(screen.getByText(`41 - 50 of ${50}`)).toBeInTheDocument();
  });
});

/**
 * A math or resample expression result is a time+value frame. The rule viewer and the
 * rule editor both render that frame through ExpressionResult.
 */
function timeSeries(points: number): DataFrame {
  const start = 1_700_000_000_000;
  const time: number[] = [];
  const value: number[] = [];
  for (let i = 0; i < points; i++) {
    time.push(start + i * 1000);
    value.push(i);
  }
  return toDataFrame({
    refId: 'B',
    fields: [
      { name: 'Time', type: FieldType.time, values: time },
      { name: 'B', type: FieldType.number, values: value },
    ],
  });
}

/**
 * Counts host rows created while the preview renders, including rows that exist only as
 * the hover-card body and are not in the document yet.
 */
function rowsAllocatedForSeries(points: number): number {
  const view = render(<ExpressionResult series={[timeSeries(points)]} />);
  const label = screen.getByText('Time series data');
  const rows = previewRows(label);
  view.unmount();
  return rows;
}

/**
 * Rows owned by the "Time series data" preview, including the hover-card body that is
 * built while the label is all the viewer can see.
 */
function previewRows(label: HTMLElement): number {
  let rows = document.querySelectorAll('tbody tr').length;
  let fiber = reactFiber(label) as { return?: unknown; memoizedProps?: { content?: unknown } } | undefined;
  const seen = new Set<unknown>();
  while (fiber && typeof fiber === 'object' && !seen.has(fiber)) {
    seen.add(fiber);
    const content = fiber.memoizedProps?.content;
    if (content) {
      rows = Math.max(rows, countTr(content));
    }
    fiber = fiber.return as typeof fiber;
  }
  return rows;
}

function reactFiber(node: Node): unknown {
  const record = node as unknown as Record<string, unknown>;
  const fiberKey = Object.keys(record).find((name) => name.startsWith('__reactFiber$'));
  return fiberKey ? record[fiberKey] : undefined;
}

function countTr(node: unknown): number {
  let count = 0;
  const seen = new Set<unknown>();
  const stack = [node];
  while (stack.length > 0) {
    const current = stack.pop();
    if (current == null || typeof current !== 'object' || seen.has(current)) {
      continue;
    }
    seen.add(current);
    if (Array.isArray(current)) {
      stack.push(...current);
      continue;
    }
    const record = current as { type?: unknown; props?: { children?: unknown } };
    if (record.type === 'tr') {
      count += 1;
    }
    if (record.props && typeof record.props === 'object') {
      stack.push(record.props.children);
    }
  }
  return count;
}

function makeSeries(n: number) {
  return times(n, () =>
    toDataFrame({
      fields: [
        {
          name: 'temp',
          values: [0.1234],
          labels: {
            label1: 'value1',
            label2: 'value2',
          },
        },
      ],
    })
  );
}

describe('time series expression preview', () => {
  it('does not allocate one table row per point', () => {
    const smaller = 2_000;
    const larger = 8_000;
    const smallRows = rowsAllocatedForSeries(smaller);
    const largeRows = rowsAllocatedForSeries(larger);

    // A sample or a virtualized window stays flat as the series grows. Building a row
    // for every timestamp tracks the series length and is what hangs the viewer tab.
    expect(largeRows).toBeLessThan(larger);
    expect(largeRows - smallRows).toBeLessThan((larger - smaller) / 2);
  });
});

describe('getGroupedByStateAndSeriesCount', () => {
  it('should group series by state correctly and count the number of series', () => {
    const series: DataFrame[] = [
      toDataFrame({ fields: [{ name: 'value', values: [1] }] }),
      toDataFrame({ fields: [{ name: 'value', values: [undefined] }] }),
      toDataFrame({ fields: [{ name: 'value', values: [0] }] }),
      toDataFrame({ fields: [{ name: 'value', values: [2] }] }),
      toDataFrame({ fields: [{ name: 'value', values: [undefined] }] }),
    ];

    const { groupedByState, seriesCount } = getGroupedByStateAndSeriesCount(series);

    expect(groupedByState.firing).toEqual([series[0], series[3]]);
    expect(groupedByState.inactive).toEqual([series[2]]);
    expect(seriesCount).toEqual(3);
  });

  it('should return empty group state and zero series count when input array is empty', () => {
    const series: DataFrame[] = [];

    const { groupedByState, seriesCount } = getGroupedByStateAndSeriesCount(series);

    expect(groupedByState).toEqual({
      firing: [],
      inactive: [],
    });
    expect(seriesCount).toEqual(0);
  });

  it('should return zero series count and empty group state when all series have undefined values', () => {
    const series = [
      toDataFrame({ fields: [{ name: 'value', values: [undefined] }] }),
      toDataFrame({ fields: [{ name: 'value', values: [undefined] }] }),
    ];

    const { groupedByState, seriesCount } = getGroupedByStateAndSeriesCount(series);

    expect(groupedByState.firing).toEqual([]);
    expect(groupedByState.inactive).toEqual([]);
    expect(seriesCount).toEqual(0);
  });

  it('should group all series by inactive state when all series have zero values', () => {
    const series = [
      toDataFrame({ fields: [{ name: 'value', values: [0] }] }),
      toDataFrame({ fields: [{ name: 'value', values: [0] }] }),
      toDataFrame({ fields: [{ name: 'value', values: [0] }] }),
    ];

    const { groupedByState, seriesCount } = getGroupedByStateAndSeriesCount(series);

    expect(groupedByState.firing).toEqual([]);
    expect(groupedByState.inactive).toEqual(series);
    expect(seriesCount).toEqual(series.length);
  });

  it('should group all series by Firing state when all series have non-zero values', () => {
    const series = [
      toDataFrame({ fields: [{ name: 'value', values: [1] }] }),
      toDataFrame({ fields: [{ name: 'value', values: [2] }] }),
      toDataFrame({ fields: [{ name: 'value', values: [3] }] }),
    ];

    const { groupedByState, seriesCount } = getGroupedByStateAndSeriesCount(series);

    expect(groupedByState.firing).toEqual(series);
    expect(groupedByState.inactive).toEqual([]);
    expect(seriesCount).toEqual(series.length);
  });
});
