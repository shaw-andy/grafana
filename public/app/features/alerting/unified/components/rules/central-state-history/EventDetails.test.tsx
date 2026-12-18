import { render, screen } from 'test/test-utils';

import { type DataFrameJSON, type TimeRange, dateTime } from '@grafana/data';
import { GrafanaAlertState } from 'app/types/unified-alerting-dto';

import { stateHistoryApi } from '../../../api/stateHistoryApi';

import { EventDetails } from './EventDetails';

const idleHistory = { currentData: undefined, isLoading: false, isError: false, error: undefined };

// Mock hooks and modules used by EventDetails internals to avoid network/stateful behavior
jest.mock('../../../hooks/useCombinedRule', () => ({
  useCombinedRule: () => ({ error: null, loading: false, result: { annotations: {} } }),
}));

jest.mock('../../../api/stateHistoryApi', () => ({
  stateHistoryApi: {
    useGetRuleHistoryQuery: jest.fn(() => ({
      currentData: undefined,
      isLoading: false,
      isError: false,
      error: undefined,
    })),
  },
}));

jest.mock('../state-history/LokiStateHistory', () => ({
  useFrameSubset: () => ({ frameSubset: [], frameTimeRange: undefined }),
}));

describe('EventDetails', () => {
  beforeEach(() => {
    jest.mocked(stateHistoryApi.useGetRuleHistoryQuery).mockReturnValue(idleHistory);
  });

  it.each([
    { state: GrafanaAlertState.Error, error: 'query failed' },
    { state: 'Alerting (Error)' as const, error: 'datasource timeout' },
  ])('renders error message row when error is present (state: $state)', ({ state, error }) => {
    const record = {
      timestamp: Date.now(),
      line: {
        previous: GrafanaAlertState.Normal,
        current: state,
        error,
        labels: { instance: 'i-123' },
        ruleUID: 'grafana/uid-1',
      },
    };

    const timeRange: TimeRange = {
      from: dateTime(0),
      to: dateTime(1),
      raw: { from: dateTime(0), to: dateTime(1) },
    };

    render(<EventDetails record={record} addFilter={jest.fn()} timeRange={timeRange} />);

    const errorRow = screen.getByTestId('state-history-error');
    expect(errorRow).toBeInTheDocument();
    expect(errorRow).toHaveTextContent('Error message:');
    expect(errorRow).toHaveTextContent(error);
  });

  it('still renders the opened transition when instance history contains a null labels line', () => {
    const poisonedHistory: DataFrameJSON = {
      schema: { fields: [] },
      data: {
        values: [
          [1_700_000_000_000, 1_700_000_001_000, 1_700_000_002_000],
          [
            {
              previous: 'Normal',
              current: 'Alerting',
              labels: { instance: 'i-123' },
            },
            {
              previous: 'Normal',
              current: 'Pending',
              labels: null,
            },
            {
              previous: 'Alerting',
              current: 'Normal',
            },
          ],
        ],
      },
    };
    jest.mocked(stateHistoryApi.useGetRuleHistoryQuery).mockReturnValue({
      ...idleHistory,
      currentData: poisonedHistory,
    });

    const record = {
      timestamp: Date.now(),
      line: {
        previous: GrafanaAlertState.Normal,
        current: GrafanaAlertState.Alerting,
        labels: { instance: 'i-123' },
        ruleUID: 'grafana/uid-1',
      },
    };
    const timeRange: TimeRange = {
      from: dateTime(0),
      to: dateTime(1),
      raw: { from: dateTime(0), to: dateTime(1) },
    };

    render(<EventDetails record={record} addFilter={jest.fn()} timeRange={timeRange} />);

    expect(screen.getByText('State transition')).toBeInTheDocument();
  });
});
