import { act, render } from '@testing-library/react';
import { type ComponentType } from 'react';
import { Subject } from 'rxjs';
import { childLabels, openNode, rowAtPath, WIDE_NODE_SIZE, wideSampleArray } from 'test/jsonFormatterDom';

import { getDefaultTimeRange, LoadingState, type PanelData } from '@grafana/data';

const mockInspectorEvents = new Subject<{ response: unknown; requestId?: string }>();

jest.mock('app/core/services/backend_srv', () => ({
  backendSrv: {
    getInspectorStream: () => mockInspectorEvents,
  },
}));

let QueryInspector!: ComponentType<{ data: PanelData; onRefreshQuery: () => void }>;

beforeAll(async () => {
  Error.stackTraceLimit = 50;
  ({ QueryInspector } = await import('./QueryInspector'));
});

const panelData: PanelData = {
  state: LoadingState.Done,
  series: [],
  timeRange: getDefaultTimeRange(),
};

function queryResponseWithWideSamples() {
  return {
    data: {
      results: {
        A: {
          status: 200,
          frames: [
            {
              schema: {
                refId: 'A',
                fields: [
                  { name: 'time', type: 'time' },
                  { name: 'value', type: 'number' },
                ],
              },
              data: {
                values: [wideSampleArray()],
              },
            },
          ],
        },
      },
    },
    status: 200,
    statusText: 'OK',
    ok: true,
    headers: {},
    url: '/api/ds/query?ds_type=prometheus',
    redirected: false,
    type: 'basic',
    config: {
      url: '/api/ds/query?ds_type=prometheus',
      method: 'POST',
      data: {
        queries: [{ refId: 'A', expr: 'up' }],
        from: '1700000000000',
        to: '1700003600000',
      },
    },
  };
}

describe('QueryInspector', () => {
  it('renders every sample when a viewer opens a wide array in the query response', () => {
    render(<QueryInspector data={panelData} onRefreshQuery={() => undefined} />);

    act(() => {
      mockInspectorEvents.next({
        response: queryResponseWithWideSamples(),
        requestId: 'Q100',
      });
    });

    const wideRow = rowAtPath(document.body, [
      'response:',
      'results:',
      'A:',
      'frames:',
      '0:',
      'data:',
      'values:',
      '0:',
    ]);
    const children = openNode(wideRow);
    const labels = childLabels(children);

    expect(labels).toHaveLength(WIDE_NODE_SIZE);
    expect(labels[0]).toBe('0:');
    expect(labels[10]).toBe('10:');
    expect(labels[WIDE_NODE_SIZE - 1]).toBe(`${WIDE_NODE_SIZE - 1}:`);
  });
});
