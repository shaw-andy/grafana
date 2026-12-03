import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { createRef } from 'react';
import { Provider } from 'react-redux';

import { MutableDataFrame, type TraceKeyValuePair } from '@grafana/data';
import { mockTimeRange } from '@grafana/plugin-ui/test';
import { setPluginComponentsHook, setPluginLinksHook, useAppPluginInstalled } from '@grafana/runtime';
import { ErrorBoundaryAlert } from '@grafana/ui';

import { configureStore } from '../../../store/configureStore';

import { TraceView } from './TraceView';
import { transformDataFrames } from './utils/transform';

jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  useAppPluginInstalled: jest.fn(),
  reportInteraction: jest.fn(),
}));

jest.mock('./components/TracePageHeader/SpanGraph/render-into-canvas', () => ({
  ...jest.requireActual('./components/TracePageHeader/SpanGraph/render-into-canvas'),
  __esModule: true,
  default: jest.fn(),
}));

jest.mock('@grafana/runtime/unstable', () => ({
  ...jest.requireActual('@grafana/runtime/unstable'),
  useDataSourceInstanceSettings: jest.fn().mockReturnValue({ isLoading: false, settings: undefined }),
}));

const mockUseAppPluginInstalled = jest.mocked(useAppPluginInstalled);

// Names that already exist on Object.prototype. The span detail view copies attribute
// keys onto a plain object and then appends to that property.
const PROTOTYPE_KEYS = ['constructor', 'toString', 'valueOf', '__proto__'] as const;

const ERROR_ALERT = 'An unexpected error happened';

function attribute(key: string, value: string): TraceKeyValuePair {
  return { key, value };
}

function traceFrame(child: { spanTags: TraceKeyValuePair[]; serviceTags: TraceKeyValuePair[] }) {
  return new MutableDataFrame({
    meta: { preferredVisualisationType: 'trace' },
    fields: [
      { name: 'traceID', values: ['trace-proto', 'trace-proto'] },
      { name: 'spanID', values: ['span-root', 'span-child'] },
      { name: 'parentSpanID', values: [undefined, 'span-root'] },
      { name: 'operationName', values: ['root-operation', 'child-operation'] },
      { name: 'serviceName', values: ['root-service', 'child-service'] },
      {
        name: 'serviceTags',
        values: [[attribute('service.name', 'root-service-marker')], child.serviceTags],
      },
      { name: 'startTime', values: [1_585_244_579_835, 1_585_244_579_900] },
      { name: 'duration', values: [10, 4] },
      { name: 'logs', values: [[], []] },
      {
        name: 'tags',
        values: [[attribute('http.method', 'root-method-marker')], child.spanTags],
      },
    ],
  });
}

function expectAttributeKey(key: string) {
  const columns = screen.getAllByTestId('KeyValueTable--keyColumn');
  expect(columns.some((column) => column.textContent === key)).toBe(true);
}

function renderTrace(frame: MutableDataFrame) {
  const store = configureStore();
  const traceProp = transformDataFrames(frame);
  if (!traceProp) {
    throw new Error('transformDataFrames dropped the trace');
  }
  render(
    <Provider store={store}>
      {/* Same boundary Explore uses around the trace panel: no recover dependencies. */}
      <ErrorBoundaryAlert boundaryName="explore-trace-view-panel">
        <TraceView
          dataFrames={[frame]}
          splitOpenFn={() => {}}
          traceProp={traceProp}
          datasource={undefined}
          topOfViewRef={createRef()}
          timeRange={mockTimeRange()}
        />
      </ErrorBoundaryAlert>
    </Provider>
  );
}

describe('span detail prototype attribute keys', () => {
  beforeAll(() => {
    setPluginLinksHook(() => ({ isLoading: false, links: [] }));
    setPluginComponentsHook(() => ({ isLoading: false, components: [] }));
  });

  beforeEach(() => {
    mockUseAppPluginInstalled.mockImplementation(() => ({
      loading: false,
      error: undefined,
      value: false,
    }));
  });

  it.each(PROTOTYPE_KEYS)('keeps the timeline and shows both span attribute values when a key is %s', async (key) => {
    const user = userEvent.setup();
    const frame = traceFrame({
      spanTags: [
        attribute(key, 'span-payload-one'),
        attribute(key, 'span-payload-two'),
        attribute('http.status_code', 'status-204'),
      ],
      serviceTags: [attribute('service.name', 'child-service-marker')],
    });

    renderTrace(frame);

    expect(screen.getByRole('switch', { name: /root-operation/ })).toBeInTheDocument();
    expect(screen.getByRole('switch', { name: /child-operation/ })).toBeInTheDocument();
    expect(screen.queryByText(ERROR_ALERT)).not.toBeInTheDocument();

    await user.click(screen.getByRole('switch', { name: /child-operation/ }));

    expect(screen.queryByText(ERROR_ALERT)).not.toBeInTheDocument();
    expectAttributeKey(key);
    expect(screen.getByText('span-payload-one')).toBeInTheDocument();
    expect(screen.getByText('span-payload-two')).toBeInTheDocument();
    expect(screen.getByText('status-204')).toBeInTheDocument();
    expect(screen.getByRole('switch', { name: /root-operation/ })).toBeInTheDocument();

    await user.click(screen.getByRole('switch', { name: /root-operation/ }));

    expect(screen.queryByText(ERROR_ALERT)).not.toBeInTheDocument();
    const tables = screen.getAllByTestId('KeyValueTable');
    expect(tables.some((table) => table.textContent?.includes('root-method-marker'))).toBe(true);
    expect(screen.getByRole('switch', { name: /child-operation/ })).toBeInTheDocument();
  });

  it.each(PROTOTYPE_KEYS)(
    'keeps the timeline and shows both resource attribute values when a key is %s',
    async (key) => {
      const user = userEvent.setup();
      const frame = traceFrame({
        spanTags: [attribute('http.status_code', '204')],
        serviceTags: [
          attribute(key, 'resource-payload-one'),
          attribute(key, 'resource-payload-two'),
          attribute('service.name', 'child-service-marker'),
        ],
      });

      renderTrace(frame);

      expect(screen.getByRole('switch', { name: /child-operation/ })).toBeInTheDocument();

      await user.click(screen.getByRole('switch', { name: /child-operation/ }));

      expect(screen.queryByText(ERROR_ALERT)).not.toBeInTheDocument();
      expectAttributeKey(key);
      expect(screen.getByText('resource-payload-one')).toBeInTheDocument();
      expect(screen.getByText('resource-payload-two')).toBeInTheDocument();
      expect(screen.getByText('child-service-marker')).toBeInTheDocument();
      expect(screen.getByRole('switch', { name: /root-operation/ })).toBeInTheDocument();
    }
  );
});
