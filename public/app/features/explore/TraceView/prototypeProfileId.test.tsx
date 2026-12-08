import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { createRef } from 'react';
import { Provider } from 'react-redux';

import { MutableDataFrame, type DataFrame, type TraceSpanRow } from '@grafana/data';
import { mockTimeRange } from '@grafana/plugin-ui/test';
import { setPluginComponentsHook, setPluginLinksHook, useAppPluginInstalled } from '@grafana/runtime';
import { ErrorBoundaryAlert } from '@grafana/ui';

import { configureStore } from '../../../store/configureStore';

import { TraceView } from './TraceView';
import { pyroscopeProfileIdTagKey } from './createSpanLink';
import { transformDataFrames } from './utils/transform';

jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  useAppPluginInstalled: jest.fn(),
  reportInteraction: jest.fn(),
}));

// The trace header draws a minimap gradient that jest-canvas-mock rejects. These tests
// open span details; they do not read the canvas.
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

// Names that already exist on every plain object. The span flame graph cache starts as {}
// and is read with the profile id as a property name, so these values are not "missing".
const inheritedProfileIds = [
  'constructor',
  'toString',
  'toLocaleString',
  'valueOf',
  'hasOwnProperty',
  'isPrototypeOf',
  'propertyIsEnumerable',
  '__proto__',
  '__defineGetter__',
  '__defineSetter__',
  '__lookupGetter__',
  '__lookupSetter__',
] as const;

const operationName = 'profile-span-operation';
const serviceName = 'profile-span-service';

function traceFrame(profileId: string): DataFrame {
  const span: TraceSpanRow = {
    traceID: 'trace-profile-id',
    spanID: 'span-profile-id',
    parentSpanID: undefined,
    operationName,
    serviceName,
    serviceTags: [{ key: 'service.name', value: serviceName }],
    startTime: 1_700_000_000_000,
    duration: 30,
    tags: [
      { key: 'error', value: true },
      { key: pyroscopeProfileIdTagKey, value: profileId },
    ],
    logs: [],
  };

  return new MutableDataFrame({
    fields: [
      { name: 'traceID', values: [span.traceID] },
      { name: 'spanID', values: [span.spanID] },
      { name: 'parentSpanID', values: [span.parentSpanID] },
      { name: 'operationName', values: [span.operationName] },
      { name: 'serviceName', values: [span.serviceName] },
      { name: 'serviceTags', values: [span.serviceTags] },
      { name: 'startTime', values: [span.startTime] },
      { name: 'duration', values: [span.duration] },
      { name: 'logs', values: [span.logs] },
      { name: 'tags', values: [span.tags] },
    ],
    meta: { preferredVisualisationType: 'trace' },
  });
}

function legacyTraceFrame(profileId: string): DataFrame {
  return new MutableDataFrame({
    fields: [
      {
        name: 'trace',
        values: [
          {
            traceID: 'trace-profile-id-legacy',
            processes: {
              'span-profile-id': {
                serviceName,
                tags: [{ key: 'service.name', value: serviceName }],
              },
            },
            spans: [
              {
                traceID: 'trace-profile-id-legacy',
                spanID: 'span-profile-id',
                operationName,
                processID: 'span-profile-id',
                startTime: 1_700_000_000_000_000,
                duration: 30_000,
                flags: 1,
                logs: [],
                references: [],
                tags: [
                  { key: 'error', value: true },
                  { key: pyroscopeProfileIdTagKey, value: profileId },
                ],
              },
            ],
          },
        ],
      },
    ],
    meta: { preferredVisualisationType: 'trace' },
  });
}

function renderExploreTraceFromFrames(frame: DataFrame) {
  const store = configureStore();
  const topOfViewRef = createRef<HTMLDivElement>();

  return render(
    <Provider store={store}>
      <ErrorBoundaryAlert boundaryName="explore-trace-view-panel">
        <TraceView
          dataFrames={[frame]}
          splitOpenFn={() => {}}
          traceProp={transformDataFrames(frame)!}
          datasource={undefined}
          topOfViewRef={topOfViewRef}
          timeRange={mockTimeRange()}
        />
      </ErrorBoundaryAlert>
    </Provider>
  );
}

function expectSpanDetailStaysOpen(profileId: string) {
  const detail = screen.getByTestId('span-detail-component');
  expect(within(detail).getByText(operationName)).toBeInTheDocument();
  expect(within(detail).getByText(pyroscopeProfileIdTagKey)).toBeInTheDocument();
  expect(within(detail).getByText(profileId)).toBeInTheDocument();
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  expect(screen.queryByText('Flame graph')).not.toBeInTheDocument();
}

describe('span flame graph profile ids that collide with object properties', () => {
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

  describe('Explore trace view', () => {
    it.each(inheritedProfileIds)(
      'keeps the span detail open when Go to span targets a profile id of %s',
      async (profileId) => {
        renderExploreTraceFromFrames(traceFrame(profileId));

        await userEvent.click(screen.getByRole('button', { name: 'Go to span' }));

        expectSpanDetailStaysOpen(profileId);
      }
    );

    it.each(inheritedProfileIds)(
      'keeps the span detail open when the timeline span with profile id %s is opened',
      async (profileId) => {
        renderExploreTraceFromFrames(traceFrame(profileId));

        await userEvent.click(screen.getByTestId('span-view'));

        expectSpanDetailStaysOpen(profileId);
      }
    );

    it('keeps the span detail open for a legacy single-field trace whose profile id is constructor', async () => {
      renderExploreTraceFromFrames(legacyTraceFrame('constructor'));

      await userEvent.click(screen.getByRole('button', { name: 'Go to span' }));

      expectSpanDetailStaysOpen('constructor');
    });

    it('keeps the span detail open for a profile id that is not an object property', async () => {
      renderExploreTraceFromFrames(traceFrame('profile-1'));

      await userEvent.click(screen.getByRole('button', { name: 'Go to span' }));

      expectSpanDetailStaysOpen('profile-1');
    });
  });
});
