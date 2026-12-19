import { render } from '@testing-library/react';
import { type ReactNode } from 'react';
import { firstValueFrom } from 'rxjs';
import uPlot, { type AlignedData } from 'uplot';

import {
  applyFieldOverrides,
  CoreApp,
  createTheme,
  type DataFrame,
  type DataQueryRequest,
  type DataSourceInstanceSettings,
  FieldType,
  LoadingState,
  makeTimeRange,
  dateTime,
} from '@grafana/data';
import { LegendDisplayMode, SortOrder, TooltipDisplayMode } from '@grafana/schema';
import { type UPlotConfigBuilder } from '@grafana/ui';
import {
  TestDataQueryType,
  type TestDataDataQuery,
} from 'app/plugins/datasource/grafana-testdata-datasource/dataquery';
import { TestDataDataSource } from 'app/plugins/datasource/grafana-testdata-datasource/datasource';

import { getPanelProps } from '../test-utils';

import { StatusHistoryPanel } from './StatusHistoryPanel';
import { defaultFieldConfig, defaultOptions, type Options } from './panelcfg.gen';

/**
 * Sample-mode ticks walk the time column by the gap between the first two values.
 * A non-positive gap never advances that index. Counting reads fails the test while
 * the walk is unbounded, and stays within the series length once the walk stops.
 */
const TICK_WALK_READ_FACTOR = 4;

class TickWalkDidNotTerminate extends Error {
  constructor() {
    super('status history sample-mode tick walk did not finish');
    this.name = 'TickWalkDidNotTerminate';
  }
}

interface CapturedPlot {
  config: UPlotConfigBuilder;
  data: AlignedData;
  width: number;
  height: number;
}

const mockPlotCapture: { current: CapturedPlot | null } = { current: null };

jest.mock('@grafana/ui/internal', () => {
  const actual = jest.requireActual('@grafana/ui/internal');
  return {
    ...actual,
    UPlotChart: (props: CapturedPlot & { children?: ReactNode }) => {
      mockPlotCapture.current = {
        config: props.config,
        data: props.data,
        width: props.width,
        height: props.height,
      };
      // The chart element is replaced so the test can place ticks under a read budget.
      // Child plugins attach hooks to the same builder; rendering them here makes that
      // later uPlot commit update React state outside act().
      return <div data-testid="status-history-plot" />;
    },
  };
});

// 100 points is the smallest length whose sampled ascending check (50 samples) skips index 1.
const POINT_COUNT = 100;
const ORIGIN_MS = 1_700_000_000_000;
const PANEL_WIDTH = POINT_COUNT * 4;

function backwardsFirstPairTimes(): number[] {
  const times: number[] = [];
  for (let i = 0; i < POINT_COUNT; i++) {
    times.push(ORIGIN_MS + i * 1000);
  }
  // Second timestamp is earlier than the first, and it falls between sampled pairs.
  times[1] = ORIGIN_MS - 1000;
  return times;
}

function rawFrameContent(): string {
  const times = backwardsFirstPairTimes();
  return JSON.stringify([
    {
      refId: 'A',
      length: times.length,
      fields: [
        { name: 'time', type: FieldType.time, config: {}, values: times },
        { name: 'state', type: FieldType.string, config: {}, values: times.map(() => 'up') },
      ],
    },
  ]);
}

function coveringTimeRange() {
  return makeTimeRange(dateTime(ORIGIN_MS - 60_000), dateTime(ORIGIN_MS + POINT_COUNT * 1000));
}

async function querySavedRawFrame(): Promise<DataFrame[]> {
  const datasource = new TestDataDataSource(
    {
      uid: 'testdata',
      id: 1,
      type: 'grafana-testdata-datasource',
      name: 'TestData',
      jsonData: {},
      access: 'proxy',
      readOnly: true,
    } as DataSourceInstanceSettings,
    { replace: (target?: string) => target ?? '' } as never
  );

  const range = coveringTimeRange();
  const request: DataQueryRequest<TestDataDataQuery> = {
    requestId: 'status-history-raw-frame',
    interval: '1s',
    intervalMs: 1000,
    range,
    scopedVars: {},
    timezone: 'utc',
    app: CoreApp.Dashboard,
    startTime: ORIGIN_MS,
    targets: [
      {
        refId: 'A',
        scenarioId: TestDataQueryType.RawFrame,
        rawFrameContent: rawFrameContent(),
      },
    ],
  };

  const response = await firstValueFrom(datasource.query(request));
  const frames = applyFieldOverrides({
    data: response.data as DataFrame[],
    fieldConfig: { defaults: { custom: defaultFieldConfig }, overrides: [] },
    replaceVariables: (value) => value ?? '',
    theme: createTheme(),
    timeZone: 'utc',
  });

  // Status history's panel plugin fills this custom config before the chart draws.
  // The standard override registry used above does not register those panel fields.
  for (const frame of frames) {
    for (const field of frame.fields) {
      field.config = {
        ...field.config,
        custom: { ...defaultFieldConfig, ...field.config.custom },
      };
    }
  }

  return frames;
}

function withBoundedTimeColumn(plot: uPlot, pointCount: number): uPlot {
  const source = plot.data[0] as object;
  let reads = 0;
  const limit = pointCount * TICK_WALK_READ_FACTOR + 32;
  const bounded = new Proxy(source, {
    get(target, prop, receiver) {
      if (typeof prop === 'string' && /^-?\d+$/.test(prop)) {
        reads += 1;
        if (reads > limit) {
          throw new TickWalkDidNotTerminate();
        }
      }
      const value = Reflect.get(target, prop, receiver);
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });

  return new Proxy(plot, {
    get(target, prop, receiver) {
      if (prop === 'data') {
        return new Proxy(target.data, {
          get(dataTarget, dataProp, dataReceiver) {
            if (dataProp === '0' || dataProp === 0) {
              return bounded;
            }
            const value = Reflect.get(dataTarget, dataProp, dataReceiver);
            return typeof value === 'function' ? value.bind(dataTarget) : value;
          },
        });
      }
      const value = Reflect.get(target, prop, receiver);
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
}

/**
 * Builds the same uPlot options the panel chart would, then lets uPlot place ticks.
 * Throws when a custom sample-mode walker reads the time column without bound, or when
 * that walker is installed for a non-positive first step but never runs.
 */
async function placeSampleModeTicks(config: UPlotConfigBuilder, data: AlignedData, width: number, height: number) {
  const time = data[0] as number[] | undefined;
  if (time == null || time.length < 2) {
    return;
  }
  const firstGap = time[1] - time[0];
  const opts: uPlot.Options = {
    width: Math.max(1, Math.floor(width)),
    height: Math.max(1, Math.floor(height)),
    ...config.getConfig(),
  };

  let sampleSplitsCalls = 0;
  let walkError: unknown;
  const hasCustomSampleSplits = (opts.axes ?? []).some(
    (axis) => String(axis.scale ?? '').startsWith('x') && typeof axis.splits === 'function'
  );

  const axes = (opts.axes ?? []).map((axis) => {
    if (!String(axis.scale ?? '').startsWith('x') || typeof axis.splits !== 'function') {
      return axis;
    }
    const splits = axis.splits;
    return {
      ...axis,
      splits: (
        plot: uPlot,
        axisIdx: number,
        scaleMin: number,
        scaleMax: number,
        foundIncr: number,
        foundSpace: number
      ) => {
        sampleSplitsCalls += 1;
        try {
          return splits(withBoundedTimeColumn(plot, time.length), axisIdx, scaleMin, scaleMax, foundIncr, foundSpace);
        } catch (error) {
          walkError = error;
          return [];
        }
      },
    };
  });

  const plot = new uPlot({ ...opts, axes }, data, document.createElement('div'));
  // uPlot commits axis calculation in a microtask.
  await new Promise((resolve) => queueMicrotask(resolve));
  plot.destroy();

  if (hasCustomSampleSplits && !(firstGap > 0) && sampleSplitsCalls === 0) {
    throw new Error('sample-mode tick callback was not run for a non-positive time step');
  }

  if (walkError) {
    throw walkError;
  }
}

const panelOptions = {
  ...defaultOptions,
  legend: { showLegend: false, displayMode: LegendDisplayMode.List, placement: 'bottom', calcs: [] },
  tooltip: {
    mode: TooltipDisplayMode.Single,
    sort: SortOrder.None,
    maxWidth: 300,
    maxHeight: 300,
    hideZeros: false,
  },
} as Options;

describe('Status history sample-mode ticks', () => {
  beforeEach(() => {
    mockPlotCapture.current = null;
  });

  it('finishes placing ticks when a saved raw frame steps backwards between the first two timestamps', async () => {
    const series = await querySavedRawFrame();
    const timeRange = coveringTimeRange();
    const props = getPanelProps<Options>(panelOptions, {
      data: { state: LoadingState.Done, series, timeRange },
      timeRange,
      timeZone: 'utc',
      width: PANEL_WIDTH,
      height: 400,
    });

    render(<StatusHistoryPanel {...props} />);

    const plotted = mockPlotCapture.current;
    if (plotted == null) {
      // Drawing nothing does not walk ticks on the main thread.
      expect(document.querySelector('[data-testid="status-history-plot"]')).toBeNull();
      return;
    }

    await placeSampleModeTicks(plotted.config, plotted.data, plotted.width || PANEL_WIDTH, plotted.height || 400);
  });
});
