import { Script } from 'node:vm';

import { render, screen } from '@testing-library/react';
import { firstValueFrom } from 'rxjs';

import {
  applyFieldOverrides,
  createTheme,
  type DataFrame,
  type DataQueryRequest,
  FieldType,
  getDefaultTimeRange,
  getHistogramFields,
  histogramFieldsToFrame,
  joinHistograms,
  LoadingState,
  standardEditorsRegistry,
  standardFieldConfigEditorRegistry,
  type GrafanaTheme2,
} from '@grafana/data';
import { selectors } from '@grafana/e2e-selectors';
import { LegendDisplayMode, TooltipDisplayMode } from '@grafana/schema';
import { type UPlotConfigBuilder } from '@grafana/ui';

import {
  type TestDataDataQuery,
  TestDataQueryType,
} from 'app/plugins/datasource/grafana-testdata-datasource/dataquery';
import { TestDataDataSource } from 'app/plugins/datasource/grafana-testdata-datasource/datasource';

import { getAllOptionEditors, getAllStandardFieldConfigs } from 'app/core/components/OptionsUI/registry';

import { getPanelProps } from '../test-utils';

import { getBucketSize, Histogram, type HistogramProps } from './Histogram';
import { HistogramPanel } from './HistogramPanel';
import { defaultOptions, type Options } from './panelcfg.gen';

// The chart library is constructed by UPlotChart on mount and would run the tick walk on the
// event loop. These tests call that walk themselves, with a hard time limit, so a hang fails
// the assertion instead of stalling the runner. paths.bars is required while the config is built.
jest.mock('uplot', () => {
  const mockPathsBars = jest.fn(() => () => null);
  const mock = jest.fn().mockImplementation(() => ({
    setData: jest.fn(),
    setSize: jest.fn(),
    destroy: jest.fn(),
  })) as jest.Mock & {
    paths: { bars: jest.Mock };
    rangeLog: (min: number, max: number) => [number, number];
  };
  mock.paths = { bars: mockPathsBars };
  mock.rangeLog = jest.fn((min: number, max: number) => [min, max]);
  return mock;
});

jest.mock('@grafana/ui', () => {
  const actual = jest.requireActual('@grafana/ui');
  return {
    ...actual,
    TooltipPlugin2: (props: {
      render?: (
        u: unknown,
        dataIdxs: Array<number | null>,
        seriesIdx: number | null,
        isPinned?: boolean
      ) => React.ReactNode;
    }) => {
      const content = props.render?.({}, [0, 0], 0, false);
      return <div data-testid="histogram-tooltip-plugin">{content}</div>;
    },
  };
});

const theme = createTheme();

// Same registration the app performs before a dashboard applies field config.
standardEditorsRegistry.setInit(getAllOptionEditors);
standardFieldConfigEditorRegistry.setInit(getAllStandardFieldConfigs);

/**
 * uPlot lays the axis out by calling `axis.splits` once, synchronously, and then draws only
 * the returned positions. A few thousand positions is already more than the axis can label.
 */
const MAX_TICKS = 4096;
const TICK_TIMEOUT_MS = 500;

const panelOptions: Options = {
  ...defaultOptions,
  combine: true,
  legend: {
    showLegend: false,
    displayMode: LegendDisplayMode.List,
    placement: 'bottom',
    calcs: [],
  },
  tooltip: {
    mode: TooltipDisplayMode.Single,
    // @ts-expect-error tooltip sort is supplied by the schema package at runtime
    sort: 'none',
  },
};

interface BucketSpec {
  xMin: number[];
  xMax: number[];
  count: number[];
  /** When set, the saved frame uses these names and this field order. */
  names?: { xMin: string; xMax: string; count: string };
  order?: Array<'count' | 'xMax' | 'xMin'>;
}

function savedRawFrame(spec: BucketSpec): string {
  const names = spec.names ?? { xMin: 'xMin', xMax: 'xMax', count: 'count' };
  const byKey = {
    xMin: { name: names.xMin, type: FieldType.number, values: spec.xMin },
    xMax: { name: names.xMax, type: FieldType.number, values: spec.xMax },
    count: { name: names.count, type: FieldType.number, values: spec.count, config: {} },
  };
  const order = spec.order ?? ['xMin', 'xMax', 'count'];
  return JSON.stringify([{ fields: order.map((key) => byKey[key]) }]);
}

/**
 * Same query entry the panel uses for a dashboard target whose scenario is raw_frame.
 * Template replacement is a no-op, which is what a frame literal without variables gets.
 */
async function framesFromSavedQuery(rawFrameContent: string): Promise<DataFrame[]> {
  const datasource = Object.create(TestDataDataSource.prototype) as TestDataDataSource;
  // The query copies rawFrameContent through template replacement before parsing it.
  Object.assign(datasource, { templateSrv: { replace: (value: string) => value } });

  const request = {
    targets: [
      {
        refId: 'A',
        scenarioId: TestDataQueryType.RawFrame,
        rawFrameContent,
      },
    ],
    scopedVars: {},
  } as DataQueryRequest<TestDataDataQuery>;

  const response = await firstValueFrom(datasource.query(request));
  return response.data;
}

/**
 * PanelRenderer applies field overrides before the panel component sees the series.
 * Empty panel defaults are what a new histogram panel stores.
 */
function seriesAfterPanelFieldConfig(series: DataFrame[], theme: GrafanaTheme2): DataFrame[] {
  return applyFieldOverrides({
    data: series,
    fieldConfig: { defaults: {}, overrides: [] },
    fieldConfigRegistry: standardFieldConfigEditorRegistry,
    replaceVariables: (value) => value ?? '',
    theme,
    timeZone: 'utc',
  });
}

function renderPanel(series: DataFrame[]) {
  const props = getPanelProps<Options>(panelOptions, {
    data: {
      state: LoadingState.Done,
      series,
      timeRange: getDefaultTimeRange(),
    },
  });
  return render(<HistogramPanel {...props} />);
}

/**
 * HistogramPanel keeps a single numeric xMin/xMax/count frame as an explicit histogram:
 * it does not run buildHistogram, which would choose a new bucket width.
 */
function explicitHistogramFrame(series: DataFrame[]): DataFrame {
  const histograms = series.map((frame) => getHistogramFields(frame)).filter((hist) => hist != null);
  if (histograms.length !== 1) {
    throw new Error('panel would not keep this response as one explicit histogram');
  }
  return histogramFieldsToFrame(joinHistograms(histograms), theme);
}

function renderChart(series: DataFrame[]): {
  config: ReturnType<UPlotConfigBuilder['getConfig']>;
  xValues: number[];
} {
  const alignedFrame = explicitHistogramFrame(series);
  let config: ReturnType<UPlotConfigBuilder['getConfig']> | undefined;
  const props: HistogramProps = {
    options: panelOptions,
    theme,
    legend: panelOptions.legend,
    alignedFrame,
    rawSeries: [alignedFrame],
    bucketSize: getBucketSize(alignedFrame),
    bucketCount: panelOptions.bucketCount,
    width: 400,
    height: 300,
    structureRev: 1,
    children: (builder) => {
      config = builder.getConfig();
      return null;
    },
  };
  render(<Histogram {...props} />);
  if (!config) {
    throw new Error('histogram did not build a chart config');
  }
  return { config, xValues: alignedFrame.fields[0].values };
}

/**
 * Calls the x-axis splits function the chart installs.
 *
 * `minSpace` is the pixel gap uPlot has already stored on the axis (`axis._space`) before it
 * calls splits. `valToPos` is linear in the value, which is enough for the width of one bucket:
 * the walk uses that width only to decide how many labels to skip, and still visits every step.
 */
function placeXTicks(
  config: ReturnType<UPlotConfigBuilder['getConfig']>,
  xValues: number[],
  minSpace: number
): number[] | 'chart-default' {
  const axisIdx = config.axes?.findIndex((axis) => axis.scale === 'x') ?? -1;
  const splits = axisIdx >= 0 ? config.axes?.[axisIdx]?.splits : undefined;
  if (typeof splits !== 'function') {
    return 'chart-default';
  }

  const u = {
    data: [xValues],
    axes: (config.axes ?? []).map(() => ({ _space: minSpace })),
    valToPos: (value: number) => value * 100,
  };
  const script = new Script('splits(u, axisIdx, 0, 0, 0, 0)');
  try {
    const ticks = script.runInNewContext({ splits, u, axisIdx }, { timeout: TICK_TIMEOUT_MS });
    if (!Array.isArray(ticks)) {
      throw new Error('x tick placement did not return an array');
    }
    return ticks as number[];
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(`x tick placement did not finish within ${TICK_TIMEOUT_MS}ms: ${message}`);
  }
}

function expectBoundedTicks(ticks: number[] | 'chart-default') {
  if (ticks === 'chart-default') {
    return;
  }
  expect(ticks.length).toBeLessThanOrEqual(MAX_TICKS);
  expect(ticks.every((tick) => Number.isFinite(tick))).toBe(true);
}

describe('histogram x ticks from an explicit saved frame', () => {
  it('places every boundary of a normal explicit histogram', async () => {
    const [frame] = await framesFromSavedQuery(
      savedRawFrame({
        xMin: [0, 1, 2, 3],
        xMax: [1, 2, 3, 4],
        count: [5, 10, 15, 20],
      })
    );
    const [series] = seriesAfterPanelFieldConfig([frame], theme);
    const panel = renderPanel([series]);

    expect(screen.getByText('0 - 1')).toBeVisible();
    panel.unmount();

    const { config, xValues } = renderChart([series]);
    // 100px per value and a 40px gap skips nothing, so each bucket edge is a tick.
    expect(placeXTicks(config, xValues, 40)).toEqual([0, 1, 2, 3, 4]);
  });

  it('finishes tick placement when two buckets share a negative width', async () => {
    const [frame] = await framesFromSavedQuery(
      savedRawFrame({
        xMin: [1, 100],
        xMax: [0, 99],
        count: [4, 7],
        names: { xMin: 'BucketMin', xMax: 'BucketMax', count: 'count' },
        order: ['count', 'xMax', 'xMin'],
      })
    );
    const [series] = seriesAfterPanelFieldConfig([frame], theme);

    expect(series.fields.map((field) => field.name)).toEqual(['count', 'BucketMax', 'BucketMin']);
    expect(series.fields.find((field) => field.name === 'BucketMin')?.values).toEqual([1, 100]);
    expect(series.fields.find((field) => field.name === 'BucketMax')?.values).toEqual([0, 99]);

    const panel = renderPanel([series]);
    expect(screen.getByTestId(selectors.components.Panels.Visualization.Histogram.container)).toBeVisible();
    expect(screen.queryByText('No histogram found in response')).not.toBeInTheDocument();
    panel.unmount();

    const { config, xValues } = renderChart([series]);
    expect(xValues).toEqual([1, 100]);
    expectBoundedTicks(placeXTicks(config, xValues, 40));
  });

  it('finishes tick placement when a huge label gap would only skip drawing labels', async () => {
    const [frame] = await framesFromSavedQuery(
      savedRawFrame({
        xMin: [1, 100],
        xMax: [0, 99],
        count: [4, 7],
      })
    );
    const [series] = seriesAfterPanelFieldConfig([frame], theme);
    const { config, xValues } = renderChart([series]);
    // minSpace is far larger than one bucket's pixel width, so the skip counter is huge.
    // Skipping labels must not be what stops the walk.
    expectBoundedTicks(placeXTicks(config, xValues, 1e15));
  });

  it('finishes tick placement when two buckets share a tiny positive width', async () => {
    const [frame] = await framesFromSavedQuery(
      savedRawFrame({
        xMin: [0, 1000],
        xMax: [0.000000001, 1000.000000001],
        count: [2, 3],
      })
    );
    const [series] = seriesAfterPanelFieldConfig([frame], theme);

    expect(series.fields[0].values).toEqual([0, 1000]);
    expect(series.fields[1].values[0]).toBe(0.000000001);

    const panel = renderPanel([series]);
    expect(screen.getByText('0 - 1e-9')).toBeVisible();
    panel.unmount();

    const { config, xValues } = renderChart([series]);
    expect(xValues).toEqual([0, 1000]);
    expectBoundedTicks(placeXTicks(config, xValues, 40));
  });
});
