import { act, render } from '@testing-library/react';
import type uPlot from 'uplot';

import {
  applyFieldOverrides,
  createDataFrame,
  createTheme,
  type DataConfigSource,
  type DataFrame,
  type DataSourceApi,
  FieldType,
  type GrafanaConfig,
  getDefaultTimeRange,
  type InterpolateFunction,
  LoadingState,
  locationUtil,
  type PanelData,
  standardEditorsRegistry,
  standardFieldConfigEditorRegistry,
} from '@grafana/data';
import { type DataSourceSrv, setDataSourceSrv } from '@grafana/runtime';
import { LegendDisplayMode, SortOrder, TooltipDisplayMode } from '@grafana/schema';
import { UPlotConfigBuilder } from '@grafana/ui/internal';
import { getAllOptionEditors, getAllStandardFieldConfigs } from 'app/core/components/OptionsUI/registry';
import { PanelQueryRunner } from 'app/features/query/state/PanelQueryRunner';
import { getTemplateSrv } from 'app/features/templating/template_srv';

import { getPanelProps } from '../test-utils';

import { TimeSeriesPanel } from './TimeSeriesPanel';
import { plugin } from './module';
import { type Options } from './panelcfg.gen';

standardEditorsRegistry.setInit(getAllOptionEditors);
standardFieldConfigEditorRegistry.setInit(getAllStandardFieldConfigs);

const HARMLESS_TITLE = 'Series details';

const panelOptions: Options = {
  legend: {
    showLegend: false,
    displayMode: LegendDisplayMode.List,
    placement: 'bottom',
    calcs: [],
  },
  tooltip: {
    mode: TooltipDisplayMode.Single,
    sort: SortOrder.None,
    maxWidth: 300,
    maxHeight: 300,
    hideZeros: false,
  },
};

/**
 * Same-origin paths that change the viewer's session: logout deletes the session cookie,
 * and profile/switch-org changes the active organization. A relative URL is resolved
 * against the page the viewer is already on.
 */
function isSameOriginSessionAction(value: unknown): boolean {
  if (typeof value !== 'string' || value.length === 0) {
    return false;
  }

  let parsed: URL;
  try {
    parsed = new URL(value, window.location.href);
  } catch {
    return false;
  }

  if (parsed.origin !== window.location.origin) {
    return false;
  }

  const segments = parsed.pathname.split('/').filter(Boolean);
  if (segments.includes('logout')) {
    return true;
  }

  const switchAt = segments.indexOf('switch-org');
  return switchAt > 0 && segments[switchAt - 1] === 'profile' && segments[switchAt + 1] != null;
}

function queryFrame(): DataFrame {
  return createDataFrame({
    refId: 'A',
    fields: [
      { name: 'time', type: FieldType.time, values: [1_700_000_000_000, 1_700_000_060_000] },
      { name: 'value', type: FieldType.number, values: [1, 2] },
    ],
  });
}

function fieldConfigFor(url: string) {
  return {
    defaults: {
      links: [{ title: HARMLESS_TITLE, url, oneClick: true }],
    },
    overrides: [],
  };
}

const replaceVariables: InterpolateFunction = (value, scopedVars, format) =>
  getTemplateSrv().replace(value, scopedVars, format);

function overridesFor(url: string, timeZone: string) {
  return applyFieldOverrides({
    timeZone,
    data: [queryFrame()],
    fieldConfig: fieldConfigFor(url),
    replaceVariables,
    fieldConfigRegistry: plugin.fieldConfigRegistry,
    theme: createTheme(),
  });
}

function dataConfigSource(url: string): DataConfigSource {
  return {
    configRev: 1,
    getFieldOverrideOptions: () => ({
      fieldConfig: fieldConfigFor(url),
      replaceVariables,
      fieldConfigRegistry: plugin.fieldConfigRegistry,
      theme: createTheme(),
    }),
    getTransformations: () => undefined,
    getDataSupport: () => ({ annotations: false, alertStates: false }),
  };
}

async function seriesFromQueryRunner(url: string): Promise<DataFrame[]> {
  const runner = new PanelQueryRunner(dataConfigSource(url));
  const timeRange = getDefaultTimeRange();
  const datasource = {
    name: 'Test',
    uid: 'test',
    type: 'test',
    interval: '1s',
    query: () => Promise.resolve({ data: [queryFrame()] }),
    getRef: () => ({ type: 'test', uid: 'test' }),
    meta: {},
  } as unknown as DataSourceApi;

  const processed = new Promise<PanelData>((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error('panel query did not apply field config')), 5000);
    runner.getData({ withTransforms: true, withFieldConfig: true }).subscribe({
      next: (data) => {
        if (
          data.state === LoadingState.Done &&
          data.series.some((frame) => frame.fields.some((field) => field.getLinks))
        ) {
          clearTimeout(timeout);
          resolve(data);
        }
      },
      error: (error) => {
        clearTimeout(timeout);
        reject(error);
      },
    });
  });

  await runner.run({
    datasource,
    queries: [{ refId: 'A' }],
    timezone: 'browser',
    timeRange,
    maxDataPoints: 100,
    minInterval: null,
    panelId: 1,
    panelName: 'CPU',
    panelPluginId: 'timeseries',
  });

  const data = await processed;
  runner.destroy();
  return data.series;
}

function PlotClickProbe({ series }: { series: DataFrame[] }) {
  const props = getPanelProps<Options>(panelOptions, {
    width: 800,
    height: 400,
    replaceVariables,
  });
  props.data = {
    state: LoadingState.Done,
    series,
    timeRange: getDefaultTimeRange(),
    structureRev: 1,
  };

  return <TimeSeriesPanel {...props} title="CPU" />;
}

/**
 * Hover the value series the way uPlot does when the cursor is near a point, then click the plot overlay.
 * Returns every URL window.open was asked to load.
 *
 * jsdom does not deliver a dispatched click to the overlay uPlot creates, so this invokes the click
 * listener the panel registered on that overlay. The event carries the same target and modifier checks
 * that listener reads.
 */
async function clickValueSeries(series: DataFrame[]): Promise<unknown[]> {
  const seriesHooks: Array<(u: uPlot, seriesIdx: number | null) => void> = [];
  const legendHooks: Array<(u: uPlot) => void> = [];
  const clickListeners: Array<(event: MouseEvent) => void> = [];
  let plot: uPlot | undefined;
  const originalAddHook = UPlotConfigBuilder.prototype.addHook;
  const originalAddEventListener = HTMLElement.prototype.addEventListener;

  const addHookSpy = jest.spyOn(UPlotConfigBuilder.prototype, 'addHook').mockImplementation(function (type, hook) {
    if (type === 'init') {
      const wrapped: typeof hook = ((u: uPlot) => {
        plot = u;
        return (hook as (u: uPlot) => void)(u);
      }) as typeof hook;
      originalAddHook.call(this, type, wrapped);
      return;
    }
    if (type === 'setSeries') {
      seriesHooks.push(hook as (u: uPlot, seriesIdx: number | null) => void);
    }
    if (type === 'setLegend') {
      legendHooks.push(hook as (u: uPlot) => void);
    }
    originalAddHook.call(this, type, hook);
  });

  const listenerSpy = jest
    .spyOn(HTMLElement.prototype, 'addEventListener')
    .mockImplementation(function (type, listener, options) {
      if (type === 'click' && plot && this === plot.over && typeof listener === 'function') {
        clickListeners.push(listener as (event: MouseEvent) => void);
      }
      return originalAddEventListener.call(this, type, listener, options);
    });

  const windowOpen = jest.spyOn(window, 'open').mockImplementation(() => null);
  const view = render(<PlotClickProbe series={series} />);

  try {
    if (!plot?.over || seriesHooks.length === 0 || clickListeners.length === 0) {
      throw new Error('time series plot did not register a click handler for the hovered series');
    }

    const valueSeriesIdx = Math.max(1, plot.series.length - 1);
    plot.cursor.left = 40;
    plot.cursor.top = 40;
    plot.cursor.event = new MouseEvent('mousemove', { clientX: 40, clientY: 40 });
    plot.cursor.idxs = [0, 0];

    act(() => {
      for (const hook of seriesHooks) {
        hook(plot!, valueSeriesIdx);
      }
      for (const hook of legendHooks) {
        hook(plot!);
      }

      const click = new MouseEvent('click', { bubbles: true, button: 0, ctrlKey: false, metaKey: false });
      Object.defineProperty(click, 'target', { value: plot!.over });
      for (const listener of clickListeners) {
        listener(click);
      }
    });

    return windowOpen.mock.calls.map((call) => call[0]);
  } finally {
    view.unmount();
    listenerSpy.mockRestore();
    addHookSpy.mockRestore();
    windowOpen.mockRestore();
  }
}

describe('Time series one-click data links', () => {
  beforeAll(() => {
    setDataSourceSrv({
      getInstanceSettings: () => undefined,
      get: () => Promise.reject(new Error('unused')),
      reload: () => {},
      registerRuntimeDataSource: () => {},
      getList: () => [],
    } as unknown as DataSourceSrv);
    // Build the time series field registry, including the one-click link setting, before the cases run.
    plugin.fieldConfigRegistry.list();
  });

  const cases: Array<{ appSubUrl: string; url: string; label: string }> = [
    { appSubUrl: '', url: '/logout', label: 'logout on this server' },
    { appSubUrl: '/grafana', url: '/logout', label: 'logout when Grafana is served under a subpath' },
    { appSubUrl: '', url: '/profile/switch-org/2', label: 'organization switch on this server' },
  ];

  it.each(cases)('does not send the viewer to $label when they click a point', async ({ appSubUrl, url }) => {
    locationUtil.initialize({
      config: { appSubUrl } as GrafanaConfig,
      getTimeRangeForUrl: () => ({ from: 'now-1h', to: 'now' }),
      getVariablesUrlParams: () => ({}),
    });

    const fromQueryRunner = await seriesFromQueryRunner(url);
    const fromSharedHelper = overridesFor(url, 'browser');

    for (const series of [fromQueryRunner, fromSharedHelper]) {
      const opened = await clickValueSeries(series);
      expect(opened.filter(isSameOriginSessionAction)).toEqual([]);
      expect(isSameOriginSessionAction(window.location.href)).toBe(false);
    }
  });
});
