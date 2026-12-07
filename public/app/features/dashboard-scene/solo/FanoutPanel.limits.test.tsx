import { type ComponentType } from 'react';

import {
  FieldType,
  type PanelProps,
  LoadingState,
  getDefaultTimeRange,
  toDataFrame,
  type PanelPlugin,
} from '@grafana/data';
import { getPanelPlugin } from '@grafana/data/test';
import { setPluginImportUtils } from '@grafana/runtime';
import { FlagKeys } from '@grafana/runtime/internal';
import { SceneDataNode, SceneGridLayout, UrlSyncContextProvider, VizPanel } from '@grafana/scenes';
import { setTestFlags } from '@grafana/test-utils/unstable';
import { render, screen, waitFor } from 'test/test-utils';

import { DashboardScene } from '../scene/DashboardScene';
import { AutoGridItem } from '../scene/layout-auto-grid/AutoGridItem';
import { AutoGridItemRenderer } from '../scene/layout-auto-grid/AutoGridItemRenderer';
import { AutoGridLayout } from '../scene/layout-auto-grid/AutoGridLayout';
import { AutoGridLayoutManager } from '../scene/layout-auto-grid/AutoGridLayoutManager';
import { DashboardGridItem } from '../scene/layout-default/DashboardGridItem';
import { DashboardGridItemRenderer } from '../scene/layout-default/DashboardGridItemRenderer';
import { DefaultGridLayoutManager } from '../scene/layout-default/DefaultGridLayoutManager';

import { SoloPanelContextProvider, useDefineSoloPanelContext } from './SoloPanelContext';
import { bySeriesMode } from './ViewPanelSidePane';

/**
 * Ceiling the view-panel fan-out must enforce. Groups are kept from the start of
 * the query result and the rest are not mounted. SERIES_ABOVE_CAP is past this
 * ceiling so a split that follows the series list one-for-one fails.
 */
const MAX_FANOUT_VISUALIZATIONS = 8;
const SERIES_ABOVE_CAP = 24;
const PANEL_KEY = 'panel-1';
const PANEL_TITLE = 'Saved panel';
const mockPanelPlugins = new Map<string, PanelPlugin>();

jest.mock('app/features/plugins/importPanelPlugin', () => ({
  importPanelPlugin: (id: string) => {
    const plugin = mockPanelPlugins.get(id);
    if (!plugin) {
      return Promise.reject(new Error(`Plugin ${id} not found`));
    }
    return Promise.resolve(plugin);
  },
  syncGetPanelPlugin: (id: string) => mockPanelPlugins.get(id),
  clearPanelPluginCache: () => undefined,
}));

const originalMatchMedia = window.matchMedia;

beforeAll(() => {
  // Shipped default: grafana.viewPanelPane expression is true.
  setTestFlags({ [FlagKeys.GrafanaViewPanelPane]: true });
  setPluginImportUtils({
    importPanelPlugin: (id: string) => {
      const plugin = mockPanelPlugins.get(id);
      if (!plugin) {
        return Promise.reject(new Error(`Plugin ${id} not found`));
      }
      return Promise.resolve(plugin);
    },
    getPanelPluginFromCache: (id: string) => mockPanelPlugins.get(id),
  });
});

afterAll(() => {
  setTestFlags({});
});

beforeEach(() => {
  // Desktop width. The pane that copies `fanout` out of the URL opens only when
  // the viewport is at least the `sm` breakpoint (544px). jsdom's default stub
  // reports no match, which would skip that branch.
  window.matchMedia = (query: string) => ({
    matches: query.includes('min-width'),
    media: query,
    onchange: null,
    addListener: jest.fn(),
    removeListener: jest.fn(),
    addEventListener: jest.fn(),
    removeEventListener: jest.fn(),
    dispatchEvent: jest.fn(),
  });
});

afterEach(() => {
  window.matchMedia = originalMatchMedia;
});

type LayoutKind = 'grid' | 'auto';

function ProbePanel(_props: PanelProps) {
  return <div data-testid="fanout-viz" />;
}

function registerProbePlugin(fanoutEnabled: boolean): string {
  const pluginId = `fanout-probe-${fanoutEnabled ? 'on' : 'off'}-${mockPanelPlugins.size}`;
  const plugin = getPanelPlugin({ id: pluginId, skipDataQuery: true }, ProbePanel as ComponentType<PanelProps>);
  if (fanoutEnabled) {
    plugin.setViewPanelOptions({ fanout: { enabled: true } });
  }
  mockPanelPlugins.set(pluginId, plugin);
  return pluginId;
}

function seriesFrames(count: number) {
  return Array.from({ length: count }, (_, index) => {
    const ordinal = String(index).padStart(2, '0');
    return toDataFrame({
      name: `series-${ordinal}`,
      fields: [
        { name: 'time', type: FieldType.time, values: [1_000, 2_000] },
        {
          name: 'value',
          type: FieldType.number,
          values: [index, index + 1],
          labels: { pod: `pod-${ordinal}` },
        },
      ],
    });
  });
}

function buildDashboard(pluginId: string, seriesCount: number, layoutKind: LayoutKind) {
  const panel = new VizPanel({
    key: PANEL_KEY,
    title: PANEL_TITLE,
    pluginId,
    $data: new SceneDataNode({
      data: {
        state: LoadingState.Done,
        timeRange: getDefaultTimeRange(),
        series: seriesFrames(seriesCount),
      },
    }),
  });

  if (layoutKind === 'grid') {
    const gridItem = new DashboardGridItem({ body: panel });
    const dashboard = new DashboardScene({
      body: new DefaultGridLayoutManager({
        grid: new SceneGridLayout({ children: [gridItem] }),
      }),
    });
    return { dashboard, gridItem, autoItem: undefined as AutoGridItem | undefined };
  }

  const autoItem = new AutoGridItem({ body: panel });
  const dashboard = new DashboardScene({
    body: new AutoGridLayoutManager({
      layout: new AutoGridLayout({ children: [autoItem] }),
    }),
  });
  return { dashboard, gridItem: undefined as DashboardGridItem | undefined, autoItem };
}

function ViewPanelFromUrl({
  dashboard,
  layoutKind,
  gridItem,
  autoItem,
}: {
  dashboard: DashboardScene;
  layoutKind: LayoutKind;
  gridItem?: DashboardGridItem;
  autoItem?: AutoGridItem;
}) {
  // Same hook DashboardSceneRenderer uses to turn the viewPanel query param into a solo filter.
  const { viewPanel } = dashboard.useState();
  const soloPanelContext = useDefineSoloPanelContext(viewPanel);
  if (!soloPanelContext || !viewPanel) {
    return null;
  }

  return (
    <SoloPanelContextProvider value={soloPanelContext} singleMatch={true} dashboard={dashboard}>
      {layoutKind === 'grid' && gridItem ? <DashboardGridItemRenderer model={gridItem} /> : null}
      {layoutKind === 'auto' && autoItem ? <AutoGridItemRenderer model={autoItem} /> : null}
    </SoloPanelContextProvider>
  );
}

async function openViewPanelLink(options: {
  fanout: string | undefined;
  fanoutEnabled: boolean;
  seriesCount: number;
  layoutKind?: LayoutKind;
}) {
  const layoutKind = options.layoutKind ?? 'grid';
  const pluginId = registerProbePlugin(options.fanoutEnabled);
  const { dashboard, gridItem, autoItem } = buildDashboard(pluginId, options.seriesCount, layoutKind);
  const params = new URLSearchParams({ viewPanel: PANEL_KEY });
  if (options.fanout !== undefined) {
    params.set('fanout', options.fanout);
  }

  render(
    <UrlSyncContextProvider scene={dashboard} updateUrlOnInit={true} createBrowserHistorySteps={true}>
      <ViewPanelFromUrl dashboard={dashboard} layoutKind={layoutKind} gridItem={gridItem} autoItem={autoItem} />
    </UrlSyncContextProvider>,
    {
      historyOptions: { initialEntries: [`/d/dash-1/slug?${params.toString()}`] },
    }
  );

  await waitFor(() => {
    expect(dashboard.state.viewPanel).toBe(PANEL_KEY);
    expect(dashboard.state.sidebar.state.openPane?.getId()).toBe('view-panel-pane');
  });

  return dashboard;
}

function expectVisualizationCount(count: number) {
  // Each fan-out group is its own scenes visualization (panel chrome plus plugin).
  expect(document.querySelectorAll('[data-viz-panel-key]')).toHaveLength(count);
}

function expectKeptSeriesTitles(kept: number) {
  for (let index = 0; index < kept; index++) {
    const ordinal = String(index).padStart(2, '0');
    expect(screen.getByText(`series-${ordinal}`)).toBeInTheDocument();
  }
  const dropped = String(kept).padStart(2, '0');
  expect(screen.queryByText(`series-${dropped}`)).not.toBeInTheDocument();
}

function expectKeptLabelTitles(kept: number) {
  for (let index = 0; index < kept; index++) {
    const ordinal = String(index).padStart(2, '0');
    expect(screen.getByText(`pod=pod-${ordinal}`)).toBeInTheDocument();
  }
  const dropped = String(kept).padStart(2, '0');
  expect(screen.queryByText(`pod=pod-${dropped}`)).not.toBeInTheDocument();
}

describe('view panel series fan-out', () => {
  it('mounts at most the fan-out ceiling when the URL selects by-series', async () => {
    await openViewPanelLink({
      fanout: bySeriesMode,
      fanoutEnabled: true,
      seriesCount: SERIES_ABOVE_CAP,
      layoutKind: 'grid',
    });

    expectVisualizationCount(MAX_FANOUT_VISUALIZATIONS);
    expectKeptSeriesTitles(MAX_FANOUT_VISUALIZATIONS);
  });

  it('mounts at most the fan-out ceiling when the URL selects by-label', async () => {
    await openViewPanelLink({
      fanout: '$__by_label__pod',
      fanoutEnabled: true,
      seriesCount: SERIES_ABOVE_CAP,
    });

    expectVisualizationCount(MAX_FANOUT_VISUALIZATIONS);
    expectKeptLabelTitles(MAX_FANOUT_VISUALIZATIONS);
  });

  it('mounts one visualization per series when the result is within the ceiling', async () => {
    const withinCap = 3;
    await openViewPanelLink({
      fanout: bySeriesMode,
      fanoutEnabled: true,
      seriesCount: withinCap,
    });

    expectVisualizationCount(withinCap);
    expectKeptSeriesTitles(withinCap);
  });

  it('keeps the saved panel when the URL selects by-series and the plugin has not enabled fan-out', async () => {
    await openViewPanelLink({
      fanout: bySeriesMode,
      fanoutEnabled: false,
      seriesCount: SERIES_ABOVE_CAP,
    });

    expectVisualizationCount(1);
    expect(screen.getByText(PANEL_TITLE)).toBeInTheDocument();
    expect(screen.queryByText('series-00')).not.toBeInTheDocument();
  });

  it('keeps the saved panel when the URL selects by-label and the plugin has not enabled fan-out', async () => {
    await openViewPanelLink({
      fanout: '$__by_label__pod',
      fanoutEnabled: false,
      seriesCount: SERIES_ABOVE_CAP,
    });

    expectVisualizationCount(1);
    expect(screen.getByText(PANEL_TITLE)).toBeInTheDocument();
    expect(screen.queryByText('pod=pod-00')).not.toBeInTheDocument();
  });

  it('mounts at most the fan-out ceiling from the auto-grid view-panel entry', async () => {
    await openViewPanelLink({
      fanout: bySeriesMode,
      fanoutEnabled: true,
      seriesCount: SERIES_ABOVE_CAP,
      layoutKind: 'auto',
    });

    expectVisualizationCount(MAX_FANOUT_VISUALIZATIONS);
    expectKeptSeriesTitles(MAX_FANOUT_VISUALIZATIONS);
  });

  it('leaves the saved panel in place when the URL has viewPanel and no fanout parameter', async () => {
    await openViewPanelLink({
      fanout: undefined,
      fanoutEnabled: true,
      seriesCount: SERIES_ABOVE_CAP,
    });

    expectVisualizationCount(1);
    expect(screen.getByText(PANEL_TITLE)).toBeInTheDocument();
    expect(screen.queryByText('series-00')).not.toBeInTheDocument();
  });
});
