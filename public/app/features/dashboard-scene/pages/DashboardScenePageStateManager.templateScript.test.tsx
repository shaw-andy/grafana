import { render, waitFor } from '@testing-library/react';
import { type ComponentType, useEffect } from 'react';

import {
  type DataSourceInstanceSettings,
  dateTime,
  type EventBus,
  type FieldConfigSource,
  LoadingState,
  type PanelPluginMeta,
  type PanelProps,
  PanelPlugin,
  PluginType,
  type TimeRange,
} from '@grafana/data';
import {
  type BackendSrv,
  config,
  getPluginImportUtils,
  locationService,
  setBackendSrv,
  setPluginImportUtils,
} from '@grafana/runtime';
import { setDataSourceInstanceSettings, setPanelPluginMetas } from '@grafana/runtime/internal';
import { type SceneObject, type VizPanel } from '@grafana/scenes';
import { DashboardRoutes } from 'app/types/dashboard';

import { appEvents } from '../../../core/app_events';
import { clearPanelPluginCache, importPanelPlugin, syncGetPanelPlugin } from '../../plugins/importPanelPlugin';
import * as importPluginModule from '../../plugins/importer/importPluginModule';
import { clearCaches } from '../../plugins/importer/pluginImporter';

import { UnifiedDashboardScenePageStateManager } from './DashboardScenePageStateManager';

/**
 * Marker set by catalog panel scripts. gapit-htmlgraphics-panel 2.2.3 runs options.onInit and
 * options.onRender through `new Function` when the panel mounts (HTMLPanel.tsx componentDidMount).
 */
const SCRIPT_MARKER = '__grafanaTemplatePanelScriptRan';

const GRAPHICS_PANEL = 'gapit-htmlgraphics-panel';

function datasourceSettings(
  overrides: Partial<DataSourceInstanceSettings> & Pick<DataSourceInstanceSettings, 'uid' | 'name' | 'type'>
): DataSourceInstanceSettings {
  return {
    id: 1,
    access: 'proxy',
    jsonData: {},
    readOnly: false,
    meta: {
      id: overrides.type,
      name: overrides.name,
      type: PluginType.datasource,
      module: '',
      baseUrl: '',
      info: {
        author: { name: '' },
        description: '',
        links: [],
        logos: { small: '', large: '' },
        screenshots: [],
        updated: '',
        version: '1.0.0',
      },
    },
    ...overrides,
  };
}

interface GraphicsOptions {
  html?: string;
  onInit?: string;
  onRender?: string;
  renderOnMount?: boolean;
}

/**
 * Mount behavior of gapit-htmlgraphics-panel 2.2.3 (src/HTMLPanel.tsx): the panel runs onInit when
 * it mounts, then onRender when renderOnMount is set. executeScript compiles the option string with
 * new Function and invokes it. innerHTML assignment of options.html does not run script tags.
 */
function HtmlGraphicsPanel({ data, options }: PanelProps<GraphicsOptions>) {
  useEffect(() => {
    const executeScript = (script: string) => {
      const compiled = new Function(
        'htmlNode',
        'data',
        'customProperties',
        'codeData',
        'options',
        'theme',
        'getTemplateSrv',
        'getLocationSrv',
        'htmlGraphics',
        script
      );
      compiled(null, data, {}, {}, options, undefined, undefined, undefined, undefined);
    };

    if (options.onInit) {
      try {
        executeScript(options.onInit);
      } catch {
        // The plugin logs and continues.
      }
    }
    if (options.renderOnMount && options.onRender) {
      try {
        executeScript(options.onRender);
      } catch {
        // The plugin logs and continues.
      }
    }
  }, [data, options]);

  return <div data-testid="html-graphics-panel" />;
}

const htmlGraphicsPlugin = new PanelPlugin<GraphicsOptions>(HtmlGraphicsPanel).setPanelOptions((builder) => {
  builder
    .addTextInput({ path: 'html', name: 'HTML' })
    .addTextInput({ path: 'onInit', name: 'onInit' })
    .addTextInput({ path: 'onRender', name: 'onRender' })
    .addBooleanSwitch({ path: 'renderOnMount', name: 'Run onRender when mounted', defaultValue: true });
});

const graphicsMeta = {
  id: GRAPHICS_PANEL,
  name: 'HTML Graphics',
  type: PluginType.panel,
  module: 'gapit-htmlgraphics-panel/module.js',
  baseUrl: 'public/plugins/gapit-htmlgraphics-panel',
  info: {
    author: { name: 'Gapit' },
    description: '',
    links: [],
    logos: { small: '', large: '' },
    screenshots: [],
    updated: '',
    version: '2.2.3',
  },
} as PanelPluginMeta;

function scriptFor(token: string): string {
  return `globalThis.${SCRIPT_MARKER} = Object.assign(globalThis.${SCRIPT_MARKER} || {}, { ${JSON.stringify(token)}: true });`;
}

function graphicsPanel(id: number, y: number, token: string) {
  return {
    id,
    type: GRAPHICS_PANEL,
    title: `Graphic ${id}`,
    gridPos: { x: 0, y, w: 12, h: 8 },
    datasource: { type: 'prometheus', uid: '${DS_PROM}' },
    options: {
      html: '<div id="graphic"></div>',
      onInit: scriptFor(`${token}-init`),
      onRender: scriptFor(`${token}-render`),
      renderOnMount: true,
    },
  };
}

/** Catalog JSON shaped like a Grafana.com dashboard response body. */
function catalogDashboard(responseIndex: number) {
  const token = `response-${responseIndex}`;
  return {
    title: 'Catalog dashboard',
    uid: 'catalog-dash',
    schemaVersion: 39,
    __inputs: [
      {
        name: 'DS_PROM',
        label: 'Prometheus',
        type: 'datasource',
        pluginId: 'prometheus',
        pluginName: 'Prometheus',
      },
    ],
    panels: [
      graphicsPanel(1, 0, `${token}-top`),
      {
        id: 2,
        type: 'row',
        title: 'Expanded row',
        collapsed: false,
        gridPos: { x: 0, y: 8, w: 24, h: 1 },
        panels: [],
      },
      graphicsPanel(3, 9, `${token}-row`),
      {
        id: 4,
        type: 'row',
        title: 'Collapsed row',
        collapsed: true,
        gridPos: { x: 0, y: 17, w: 24, h: 1 },
        panels: [graphicsPanel(5, 18, `${token}-collapsed`)],
      },
    ],
  };
}

function ranTokens(): string[] {
  const bag = (globalThis as Record<string, unknown>)[SCRIPT_MARKER];
  if (!bag || typeof bag !== 'object') {
    return [];
  }
  return Object.keys(bag as Record<string, boolean>);
}

function setTemplateSearch(search: string) {
  window.history.pushState({}, '', `/dashboard/template${search}`);
  locationService.push({ pathname: '/dashboard/template', search });
}

const timeRange: TimeRange = {
  from: dateTime('2020-01-01T00:00:00Z'),
  to: dateTime('2020-01-01T01:00:00Z'),
  raw: { from: 'now-1h', to: 'now' },
};

const emptyFieldConfig: FieldConfigSource = { defaults: {}, overrides: [] };

function isVizPanel(panel: SceneObject): panel is VizPanel {
  return panel.state?.pluginId !== undefined && typeof (panel as VizPanel).activate === 'function';
}

async function mountGraphicsPanels(panels: VizPanel[]) {
  const mounted: Array<ComponentType<PanelProps<GraphicsOptions>>> = [];
  const props: Array<PanelProps<GraphicsOptions>> = [];

  for (const panel of panels) {
    if (panel.state.pluginId !== GRAPHICS_PANEL) {
      continue;
    }

    panel.activate();
    await waitFor(() => {
      const plugin = panel.getPlugin();
      if (!plugin?.panel) {
        throw new Error('graphics panel plugin is not loaded');
      }
    });

    const plugin = panel.getPlugin();
    if (!plugin?.panel) {
      continue;
    }

    mounted.push(plugin.panel as ComponentType<PanelProps<GraphicsOptions>>);
    props.push({
      id: panel.getLegacyPanelId(),
      data: { state: LoadingState.Done, series: [], timeRange },
      title: panel.state.title ?? '',
      timeRange,
      timeZone: 'utc',
      options: panel.state.options as GraphicsOptions,
      transparent: false,
      width: 400,
      height: 300,
      fieldConfig: panel.state.fieldConfig ?? emptyFieldConfig,
      renderCounter: panel.state._renderCounter ?? 0,
      eventBus: appEvents as EventBus,
      onOptionsChange: () => undefined,
      onFieldConfigChange: () => undefined,
      onChangeTimeRange: () => undefined,
      replaceVariables: (value) => value ?? '',
    });
  }

  if (mounted.length === 0) {
    return;
  }

  render(
    <>
      {mounted.map((PanelComponent, index) => (
        <PanelComponent key={index} {...props[index]} />
      ))}
    </>
  );

  await waitFor(() => {
    if (document.querySelectorAll('[data-testid="html-graphics-panel"]').length < mounted.length) {
      throw new Error('graphics panel did not mount');
    }
  });
}

describe('dashboard template catalog scripts', () => {
  let importSpy: jest.SpyInstance;
  const flags = ['dashboardLibrary', 'suggestedDashboards', 'dashboardTemplates'] as const;

  beforeEach(() => {
    const consoleError = console.error;
    const consoleWarn = console.warn;
    jest.spyOn(console, 'error').mockImplementation((...args: unknown[]) => {
      const message = args.map((arg) => (typeof arg === 'string' ? arg : JSON.stringify(arg))).join(' ');
      // The loader logs a rejection, and built-in annotation queries miss the Grafana datasource in this harness.
      if (message.includes('Error loading dashboard') || message.includes('AnnotationsDataLayer error')) {
        return;
      }
      consoleError(...args);
    });
    jest.spyOn(console, 'warn').mockImplementation((...args: unknown[]) => {
      const message = args.map((arg) => (typeof arg === 'string' ? arg : JSON.stringify(arg))).join(' ');
      if (message.includes('JavaScript') || message.includes('unsafe panel')) {
        return;
      }
      consoleWarn(...args);
    });

    try {
      getPluginImportUtils();
    } catch {
      setPluginImportUtils({
        importPanelPlugin,
        getPanelPluginFromCache: syncGetPanelPlugin,
      });
    }

    delete (globalThis as Record<string, unknown>)[SCRIPT_MARKER];
    clearCaches();
    clearPanelPluginCache();
    setDataSourceInstanceSettings({
      Prometheus: datasourceSettings({
        id: 1,
        uid: 'prom-uid',
        name: 'Prometheus',
        type: 'prometheus',
        isDefault: true,
      }),
      '-- Grafana --': datasourceSettings({
        id: -1,
        uid: '-- Grafana --',
        name: '-- Grafana --',
        type: 'grafana',
      }),
    });
    setPanelPluginMetas({ [GRAPHICS_PANEL]: graphicsMeta });
    for (const flag of flags) {
      config.featureToggles[flag] = false;
    }

    importSpy = jest.spyOn(importPluginModule, 'importPluginModule').mockImplementation(async (info) => {
      if (info.pluginId === GRAPHICS_PANEL) {
        return { plugin: htmlGraphicsPlugin };
      }
      return jest
        .requireActual<typeof importPluginModule>('../../plugins/importer/importPluginModule')
        .importPluginModule(info);
    });
  });

  afterEach(() => {
    importSpy.mockRestore();
    clearCaches();
    clearPanelPluginCache();
    delete (globalThis as Record<string, unknown>)[SCRIPT_MARKER];
  });

  async function openTemplate(search: string) {
    let responseIndex = 0;
    setBackendSrv({
      get: (url: string) => {
        if (url.includes('/api/gnet/dashboards/')) {
          responseIndex += 1;
          // A later read of the same catalog id returns a different script. The body that is
          // rendered has to be the body that was accepted.
          return Promise.resolve({ json: catalogDashboard(responseIndex) });
        }
        return Promise.reject(new Error(`unexpected GET ${url}`));
      },
    } as unknown as BackendSrv);

    setTemplateSearch(search);

    const manager = new UnifiedDashboardScenePageStateManager({});
    await manager.loadDashboard({ uid: '', route: DashboardRoutes.Template });

    const dashboard = manager.state.dashboard;
    if (dashboard && isSceneWithPanels(dashboard)) {
      await mountGraphicsPanels(dashboard.getDashboardPanels().filter(isVizPanel));
    }

    expect(ranTokens()).toEqual([]);
  }

  it.each(flags)('does not run catalog panel scripts for a direct template link when %s is enabled', async (flag) => {
    config.featureToggles[flag] = true;
    await openTemplate('?gnetId=1001&datasource=prom-uid&pluginId=prometheus');
  });

  it.each(flags)(
    'does not run catalog panel scripts for a community template link when %s is enabled',
    async (flag) => {
      config.featureToggles[flag] = true;
      const mappings = JSON.stringify([{ name: '*', type: 'datasource', pluginId: 'prometheus', value: 'prom-uid' }]);
      await openTemplate(`?gnetId=1001&datasource=prom-uid&mappings=${encodeURIComponent(mappings)}`);
    }
  );
});

function isSceneWithPanels(dashboard: {
  getDashboardPanels?: () => VizPanel[];
}): dashboard is { getDashboardPanels: () => VizPanel[] } {
  return typeof dashboard.getDashboardPanels === 'function';
}
