import {
  MappingType,
  type PanelPlugin,
  type PanelPluginMeta,
  standardEditorsRegistry,
  standardFieldConfigEditorRegistry,
} from '@grafana/data';
import { getPanelPlugin } from '@grafana/data/test';
import { setPluginImportUtils } from '@grafana/runtime';
import { type VizPanel } from '@grafana/scenes';
import { defaultPanelSpec, type Spec as DashboardV2Spec } from '@grafana/schema/apis/dashboard.grafana.app/v2';
import { getAllOptionEditors, getAllStandardFieldConfigs } from 'app/core/components/OptionsUI/registry';
import { transformSaveModelToScene } from 'app/features/dashboard-scene/serialization/transformSaveModelToScene';
import { dashboardSceneGraph } from 'app/features/dashboard-scene/utils/dashboardSceneGraph';
import { getTestDashboardSceneFromSaveModel } from 'app/features/dashboard-scene/utils/test-utils';
import { type DashboardDTO } from 'app/types/dashboard';

import pluginMetaJson from './plugin.json';

// Field-config registration touches the standard editor registries when the panel module loads.
standardEditorsRegistry.setInit(getAllOptionEditors);
standardFieldConfigEditorRegistry.setInit(getAllStandardFieldConfigs);

const ATTACKER_TEXT = 'session-marker';
const ATTACKER_COLOR = '#a10000';
const SAFE_VALUE = 'ok';
const SAFE_TEXT = 'Healthy';
const SAFE_COLOR_KEY = 'up';
const SAFE_COLOR = '#00ff00';

let stateTimelinePlugin: PanelPlugin | undefined;

function loadStateTimelinePlugin(): PanelPlugin {
  if (!stateTimelinePlugin) {
    // The panel module registers timelinePanelChangedHandler via setPanelChangeHandler.
    // Plugin meta is attached by the panel importer after the module loads; mirror that
    // with the plugin.json this panel ships so VizPanel can read meta.info.
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const loaded = require('./module').plugin as PanelPlugin;
    const migrate = loaded.onPanelTypeChanged?.bind(loaded);
    // expandColorMappings throws after the prototype write, while walking inherited keys.
    // Keep that write observable instead of rejecting the plugin-load promise.
    loaded.onPanelTypeChanged = (panel, prevPluginId, prevOptions, prevFieldConfig) => {
      try {
        return migrate?.(panel, prevPluginId, prevOptions, prevFieldConfig) ?? {};
      } catch {
        return panel.options ?? {};
      }
    };
    loaded.meta = pluginMetaJson as unknown as PanelPluginMeta;
    stateTimelinePlugin = loaded;
  }
  return stateTimelinePlugin;
}

setPluginImportUtils({
  importPanelPlugin: async (id: string) => {
    return id === 'state-timeline' ? loadStateTimelinePlugin() : getPanelPlugin({ id });
  },
  getPanelPluginFromCache: (id: string) => {
    return id === 'state-timeline' ? loadStateTimelinePlugin() : undefined;
  },
});

function scrubSharedObjects() {
  const prototype = Object.prototype as { text?: unknown; color?: unknown };
  const objectConstructor = Object as { text?: unknown; color?: unknown };
  delete prototype.text;
  delete prototype.color;
  delete objectConstructor.text;
  delete objectConstructor.color;
}

function readMissingField(key: 'text' | 'color'): unknown {
  const fresh: Record<string, unknown> = {};
  return fresh[key];
}

function readConstructorField(key: 'text' | 'color'): unknown {
  const fresh: { constructor: Record<string, unknown> } = {};
  return fresh.constructor[key];
}

function persisted<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function savedDiscreteDashboard(panel: Record<string, unknown>): DashboardDTO {
  const dashboard = {
    uid: 'discrete-proto',
    title: 'Crafted discrete panel',
    schemaVersion: 42,
    time: { from: 'now-6h', to: 'now' },
    annotations: {
      list: [
        {
          datasource: { uid: '-- Grafana --', type: 'grafana' },
          name: 'Annotations & Alerts',
          type: 'dashboard',
          enable: false,
          hide: true,
          builtIn: 1,
        },
      ],
    },
    panels: [
      {
        id: 1,
        type: 'natel-discrete-panel',
        title: 'States',
        gridPos: { x: 0, y: 0, h: 8, w: 12 },
        targets: [{ refId: 'A' }],
        ...panel,
      },
    ],
  };

  return {
    dashboard: persisted(dashboard),
    meta: { canEdit: false, canSave: false },
  };
}

function valueMapOptions(panel: VizPanel): Record<string, { text?: string; color?: string }> {
  const mappings = panel.state.fieldConfig?.defaults?.mappings ?? [];
  const valueMap = mappings.find((mapping) => mapping.type === MappingType.ValueToText);
  if (!valueMap || valueMap.type !== MappingType.ValueToText) {
    throw new Error('state timeline migration did not build a value map');
  }
  return valueMap.options;
}

function activatePanel(panel: VizPanel) {
  return panel.activate();
}

describe('state timeline discrete-panel migration', () => {
  let deactivate: (() => void) | undefined;

  beforeEach(() => {
    scrubSharedObjects();
  });

  afterEach(() => {
    deactivate?.();
    deactivate = undefined;
    scrubSharedObjects();
  });

  function openSavedV1Panel(panel: Record<string, unknown>): VizPanel {
    const scene = transformSaveModelToScene(savedDiscreteDashboard(panel));
    const [vizPanel] = dashboardSceneGraph.getVizPanels(scene);
    if (!vizPanel) {
      throw new Error('dashboard scene did not build a panel');
    }
    deactivate = activatePanel(vizPanel);
    return vizPanel;
  }

  function openSavedV2Panel(originalOptions: Record<string, unknown>): VizPanel {
    const panel = defaultPanelSpec();
    panel.id = 1;
    panel.title = 'States';
    panel.vizConfig.group = 'state-timeline';
    panel.vizConfig.spec.options = {
      __angularMigration: persisted({
        autoMigrateFrom: 'natel-discrete-panel',
        originalOptions,
      }),
    };

    const scene = getTestDashboardSceneFromSaveModel({
      annotations: [
        {
          kind: 'AnnotationQuery',
          spec: {
            query: {
              kind: 'DataQuery',
              version: '',
              group: 'grafana',
              datasource: { name: '-- Grafana --' },
              spec: {},
            },
            name: 'Annotations & Alerts',
            iconColor: 'red',
            enable: false,
            hide: true,
            builtIn: true,
          },
        },
      ],
      elements: {
        'panel-1': {
          kind: 'Panel',
          spec: panel,
        },
      },
    } as Partial<DashboardV2Spec>);
    const [vizPanel] = dashboardSceneGraph.getVizPanels(scene);
    if (!vizPanel) {
      throw new Error('v2 dashboard scene did not build a panel');
    }
    deactivate = activatePanel(vizPanel);
    return vizPanel;
  }

  it('does not publish a saved value-map text onto other objects when the value is __proto__', () => {
    const panel = openSavedV1Panel({
      valueMaps: [
        { value: SAFE_VALUE, text: SAFE_TEXT },
        { value: '__proto__', text: ATTACKER_TEXT },
      ],
    });

    expect(readMissingField('text')).toBeUndefined();
    expect(Object.prototype.hasOwnProperty('text')).toBe(false);
    expect(valueMapOptions(panel)[SAFE_VALUE]?.text).toBe(SAFE_TEXT);
  });

  it('does not publish a saved value-map text onto the object constructor when the value is constructor', () => {
    const panel = openSavedV1Panel({
      valueMaps: [
        { value: SAFE_VALUE, text: SAFE_TEXT },
        { value: 'constructor', text: ATTACKER_TEXT },
      ],
    });

    expect(readMissingField('text')).toBeUndefined();
    expect(readConstructorField('text')).toBeUndefined();
    expect(Object.hasOwnProperty('text')).toBe(false);
    expect(valueMapOptions(panel)[SAFE_VALUE]?.text).toBe(SAFE_TEXT);
  });

  it('does not let a saved color-map key replace the value map prototype', () => {
    const panel = openSavedV1Panel({
      colorMaps: [
        { text: SAFE_COLOR_KEY, color: SAFE_COLOR },
        { text: '__proto__', color: ATTACKER_COLOR },
      ],
    });

    const options = valueMapOptions(panel);
    expect(options[SAFE_COLOR_KEY]?.color).toBe(SAFE_COLOR);
    expect(Object.getPrototypeOf(options)?.color).not.toBe(ATTACKER_COLOR);
    expect(readMissingField('color')).toBeUndefined();
    expect(readMissingField('text')).toBeUndefined();
  });

  it('does not publish a saved value-map text when a v2 dashboard carries the discrete panel', () => {
    const panel = openSavedV2Panel({
      valueMaps: [
        { value: SAFE_VALUE, text: SAFE_TEXT },
        { value: '__proto__', text: ATTACKER_TEXT },
      ],
    });

    expect(readMissingField('text')).toBeUndefined();
    expect(Object.prototype.hasOwnProperty('text')).toBe(false);
    expect(valueMapOptions(panel)[SAFE_VALUE]?.text).toBe(SAFE_TEXT);
  });
});
