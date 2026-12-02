import { waitFor } from '@testing-library/react';

import {
  type AlertPayload,
  AppEvents,
  type DataSourceApi,
  type DataSourceRef,
  type DataSourceSrv,
} from '@grafana/data';
import { getPanelPlugin } from '@grafana/data/test';
import { setDataSourceSrv, setPluginImportUtils } from '@grafana/runtime';
import {
  CustomVariable,
  SceneCanvasText,
  SceneGridItem,
  SceneGridLayout,
  SceneGridRow,
  SceneObjectBase,
  SceneTimeRange,
  SceneVariableSet,
  VizPanel,
} from '@grafana/scenes';
import { type DashboardDataDTO } from '@grafana/schema';
import { appEvents } from 'app/core/app_events';
import { PanelModel } from 'app/features/dashboard/state/PanelModel';
import { ALL_VARIABLE_TEXT, ALL_VARIABLE_VALUE } from 'app/features/variables/constants';

import { getDashboardModel } from '../../../../../test/helpers/getDashboardModel';
import { transformSaveModelToScene } from '../../serialization/transformSaveModelToScene';
import { DashboardScene } from '../DashboardScene';
import { AutoGridItem } from '../layout-auto-grid/AutoGridItem';
import { AutoGridLayout } from '../layout-auto-grid/AutoGridLayout';
import { AutoGridLayoutManager } from '../layout-auto-grid/AutoGridLayoutManager';
import { RowItem } from '../layout-rows/RowItem';
import { performRowRepeats } from '../layout-rows/RowItemRepeater';
import { RowsLayoutManager } from '../layout-rows/RowsLayoutManager';
import { TabItem } from '../layout-tabs/TabItem';
import { performTabRepeats } from '../layout-tabs/TabItemRepeater';
import { TabsLayoutManager } from '../layout-tabs/TabsLayoutManager';

import { type DashboardGridItem } from './DashboardGridItem';
import { DefaultGridLayoutManager } from './DefaultGridLayoutManager';
import { RowRepeaterBehavior } from './RowRepeaterBehavior';

jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  getPluginLinkExtensions: jest.fn().mockReturnValue({ extensions: [] }),
}));

setPluginImportUtils({
  importPanelPlugin: () => Promise.resolve(getPanelPlugin({})),
  getPanelPluginFromCache: () => undefined,
});

/**
 * Contract for a fix: one repeat may materialize at most this many panels
 * (the source panel plus its clones). 100 still covers the small repeats the
 * product already tests, and it stops a saved All value from allocating one
 * panel object per variable option.
 */
const MAX_REPEAT_PANELS = 100;
const OVER_LIMIT_OPTION_COUNT = 250;
// The legacy model cloneDeep's each repeated panel. A list just past the cap still
// proves there is no cap, without building a graph large enough to blow the clone stack.
const LEGACY_OVER_LIMIT_OPTION_COUNT = 101;
const ITEM_HEIGHT = 10;

describe('repeat panel limit', () => {
  describe('saved dashboard opened by a viewer', () => {
    it('repeats every value when All expands to fewer values than the cap', () => {
      const warnings = captureNotices();
      const clones = spyClones();
      const { repeater, below } = openSavedDashboard({
        optionCount: 3,
        repeatDirection: 'v',
        value: ALL_VARIABLE_VALUE,
      });

      expect(panelCount(repeater)).toBe(3);
      expect(clones.of(repeater.state.body)).toBe(2);
      expect(repeater.state.height).toBe(3 * ITEM_HEIGHT);
      expect(below.state.y).toBe(3 * ITEM_HEIGHT);
      expect(localValue(repeater.state.body)).toBe('v0');
      expect(limitNotices(warnings.messages)).toEqual([]);

      warnings.stop();
      clones.restore();
    });

    it('caps vertical All repeats from a custom variable and warns', () => {
      const warnings = captureNotices();
      const clones = spyClones();
      const { repeater, below } = openSavedDashboard({
        optionCount: OVER_LIMIT_OPTION_COUNT,
        repeatDirection: 'v',
        value: ALL_VARIABLE_VALUE,
      });

      expect(panelCount(repeater)).toBe(MAX_REPEAT_PANELS);
      expect(clones.of(repeater.state.body)).toBe(MAX_REPEAT_PANELS - 1);
      expect(repeater.state.height).toBe(MAX_REPEAT_PANELS * ITEM_HEIGHT);
      expect(below.state.y).toBe(MAX_REPEAT_PANELS * ITEM_HEIGHT);
      expect(materializedValues(repeater)).toEqual(optionValues(MAX_REPEAT_PANELS));
      expect(limitNotices(warnings.messages).length).toBeGreaterThan(0);

      warnings.stop();
      clones.restore();
    });

    it('caps horizontal All repeats and the rows added for max per row', () => {
      const warnings = captureNotices();
      const clones = spyClones();
      const { repeater, below } = openSavedDashboard({
        optionCount: OVER_LIMIT_OPTION_COUNT,
        repeatDirection: 'h',
        maxPerRow: 4,
        value: ALL_VARIABLE_VALUE,
      });
      const cappedHeight = Math.ceil(MAX_REPEAT_PANELS / 4) * ITEM_HEIGHT;

      expect(panelCount(repeater)).toBe(MAX_REPEAT_PANELS);
      expect(clones.of(repeater.state.body)).toBe(MAX_REPEAT_PANELS - 1);
      expect(repeater.state.height).toBe(cappedHeight);
      expect(below.state.y).toBe(cappedHeight);
      expect(limitNotices(warnings.messages).length).toBeGreaterThan(0);

      warnings.stop();
      clones.restore();
    });

    it('caps All when the saved value is the multi-value array form', () => {
      const warnings = captureNotices();
      const { repeater } = openSavedDashboard({
        optionCount: OVER_LIMIT_OPTION_COUNT,
        repeatDirection: 'v',
        value: [ALL_VARIABLE_VALUE],
      });

      expect(panelCount(repeater)).toBe(MAX_REPEAT_PANELS);
      expect(materializedValues(repeater)).toEqual(optionValues(MAX_REPEAT_PANELS));
      expect(limitNotices(warnings.messages).length).toBeGreaterThan(0);
      warnings.stop();
    });

    it('caps a repeat saved with every option selected, without using All', () => {
      const warnings = captureNotices();
      const selected = optionValues(OVER_LIMIT_OPTION_COUNT);
      const { repeater } = openSavedDashboard({
        optionCount: OVER_LIMIT_OPTION_COUNT,
        repeatDirection: 'v',
        value: selected,
        includeAll: false,
      });

      expect(panelCount(repeater)).toBe(MAX_REPEAT_PANELS);
      expect(materializedValues(repeater)).toEqual(optionValues(MAX_REPEAT_PANELS));
      expect(limitNotices(warnings.messages).length).toBeGreaterThan(0);
      warnings.stop();
    });

    it('caps All repeats fed by a query variable', async () => {
      const warnings = captureNotices();
      const clones = spyClones();
      const datasource = legacyDatasource(optionValues(OVER_LIMIT_OPTION_COUNT));
      setDataSourceSrv(datasourceSrv(datasource));

      const scene = transformSaveModelToScene({
        dashboard: dashboardJson({
          optionCount: OVER_LIMIT_OPTION_COUNT,
          repeatDirection: 'v',
          value: ALL_VARIABLE_VALUE,
          variableType: 'query',
        }),
        meta: {},
      });
      const { repeater } = gridItems(scene);
      scene.state.$variables?.activate();

      await waitFor(() => {
        const variable = scene.state.$variables?.state.variables[0] as CustomVariable;
        expect(variable.state.loading).toBe(false);
        expect(variable.state.options).toHaveLength(OVER_LIMIT_OPTION_COUNT);
      });
      repeater.performRepeat();
      expect(panelCount(repeater)).toBe(MAX_REPEAT_PANELS);
      expect(clones.of(repeater.state.body)).toBe(MAX_REPEAT_PANELS - 1);
      expect(repeater.state.height).toBe(MAX_REPEAT_PANELS * ITEM_HEIGHT);
      expect(materializedValues(repeater)).toEqual(optionValues(MAX_REPEAT_PANELS));
      expect(limitNotices(warnings.messages).length).toBeGreaterThan(0);

      warnings.stop();
      clones.restore();
    });
  });

  describe('other repeat layouts', () => {
    it('caps auto-grid repeats of a custom variable set to All', () => {
      const warnings = captureNotices();
      const variable = customVariable(OVER_LIMIT_OPTION_COUNT);
      const panel = new VizPanel({ key: 'panel-1', title: 'Panel', pluginId: 'text' });
      const item = new AutoGridItem({ body: panel, variableName: 'server' });
      const scene = new DashboardScene({
        $timeRange: new SceneTimeRange({ from: 'now-6h', to: 'now' }),
        $variables: new SceneVariableSet({ variables: [variable] }),
        body: new AutoGridLayoutManager({ layout: new AutoGridLayout({ children: [item] }) }),
      });
      scene.state.$variables?.activate();
      const clones = spyClones();
      item.performRepeat();

      expect(panelCount(item)).toBe(MAX_REPEAT_PANELS);
      expect(clones.of(panel)).toBe(MAX_REPEAT_PANELS - 1);
      expect(limitNotices(warnings.messages).length).toBeGreaterThan(0);
      warnings.stop();
      clones.restore();
    });

    it('caps legacy grid row repeats', () => {
      const warnings = captureNotices();
      const variable = customVariable(OVER_LIMIT_OPTION_COUNT);
      const repeatBehavior = new RowRepeaterBehavior({ variableName: 'server' });
      const row = new SceneGridRow({
        key: 'row-1',
        x: 0,
        y: 0,
        width: 24,
        height: 1,
        $behaviors: [repeatBehavior],
        children: [
          new SceneGridItem({
            key: 'grid-item-1',
            x: 0,
            y: 1,
            width: 24,
            height: 5,
            body: new SceneCanvasText({ key: 'canvas-1', text: 'inside' }),
          }),
        ],
      });
      const grid = new SceneGridLayout({ children: [row] });
      const scene = new DashboardScene({
        $timeRange: new SceneTimeRange({ from: 'now-6h', to: 'now' }),
        $variables: new SceneVariableSet({ variables: [variable] }),
        body: new DefaultGridLayoutManager({ grid }),
      });
      scene.state.$variables?.activate();
      const clones = spyClones();
      repeatBehavior.performRepeat();

      const rows = grid.state.children.filter((child) => child instanceof SceneGridRow);
      expect(rows).toHaveLength(MAX_REPEAT_PANELS);
      expect(clones.of(row)).toBe(MAX_REPEAT_PANELS - 1);
      expect(limitNotices(warnings.messages).length).toBeGreaterThan(0);
      warnings.stop();
      clones.restore();
    });

    it('caps rows-layout repeats', () => {
      const warnings = captureNotices();
      const variable = customVariable(OVER_LIMIT_OPTION_COUNT);
      const row = new RowItem({
        key: 'row-1',
        title: 'Row',
        repeatByVariable: 'server',
        layout: new DefaultGridLayoutManager({ grid: new SceneGridLayout({ children: [] }) }),
      });
      const scene = new DashboardScene({
        $timeRange: new SceneTimeRange({ from: 'now-6h', to: 'now' }),
        $variables: new SceneVariableSet({ variables: [variable] }),
        body: new RowsLayoutManager({ rows: [row] }),
      });
      scene.state.$variables?.activate();
      const clones = spyClones();
      performRowRepeats(variable, row, false);

      expect((row.state.repeatedRows?.length ?? 0) + 1).toBe(MAX_REPEAT_PANELS);
      expect(clones.of(row)).toBe(MAX_REPEAT_PANELS - 1);
      expect(limitNotices(warnings.messages).length).toBeGreaterThan(0);
      warnings.stop();
      clones.restore();
    });

    it('caps tabs-layout repeats', () => {
      const warnings = captureNotices();
      const variable = customVariable(OVER_LIMIT_OPTION_COUNT);
      const tab = new TabItem({
        key: 'tab-1',
        title: 'Tab',
        repeatByVariable: 'server',
        layout: new DefaultGridLayoutManager({ grid: new SceneGridLayout({ children: [] }) }),
      });
      const scene = new DashboardScene({
        $timeRange: new SceneTimeRange({ from: 'now-6h', to: 'now' }),
        $variables: new SceneVariableSet({ variables: [variable] }),
        body: new TabsLayoutManager({ tabs: [tab] }),
      });
      scene.state.$variables?.activate();
      const clones = spyClones();
      performTabRepeats(variable, tab, false);

      expect((tab.state.repeatedTabs?.length ?? 0) + 1).toBe(MAX_REPEAT_PANELS);
      expect(clones.of(tab)).toBe(MAX_REPEAT_PANELS - 1);
      expect(limitNotices(warnings.messages).length).toBeGreaterThan(0);
      warnings.stop();
      clones.restore();
    });
  });

  describe('legacy dashboard model repeats', () => {
    it('repeats a short explicit selection', () => {
      const dashboard = legacyDashboard({ optionCount: 3, all: false, kind: 'panel' });
      dashboard.processRepeats();
      expect(dashboard.panels).toHaveLength(3);
    });

    it('caps panel repeats when the variable value is All', () => {
      const warnings = captureNotices();
      const dashboard = legacyDashboard({ optionCount: LEGACY_OVER_LIMIT_OPTION_COUNT, all: true, kind: 'panel' });
      const saveModelCalls = countSaveModelCalls(() => dashboard.processRepeats());

      expect(dashboard.panels).toHaveLength(MAX_REPEAT_PANELS);
      expect(saveModelCalls).toBe(MAX_REPEAT_PANELS - 1);
      expect(limitNotices(warnings.messages).length).toBeGreaterThan(0);
      warnings.stop();
    });

    it('caps collapsed row repeats when the variable value is All', () => {
      const warnings = captureNotices();
      const dashboard = legacyDashboard({ optionCount: LEGACY_OVER_LIMIT_OPTION_COUNT, all: true, kind: 'row' });
      const saveModelCalls = countSaveModelCalls(() => dashboard.processRepeats());

      const rows = dashboard.panels.filter((panel) => panel.type === 'row');
      expect(rows).toHaveLength(MAX_REPEAT_PANELS);
      expect(saveModelCalls).toBe(MAX_REPEAT_PANELS - 1);
      expect(limitNotices(warnings.messages).length).toBeGreaterThan(0);
      warnings.stop();
    });
  });
});

function optionValues(count: number): string[] {
  return Array.from({ length: count }, (_, index) => `v${index}`);
}

function customVariable(optionCount: number) {
  return new CustomVariable({
    name: 'server',
    query: optionValues(optionCount).join(','),
    value: ALL_VARIABLE_VALUE,
    text: ALL_VARIABLE_TEXT,
    isMulti: true,
    includeAll: true,
  });
}

interface OpenOptions {
  optionCount: number;
  repeatDirection: 'h' | 'v';
  value: string | string[];
  maxPerRow?: number;
  includeAll?: boolean;
  variableType?: 'custom' | 'query';
}

function openSavedDashboard(options: OpenOptions) {
  const scene = transformSaveModelToScene({
    dashboard: dashboardJson(options),
    meta: {},
  });
  const items = gridItems(scene);
  // Variable activation is what a viewer triggers on dashboard load. Repeating
  // then runs the same DashboardGridItem.performRepeat the grid calls once the
  // variable has options, without starting panel queries.
  scene.state.$variables?.activate();
  items.repeater.performRepeat();
  return items;
}

function dashboardJson(options: OpenOptions): DashboardDataDTO {
  const values = optionValues(options.optionCount);
  const includeAll = options.includeAll !== false;
  const variable =
    options.variableType === 'query'
      ? {
          name: 'server',
          type: 'query' as const,
          datasource: { type: 'test', uid: 'test-ds' },
          query: 'label_values',
          refresh: 1,
          includeAll,
          multi: true,
          current: { text: ALL_VARIABLE_TEXT, value: options.value, selected: true },
          options: [],
        }
      : {
          name: 'server',
          type: 'custom' as const,
          query: values.join(','),
          includeAll,
          multi: true,
          current: {
            text: includeAll ? ALL_VARIABLE_TEXT : values.join(', '),
            value: options.value,
            selected: true,
          },
          options: [],
        };

  const dashboard = {
    schemaVersion: 39,
    title: 'Repeated',
    timezone: 'browser',
    time: { from: 'now-6h', to: 'now' },
    annotations: { list: [] },
    templating: { list: [variable] },
    panels: [
      {
        id: 1,
        type: 'text',
        title: 'Repeated',
        gridPos: { x: 0, y: 0, h: ITEM_HEIGHT, w: 24 },
        repeat: 'server',
        repeatDirection: options.repeatDirection,
        maxPerRow: options.maxPerRow,
        options: { content: 'panel', mode: 'markdown' },
      },
      {
        id: 2,
        type: 'text',
        title: 'Below',
        gridPos: { x: 0, y: ITEM_HEIGHT, h: 8, w: 24 },
        options: { content: 'below', mode: 'markdown' },
      },
    ],
  };

  return dashboard as DashboardDataDTO;
}

function gridItems(scene: DashboardScene) {
  const layout = scene.state.body as DefaultGridLayoutManager;
  const repeater = layout.state.grid.state.children[0] as DashboardGridItem;
  const below = layout.state.grid.state.children[1] as DashboardGridItem;
  return { scene, repeater, below };
}

function panelCount(item: { state: { repeatedPanels?: unknown[] } }) {
  return (item.state.repeatedPanels?.length ?? 0) + 1;
}

function localValue(panel: VizPanel) {
  return panel.state.$variables?.state.variables[0].getValue();
}

function materializedValues(repeater: DashboardGridItem) {
  const panels = [repeater.state.body, ...(repeater.state.repeatedPanels ?? [])];
  return panels.map((panel) => localValue(panel));
}

function captureNotices() {
  const messages: string[] = [];
  const handler = (payload?: AlertPayload) => {
    if (!payload) {
      return;
    }
    messages.push(payload.filter((part) => part != null && part !== '').join(' '));
  };
  appEvents.on(AppEvents.alertWarning, handler);
  appEvents.on(AppEvents.alertInfo, handler);
  return {
    messages,
    stop() {
      appEvents.off(AppEvents.alertWarning, handler);
      appEvents.off(AppEvents.alertInfo, handler);
    },
  };
}

function limitNotices(messages: string[]) {
  return messages.filter((message) => message.includes(String(MAX_REPEAT_PANELS)) && /repeat/i.test(message));
}

function spyClones() {
  const spy = jest.spyOn(SceneObjectBase.prototype, 'clone');
  return {
    of(source: object) {
      return spy.mock.instances.filter((instance) => instance === source).length;
    },
    restore() {
      spy.mockRestore();
    },
  };
}

function legacyDatasource(values: string[]): DataSourceApi {
  return {
    name: 'test',
    type: 'test',
    uid: 'test-ds',
    id: 1,
    meta: {} as DataSourceApi['meta'],
    metricFindQuery: async () => values.map((value) => ({ text: value, value })),
  } as DataSourceApi;
}

function datasourceSrv(datasource: DataSourceApi): DataSourceSrv {
  return {
    get: async () => datasource,
    getInstanceSettings: (ref: DataSourceRef | string | null | undefined) => {
      const uid = typeof ref === 'string' ? ref : ref?.uid;
      if (uid && uid !== 'test-ds') {
        return undefined;
      }
      return { uid: 'test-ds', type: 'test', name: 'test', meta: datasource.meta, id: 1 };
    },
    getList: () => [],
    reload: async () => {},
    registerRuntimeDataSource: () => {},
  } as DataSourceSrv;
}

function countSaveModelCalls(run: () => void) {
  const original = PanelModel.prototype.getSaveModel;
  let calls = 0;
  PanelModel.prototype.getSaveModel = function (this: PanelModel) {
    calls += 1;
    return original.call(this);
  };
  try {
    run();
  } finally {
    PanelModel.prototype.getSaveModel = original;
  }
  return calls;
}

function legacyDashboard(options: { optionCount: number; all: boolean; kind: 'panel' | 'row' }) {
  const values = optionValues(options.optionCount);
  const variableOptions = options.all
    ? [
        { text: ALL_VARIABLE_TEXT, value: ALL_VARIABLE_VALUE, selected: false },
        ...values.map((value) => ({ text: value, value, selected: false })),
      ]
    : values.map((value) => ({ text: value, value, selected: true }));
  const current = options.all
    ? { text: ALL_VARIABLE_TEXT, value: ALL_VARIABLE_VALUE }
    : { text: values.join(', '), value: values };

  const panels =
    options.kind === 'row'
      ? [
          {
            id: 1,
            type: 'row',
            repeat: 'server',
            collapsed: true,
            gridPos: { x: 0, y: 0, h: 1, w: 24 },
            panels: [{ id: 2, type: 'text', gridPos: { x: 0, y: 1, h: ITEM_HEIGHT, w: 24 } }],
          },
        ]
      : [
          {
            id: 1,
            type: 'text',
            repeat: 'server',
            repeatDirection: 'v',
            gridPos: { x: 0, y: 0, h: ITEM_HEIGHT, w: 24 },
          },
        ];

  return getDashboardModel({
    panels,
    templating: {
      list: [
        {
          name: 'server',
          type: 'custom',
          includeAll: options.all,
          multi: true,
          current,
          options: variableOptions,
        },
      ],
    },
  });
}
