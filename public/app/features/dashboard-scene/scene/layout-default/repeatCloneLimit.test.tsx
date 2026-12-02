import { getDashboardModel } from 'test/helpers/getDashboardModel';
import { render, screen, waitFor } from 'test/test-utils';

import { VariableRefresh } from '@grafana/data';
import { getPanelPlugin } from '@grafana/data/test';
import { setPluginImportUtils } from '@grafana/runtime';
import {
  CustomVariable,
  QueryVariable,
  SceneGridLayout,
  SceneGridRow,
  SceneVariableSet,
  type SceneObjectState,
  VizPanel,
} from '@grafana/scenes';
import { ALL_VARIABLE_TEXT, ALL_VARIABLE_VALUE } from 'app/features/variables/constants';

import { createV2RowsLayout, transformSaveModelToScene } from '../../serialization/transformSaveModelToScene';
import { activateFullSceneTree } from '../../utils/test-utils';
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

import { DashboardGridItem } from './DashboardGridItem';
import { DefaultGridLayoutManager } from './DefaultGridLayoutManager';
import { RowRepeaterBehavior } from './RowRepeaterBehavior';

jest.mock('@grafana/runtime', () => {
  const { of } = jest.requireActual('rxjs');
  return {
    ...jest.requireActual('@grafana/runtime'),
    setPluginExtensionGetter: jest.fn(),
    getPluginLinkExtensions: jest.fn().mockReturnValue({ extensions: [] }),
    getObservablePluginLinks: jest.fn(() => of([])),
  };
});

setPluginImportUtils({
  importPanelPlugin: (id: string) => Promise.resolve(getPanelPlugin({})),
  getPanelPluginFromCache: (id: string) => undefined,
});

/**
 * Variable repeaters must stop cloning after this many values. Fifteen values
 * still render in full, matching dashboards that already repeat a small list.
 * maxPerRow only wraps panel repeats; it is not this ceiling.
 */
const MAX_REPEATED_VALUES = 50;
const UNDER_LIMIT_COUNT = 15;
const OVER_LIMIT_COUNT = 200;

interface RepeatLimitCarrier {
  omittedRepeatValues?: number;
  repeatLimitMessage?: string;
}

function variableValues(count: number, prefix: string): string[] {
  return Array.from({ length: count }, (_, index) => `${prefix}-${index}`);
}

function assertMaterializedRepeat(input: string[], materialized: string[], carrier: RepeatLimitCarrier) {
  expect(materialized.length).toBeGreaterThan(0);
  expect(materialized.length).toBeLessThanOrEqual(MAX_REPEATED_VALUES);
  expect(materialized).toEqual(input.slice(0, materialized.length));

  const omitted = input.length - materialized.length;
  if (omitted === 0) {
    expect(carrier.omittedRepeatValues ?? 0).toBe(0);
    expect(carrier.repeatLimitMessage ?? '').toBe('');
    return;
  }

  expect(carrier.omittedRepeatValues).toBe(omitted);
  expect(carrier.repeatLimitMessage).toContain('not rendered');
  expect(carrier.repeatLimitMessage).toContain(String(omitted));
}

function readLimit(state: object): RepeatLimitCarrier {
  const record = state as SceneObjectState & RepeatLimitCarrier;
  return {
    omittedRepeatValues: record.omittedRepeatValues,
    repeatLimitMessage: record.repeatLimitMessage,
  };
}

function customVariable(name: string, values: string[], selectAll: boolean): CustomVariable {
  return new CustomVariable({
    name,
    query: values.join(','),
    value: selectAll ? ALL_VARIABLE_VALUE : values,
    text: selectAll ? ALL_VARIABLE_TEXT : values,
    isMulti: true,
    includeAll: selectAll,
    options: [],
  });
}

async function activate(scene: DashboardScene) {
  const deactivate = activateFullSceneTree(scene);
  await new Promise((resolve) => setTimeout(resolve, 20));
  return deactivate;
}

function localValues(variables: SceneVariableSet | undefined, name: string): string {
  const variable = variables?.state.variables.find((item) => item.state.name === name);
  const value = variable?.getValue();
  if (Array.isArray(value)) {
    return value.length ? String(value[0]) : '';
  }
  return value == null ? '' : String(value);
}

function savedDashboard(values: string[], repeatTarget: 'row' | 'panel', selectAll: boolean) {
  const panels =
    repeatTarget === 'row'
      ? [
          {
            id: 1,
            type: 'row',
            title: 'Servers',
            repeat: 'server',
            collapsed: false,
            panels: [],
            gridPos: { x: 0, y: 0, h: 1, w: 24 },
          },
          {
            id: 2,
            type: 'text',
            title: 'Server panel',
            gridPos: { x: 0, y: 1, h: 4, w: 24 },
            options: { content: 'server', mode: 'markdown' },
          },
        ]
      : [
          {
            id: 2,
            type: 'text',
            title: 'Server panel',
            repeat: 'server',
            repeatDirection: 'v',
            gridPos: { x: 0, y: 0, h: 4, w: 24 },
            options: { content: 'server', mode: 'markdown' },
          },
        ];

  return {
    uid: 'repeat-limit',
    title: 'Repeat limit',
    schemaVersion: 42,
    panels,
    templating: {
      list: [
        {
          name: 'server',
          type: 'custom',
          multi: true,
          includeAll: selectAll,
          current: selectAll
            ? { text: ALL_VARIABLE_TEXT, value: ALL_VARIABLE_VALUE, selected: true }
            : { text: values, value: values, selected: true },
          query: values.join(','),
          options: values.map((value) => ({ text: value, value, selected: !selectAll })),
        },
      ],
    },
  };
}

function gridRowValues(grid: SceneGridLayout, sourceKey: string): string[] {
  return grid.state.children
    .filter((child): child is SceneGridRow => child instanceof SceneGridRow)
    .filter((row) => row.state.key === sourceKey || row.state.repeatSourceKey === sourceKey)
    .map((row) => localValues(row.state.$variables, 'server'));
}

function repeatingGridRow(scene: DashboardScene): {
  grid: SceneGridLayout;
  row: SceneGridRow;
  behavior: RowRepeaterBehavior;
} {
  const layout = scene.state.body as DefaultGridLayoutManager;
  const grid = layout.state.grid;
  const row = grid.state.children.find(
    (child): child is SceneGridRow =>
      child instanceof SceneGridRow &&
      Boolean(child.state.$behaviors?.some((behavior) => behavior instanceof RowRepeaterBehavior))
  );

  if (!row) {
    throw new Error('saved dashboard did not attach a row repeater');
  }

  const behavior = row.state.$behaviors?.find((item) => item instanceof RowRepeaterBehavior);
  if (!(behavior instanceof RowRepeaterBehavior)) {
    throw new Error('saved dashboard did not attach a row repeater');
  }

  return { grid, row, behavior };
}

describe('variable repeat clone ceiling', () => {
  // Activating a saved dashboard queries the built-in annotation datasource, which is not
  // registered in this unit test. Those logs are not the repeat ceiling.
  let consoleError: jest.SpyInstance;

  beforeEach(() => {
    consoleError = jest.spyOn(console, 'error').mockImplementation(() => {});
  });

  afterEach(() => {
    consoleError.mockRestore();
  });

  describe('saved grid row repeat', () => {
    it('renders every value when All expands to a list within the ceiling', async () => {
      const input = variableValues(UNDER_LIMIT_COUNT, 'host');
      const scene = transformSaveModelToScene({ dashboard: savedDashboard(input, 'row', true), meta: {} });
      const deactivate = await activate(scene);

      const variable = scene.state.$variables?.state.variables[0] as CustomVariable;
      expect(variable.state.options.map((option) => option.value)).toEqual(input);

      const { grid, row, behavior } = repeatingGridRow(scene);
      const materialized = gridRowValues(grid, row.state.key!);
      assertMaterializedRepeat(input, materialized, readLimit(behavior.state));
      expect(
        grid.state.children
          .filter(
            (child) =>
              child instanceof SceneGridRow &&
              (child.state.key === row.state.key || child.state.repeatSourceKey === row.state.key)
          )
          .every((child) => child instanceof SceneGridRow && child.state.children.length === 1)
      ).toBe(true);

      deactivate();
    });

    it('stops cloning rows and panels when All expands past the ceiling', async () => {
      const input = variableValues(OVER_LIMIT_COUNT, 'host');
      const scene = transformSaveModelToScene({ dashboard: savedDashboard(input, 'row', true), meta: {} });
      const deactivate = await activate(scene);

      const variable = scene.state.$variables?.state.variables[0] as CustomVariable;
      expect(variable.state.options.map((option) => option.value)).toEqual(input);

      const { grid, row, behavior } = repeatingGridRow(scene);
      assertMaterializedRepeat(input, gridRowValues(grid, row.state.key!), readLimit(behavior.state));

      const next = variableValues(OVER_LIMIT_COUNT, 'next');
      variable.setState({
        options: next.map((value) => ({ label: value, value })),
        value: next,
        text: next,
      });
      behavior.performRepeat(true);

      assertMaterializedRepeat(next, gridRowValues(grid, row.state.key!), readLimit(behavior.state));
      deactivate();
    });
  });

  describe('saved rows layout repeat', () => {
    it('stops cloning rows when a viewer opens a v2 rows dashboard set to All', async () => {
      const input = variableValues(OVER_LIMIT_COUNT, 'host');
      const scene = transformSaveModelToScene({ dashboard: savedDashboard(input, 'row', true), meta: {} }, undefined, {
        createLayout: createV2RowsLayout,
        targetVersion: 'v2',
      });
      const deactivate = await activate(scene);
      const layout = scene.state.body as RowsLayoutManager;
      const row = layout.state.rows.find((item) => item.state.repeatByVariable === 'server');
      const variable = scene.state.$variables?.state.variables[0];

      if (!row || !(variable instanceof CustomVariable)) {
        throw new Error('v2 dashboard did not keep the repeating row');
      }

      expect(variable.state.options.map((option) => option.value)).toEqual(input);
      performRowRepeats(variable, row, false);

      const materialized = [row, ...(row.state.repeatedRows ?? [])].map((item) =>
        localValues(item.state.$variables, 'server')
      );
      assertMaterializedRepeat(input, materialized, readLimit(row.state));
      deactivate();
    });

    it('shows the viewer that further row values were not rendered', async () => {
      const input = variableValues(MAX_REPEATED_VALUES + 10, 'host');
      const variable = customVariable('server', input, true);
      const row = new RowItem({
        key: 'row-1',
        title: 'Row $server',
        repeatByVariable: 'server',
        layout: new AutoGridLayoutManager({
          layout: new AutoGridLayout({
            children: [
              new AutoGridItem({
                body: new VizPanel({ title: 'Panel', pluginId: 'text' }),
              }),
            ],
          }),
        }),
      });
      const scene = new DashboardScene({
        $variables: new SceneVariableSet({ variables: [variable] }),
        body: new RowsLayoutManager({ rows: [row] }),
      });

      render(<scene.Component model={scene} />);

      await waitFor(() => {
        expect(row.state.repeatedRows).toBeDefined();
      });

      const materialized = [row, ...(row.state.repeatedRows ?? [])].map((item) =>
        localValues(item.state.$variables, 'server')
      );
      assertMaterializedRepeat(input, materialized, readLimit(row.state));
      expect(screen.getByText(/not rendered/i)).toHaveTextContent(String(input.length - materialized.length));
    });
  });

  describe('other repeaters that clone once per variable value', () => {
    it('stops cloning repeated grid panels from a saved dashboard', async () => {
      const input = variableValues(OVER_LIMIT_COUNT, 'host');
      const scene = transformSaveModelToScene({ dashboard: savedDashboard(input, 'panel', true), meta: {} });
      const deactivate = await activate(scene);
      const layout = scene.state.body as DefaultGridLayoutManager;
      const item = layout.state.grid.state.children[0];

      if (!(item instanceof DashboardGridItem)) {
        throw new Error('saved panel repeat did not become a grid item');
      }

      const panels = [item.state.body, ...(item.state.repeatedPanels ?? [])];
      const materialized = panels.map((panel) => localValues(panel.state.$variables, 'server'));
      assertMaterializedRepeat(input, materialized, readLimit(item.state));
      deactivate();
    });

    it('stops cloning auto-grid panels when the repeat variable is All', async () => {
      const input = variableValues(OVER_LIMIT_COUNT, 'host');
      const variable = customVariable('server', input, true);
      const item = new AutoGridItem({
        variableName: 'server',
        body: new VizPanel({ title: 'Panel', pluginId: 'text' }),
      });
      const scene = new DashboardScene({
        $variables: new SceneVariableSet({ variables: [variable] }),
        body: new AutoGridLayoutManager({
          layout: new AutoGridLayout({ children: [item] }),
        }),
      });
      const deactivate = await activate(scene);

      const panels = [item.state.body, ...(item.state.repeatedPanels ?? [])];
      assertMaterializedRepeat(
        input,
        panels.map((panel) => localValues(panel.state.$variables, 'server')),
        readLimit(item.state)
      );
      deactivate();
    });

    it('stops cloning repeated tabs when the repeat variable is All', async () => {
      const input = variableValues(OVER_LIMIT_COUNT, 'host');
      const variable = customVariable('server', input, true);
      const tab = new TabItem({
        key: 'tab-1',
        title: 'Tab $server',
        repeatByVariable: 'server',
      });
      const scene = new DashboardScene({
        $variables: new SceneVariableSet({ variables: [variable] }),
        body: new TabsLayoutManager({ tabs: [tab] }),
      });
      const deactivate = await activate(scene);

      performTabRepeats(variable, tab, false);
      const materialized = [tab, ...(tab.state.repeatedTabs ?? [])].map((item) =>
        localValues(item.state.$variables, 'server')
      );
      assertMaterializedRepeat(input, materialized, readLimit(tab.state));
      deactivate();
    });

    it('stops cloning a query variable All value after options have loaded', () => {
      const input = variableValues(OVER_LIMIT_COUNT, 'instance');
      const variable = new QueryVariable({
        name: 'server',
        query: 'label_values(up, instance)',
        datasource: { type: 'prometheus', uid: 'prom' },
        value: ALL_VARIABLE_VALUE,
        text: ALL_VARIABLE_TEXT,
        isMulti: true,
        includeAll: true,
        refresh: VariableRefresh.onDashboardLoad,
        options: input.map((value) => ({ label: value, value })),
      });
      const behavior = new RowRepeaterBehavior({ variableName: 'server' });
      const grid = new SceneGridLayout({
        children: [
          new SceneGridRow({
            key: 'row-1',
            $behaviors: [behavior],
            children: [
              new DashboardGridItem({
                key: 'grid-item-1',
                x: 0,
                y: 1,
                width: 24,
                height: 4,
                body: new VizPanel({ title: 'Panel', pluginId: 'text' }),
              }),
            ],
          }),
        ],
      });
      const scene = new DashboardScene({
        $variables: new SceneVariableSet({ variables: [variable] }),
        body: new DefaultGridLayoutManager({ grid }),
      });
      expect(scene.state.$variables?.state.variables[0]).toBe(variable);

      behavior.performRepeat();

      const row = behavior.parent as SceneGridRow;
      assertMaterializedRepeat(input, gridRowValues(grid, row.state.key!), readLimit(behavior.state));
    });
  });

  describe('legacy dashboard model repeats', () => {
    function legacyOptions(values: string[], selectAll: boolean) {
      const options = values.map((value) => ({ text: value, value, selected: !selectAll }));
      if (selectAll) {
        options.unshift({ text: ALL_VARIABLE_TEXT, value: ALL_VARIABLE_VALUE, selected: true });
      }
      return options;
    }

    function repeatLegacy(values: string[], kind: 'row' | 'panel', selectAll: boolean) {
      const options = legacyOptions(values, selectAll);
      const panels =
        kind === 'row'
          ? [
              { id: 1, type: 'row', repeat: 'server', gridPos: { x: 0, y: 0, h: 1, w: 24 } },
              { id: 2, type: 'text', gridPos: { x: 0, y: 1, h: 4, w: 24 } },
            ]
          : [{ id: 2, type: 'text', repeat: 'server', repeatDirection: 'v', gridPos: { x: 0, y: 0, h: 4, w: 24 } }];

      const dashboard = getDashboardModel({
        schemaVersion: 42,
        panels,
        templating: {
          list: [
            {
              name: 'server',
              type: 'custom',
              includeAll: selectAll,
              current: selectAll
                ? { text: ALL_VARIABLE_TEXT, value: ALL_VARIABLE_VALUE, selected: true }
                : { text: values.join(', '), value: values, selected: true },
              options,
            },
          ],
        },
      });
      dashboard.processRepeats();
      return dashboard;
    }

    it('renders a short All row repeat in full', () => {
      const input = variableValues(UNDER_LIMIT_COUNT, 'host');
      const dashboard = repeatLegacy(input, 'row', true);
      const rows = dashboard.panels.filter((panel) => panel.type === 'row');
      const materialized = rows.map((panel) => String(panel.scopedVars?.server?.value));
      assertMaterializedRepeat(input, materialized, readLimit(dashboard));
      expect(dashboard.panels.filter((panel) => panel.type !== 'row')).toHaveLength(rows.length);
    });

    it('stops cloning legacy repeated rows when All includes every option', () => {
      const input = variableValues(OVER_LIMIT_COUNT, 'host');
      const dashboard = repeatLegacy(input, 'row', true);
      const rows = dashboard.panels.filter((panel) => panel.type === 'row');
      const materialized = rows.map((panel) => String(panel.scopedVars?.server?.value));
      assertMaterializedRepeat(input, materialized, readLimit(dashboard));
      expect(dashboard.panels.filter((panel) => panel.type !== 'row')).toHaveLength(rows.length);

      dashboard.templating.list[0].options = legacyOptions(variableValues(OVER_LIMIT_COUNT, 'next'), false).map(
        (option) => ({
          ...option,
          selected: true,
        })
      );
      dashboard.templating.list[0].current = {
        text: 'next',
        value: variableValues(OVER_LIMIT_COUNT, 'next'),
        selected: true,
      };
      dashboard.processRepeats();

      const nextRows = dashboard.panels.filter((panel) => panel.type === 'row');
      assertMaterializedRepeat(
        variableValues(OVER_LIMIT_COUNT, 'next'),
        nextRows.map((panel) => String(panel.scopedVars?.server?.value)),
        readLimit(dashboard)
      );
    });

    it('stops cloning legacy repeated panels for a long selected list', () => {
      const input = variableValues(OVER_LIMIT_COUNT, 'host');
      const dashboard = repeatLegacy(input, 'panel', false);
      const materialized = dashboard.panels.map((panel) => String(panel.scopedVars?.server?.value));
      assertMaterializedRepeat(input, materialized, readLimit(dashboard));
    });
  });
});
