import { AdHocFiltersVariable, QueryVariable, SceneTimeRange, SceneVariableSet, VizPanel } from '@grafana/scenes';
import { type Dashboard, VariableRefresh } from '@grafana/schema';
import {
  defaultPanelSpec,
  defaultSpec as defaultDashboardV2Spec,
  type AdhocVariableKind,
  type QueryVariableKind,
  type Spec as DashboardV2Spec,
} from '@grafana/schema/apis/dashboard.grafana.app/v2';
import { ShareSnapshot } from 'app/features/dashboard/components/ShareModal/ShareSnapshot';
import {
  getDashboardSnapshotSrv,
  type DashboardSnapshotSrv,
  type SnapshotCreateResponse,
} from 'app/features/dashboard/services/SnapshotSrv';
import { type DashboardModel } from 'app/features/dashboard/state/DashboardModel';
import { getTimeRange } from 'app/features/dashboard/utils/timeRange';

import { DashboardScene } from '../scene/DashboardScene';
import { DefaultGridLayoutManager } from '../scene/layout-default/DefaultGridLayoutManager';
import { trimDashboardForSnapshot } from '../serialization/transformSceneToSaveModel';
import { trimDashboardForSnapshot as trimDashboardForSnapshotV2 } from '../serialization/transformSceneToSaveModelSchemaV2';

import { ShareSnapshotTab } from './ShareSnapshotTab';

jest.mock('app/features/dashboard/services/SnapshotSrv', () => ({
  getDashboardSnapshotSrv: jest.fn(),
}));

jest.mock('app/store/store', () => ({
  ...jest.requireActual('app/store/store'),
  dispatch: jest.fn(),
}));

/**
 * Values an editor puts on an ad hoc variable. They name an internal tenant and
 * environment. A published snapshot must not carry them: the share dialog says
 * template queries are stripped and anyone with the snapshot link can read the JSON.
 */
const APPLIED_FILTER = { key: 'tenant_id', operator: '=', value: 'tenant-acme-prod' };
const BASE_FILTER = { key: 'billing_namespace', operator: '=', value: 'internal-billing' };
const ORIGIN_FILTER = { key: 'deployment_env', operator: '=', value: 'env-prod-eu', origin: 'dashboard' as const };
const SECOND_APPLIED_FILTER = { key: 'region', operator: '=', value: 'tenant-other-west' };
const SECOND_BASE_FILTER = { key: 'cell', operator: '=', value: 'internal-cell-9' };
const TEMPLATE_QUERY = 'label_values(node_uname_info, job)';
const DATASOURCE = { uid: 'ds-prom-internal-7f3a', type: 'prometheus' };

const RETAINED_FILTER_VALUES = [
  APPLIED_FILTER.key,
  APPLIED_FILTER.value,
  BASE_FILTER.key,
  BASE_FILTER.value,
  ORIGIN_FILTER.key,
  ORIGIN_FILTER.value,
  SECOND_APPLIED_FILTER.key,
  SECOND_APPLIED_FILTER.value,
  SECOND_BASE_FILTER.key,
  SECOND_BASE_FILTER.value,
];

let createSnapshot: jest.Mock<Promise<SnapshotCreateResponse>>;

beforeEach(() => {
  createSnapshot = jest.fn().mockResolvedValue({ key: 'abc', url: '/dashboard/snapshot/abc', deleteUrl: '' });
  jest.mocked(getDashboardSnapshotSrv).mockReturnValue(buildSnapshotSrv(createSnapshot));
});

describe('snapshot publish drops ad hoc filters', () => {
  describe('ShareSnapshotTab.prepareSnapshot via onSnapshotCreate', () => {
    it.each([
      { schema: 'v1' as const, external: false },
      { schema: 'v1' as const, external: true },
      { schema: 'v2' as const, external: false },
      { schema: 'v2' as const, external: true },
    ])(
      'publishes a $schema dashboard snapshot (external=$external) without ad hoc filters',
      async ({ schema, external }) => {
        const tab = parentToScene(buildScene(schema));

        await tab.onSnapshotCreate(external);

        const dashboard = publishedDashboard();
        expect(createSnapshot.mock.calls[0][0].external).toBe(external);
        expectAdhocFiltersCleared(dashboard);
        expect(publishedJson(dashboard)).not.toContain(TEMPLATE_QUERY);
        expect(queryField(dashboard)).toBe('');
      }
    );

    it.each([{ schema: 'v1' as const }, { schema: 'v2' as const }])(
      'publishes a single-panel $schema snapshot without ad hoc filters',
      async ({ schema }) => {
        const scene = buildScene(schema);
        const panel = new VizPanel({
          key: 'panel-7',
          pluginId: 'timeseries',
          title: 'Latency',
        });
        scene.setState({ body: DefaultGridLayoutManager.fromVizPanels([panel]) });
        const tab = parentToScene(scene, panel);

        await tab.onSnapshotCreate(false);

        expectAdhocFiltersCleared(publishedDashboard());
      }
    );
  });

  describe('trimDashboardForSnapshot (schema v1)', () => {
    it.each([
      { label: 'whole dashboard', withPanel: false },
      { label: 'single panel', withPanel: true },
    ])('clears filters and baseFilters on every ad hoc variable ($label)', ({ withPanel }) => {
      const dashboard = v1DashboardWithAdhocFilters();
      const panel = withPanel ? new VizPanel({ key: 'panel-2', pluginId: 'timeseries', title: 'Latency' }) : undefined;

      const result = trimDashboardForSnapshot(
        'Snap title',
        getTimeRange({ from: 'now-6h', to: 'now' }),
        dashboard,
        panel
      );

      expectAdhocFiltersCleared(result);
      expect(publishedJson(result)).not.toContain(TEMPLATE_QUERY);
      const queryVariable = result.templating?.list?.find((variable) => variable.type === 'query');
      expect(queryVariable?.query).toBe('');
      if (withPanel) {
        expect(result.panels).toHaveLength(1);
        expect(result.panels?.[0].id).toBe(2);
      }
    });
  });

  describe('trimDashboardForSnapshot (schema v2)', () => {
    it.each([
      { label: 'whole dashboard', withPanel: false },
      { label: 'single panel', withPanel: true },
    ])('clears filters and baseFilters on every ad hoc variable ($label)', ({ withPanel }) => {
      const dashboard = v2DashboardWithAdhocFilters();
      const panel = withPanel ? new VizPanel({ key: 'panel-2', pluginId: 'timeseries', title: 'Latency' }) : undefined;

      const result = trimDashboardForSnapshotV2(
        'Snap title',
        getTimeRange({ from: 'now-6h', to: 'now' }),
        dashboard,
        panel
      );

      expectAdhocFiltersCleared(result);
      expect(publishedJson(result)).not.toContain(TEMPLATE_QUERY);
      const queryVariable = result.variables.find((variable) => variable.kind === 'QueryVariable');
      expect(queryVariable && 'query' in queryVariable.spec ? queryVariable.spec.query : undefined).toBe('');
      if (withPanel) {
        expect(Object.keys(result.elements)).toEqual(['panel-2']);
      }
    });
  });

  describe('legacy ShareSnapshot.scrubDashboard', () => {
    it('clears filters and baseFilters on every ad hoc variable before the snapshot is saved', () => {
      const variables = [
        legacyAdhoc('Filters', [APPLIED_FILTER, ORIGIN_FILTER], [BASE_FILTER]),
        legacyAdhoc('MoreFilters', [SECOND_APPLIED_FILTER], [SECOND_BASE_FILTER]),
        legacyQueryVariable(),
      ];
      const dash = {
        title: 'Internal dashboard',
        panels: [],
        links: [] as unknown[],
        annotations: { list: [] as unknown[] },
        getVariables: () => variables,
        forEachPanel: () => {},
      };
      const share = new ShareSnapshot({ dashboard: dash as unknown as DashboardModel, onDismiss: () => {} });

      share.scrubDashboard(dash as unknown as DashboardModel);

      for (const variable of variables.filter((variable) => variable.type === 'adhoc')) {
        expect(variable.filters).toEqual([]);
        expect(variable.baseFilters).toEqual([]);
      }
      expect(JSON.stringify(variables)).not.toContain(TEMPLATE_QUERY);
      expect(variables.find((variable) => variable.type === 'query')?.query).toBe('');
    });
  });
});

function buildScene(schema: 'v1' | 'v2') {
  const scene = new DashboardScene(
    {
      title: 'Internal dashboard',
      uid: 'dash-1',
      meta: { canEdit: true },
      $timeRange: new SceneTimeRange({ from: 'now-6h', to: 'now' }),
      body: DefaultGridLayoutManager.fromVizPanels([]),
      $variables: new SceneVariableSet({
        variables: [
          adhocVariable('Filters', [APPLIED_FILTER], [BASE_FILTER], [ORIGIN_FILTER]),
          adhocVariable('MoreFilters', [SECOND_APPLIED_FILTER], [SECOND_BASE_FILTER]),
          queryVariable(),
        ],
      }),
    },
    schema
  );

  if (schema === 'v2') {
    scene.serializer.apiVersion = 'dashboard.grafana.app/v2';
  }

  return scene;
}

function parentToScene(scene: DashboardScene, panel?: VizPanel) {
  const tab = new ShareSnapshotTab({
    dashboardRef: scene.getRef(),
    panelRef: panel?.getRef(),
  });
  scene.setState({ overlay: tab });
  return tab;
}

function adhocVariable(
  name: string,
  filters: Array<{ key: string; operator: string; value: string }>,
  baseFilters: Array<{ key: string; operator: string; value: string }>,
  originFilters: Array<{ key: string; operator: string; value: string; origin: 'dashboard' }> = []
) {
  return new AdHocFiltersVariable({
    name,
    label: name,
    datasource: DATASOURCE,
    filters,
    baseFilters,
    originFilters,
  });
}

function queryVariable() {
  return new QueryVariable({
    name: 'job',
    label: 'Job',
    query: TEMPLATE_QUERY,
    datasource: DATASOURCE,
    value: 'grafana',
    text: 'grafana',
  });
}

function publishedDashboard(): Dashboard | DashboardV2Spec {
  expect(createSnapshot).toHaveBeenCalledTimes(1);
  return createSnapshot.mock.calls[0][0].dashboard as Dashboard | DashboardV2Spec;
}

function publishedJson(dashboard: Dashboard | DashboardV2Spec) {
  return JSON.stringify(dashboard);
}

function expectAdhocFiltersCleared(dashboard: Dashboard | DashboardV2Spec) {
  // The trimmer still blanks template queries. Ad hoc filters have no query field, so this
  // stays true while those filters are retained.
  expect(queryField(dashboard)).toBe('');
  const variables = adhocVariables(dashboard);
  expect(variables.length).toBeGreaterThan(0);
  for (const variable of variables) {
    expect(variable.filters ?? []).toEqual([]);
    expect(variable.baseFilters ?? []).toEqual([]);
  }
  const json = publishedJson(dashboard);
  for (const value of RETAINED_FILTER_VALUES) {
    expect(json).not.toContain(value);
  }
}

function adhocVariables(dashboard: Dashboard | DashboardV2Spec): Array<{ filters?: unknown; baseFilters?: unknown }> {
  if ('templating' in dashboard && dashboard.templating?.list) {
    return dashboard.templating.list.filter((variable) => variable.type === 'adhoc') as Array<{
      filters?: unknown;
      baseFilters?: unknown;
    }>;
  }

  const spec = dashboard as DashboardV2Spec;
  return spec.variables
    .filter((variable): variable is AdhocVariableKind => variable.kind === 'AdhocVariable')
    .map((variable) => variable.spec);
}

function queryField(dashboard: Dashboard | DashboardV2Spec) {
  if ('templating' in dashboard && dashboard.templating?.list) {
    return dashboard.templating.list.find((variable) => variable.type === 'query')?.query;
  }
  const queryVariable = (dashboard as DashboardV2Spec).variables.find(
    (variable): variable is QueryVariableKind => variable.kind === 'QueryVariable'
  );
  return queryVariable && 'query' in queryVariable.spec ? queryVariable.spec.query : undefined;
}

function v1DashboardWithAdhocFilters(): Dashboard {
  return {
    title: 'Internal dashboard',
    uid: 'dash-1',
    panels: [{ id: 2, type: 'timeseries', title: 'Latency', gridPos: { x: 0, y: 0, w: 12, h: 8 }, targets: [] }],
    templating: {
      list: [
        legacyAdhoc('Filters', [APPLIED_FILTER, ORIGIN_FILTER], [BASE_FILTER]),
        legacyAdhoc('MoreFilters', [SECOND_APPLIED_FILTER], [SECOND_BASE_FILTER]),
        legacyQueryVariable(),
      ],
    },
  } as Dashboard;
}

function v2DashboardWithAdhocFilters(): DashboardV2Spec {
  const spec = defaultDashboardV2Spec();
  return {
    ...spec,
    title: 'Internal dashboard',
    elements: {
      'panel-2': {
        kind: 'Panel',
        spec: { ...defaultPanelSpec(), id: 2, title: 'Latency' },
      },
    },
    variables: [
      legacyAdhocV2('Filters', [APPLIED_FILTER, ORIGIN_FILTER], [BASE_FILTER]),
      legacyAdhocV2('MoreFilters', [SECOND_APPLIED_FILTER], [SECOND_BASE_FILTER]),
      {
        kind: 'QueryVariable',
        spec: {
          name: 'job',
          query: TEMPLATE_QUERY,
          current: { text: 'grafana', value: 'grafana' },
          options: [],
          refresh: 'onDashboardLoad',
          hide: 'dontHide',
          skipUrlSync: false,
          multi: false,
          includeAll: false,
          regex: '',
          sort: 'disabled',
        },
      } as QueryVariableKind,
    ],
  };
}

function legacyAdhoc(
  name: string,
  filters: Array<{ key: string; operator: string; value: string; origin?: string }>,
  baseFilters: Array<{ key: string; operator: string; value: string }>
) {
  return {
    name,
    label: name,
    type: 'adhoc' as const,
    datasource: DATASOURCE,
    filters: filters.map((filter) => ({ ...filter })),
    baseFilters: baseFilters.map((filter) => ({ ...filter })),
  };
}

function legacyQueryVariable() {
  return {
    name: 'job',
    label: 'Job',
    type: 'query' as const,
    query: TEMPLATE_QUERY,
    datasource: DATASOURCE,
    current: { text: 'grafana', value: 'grafana' },
    options: [{ text: 'grafana', value: 'grafana', selected: true }],
    refresh: VariableRefresh.onDashboardLoad,
  };
}

function legacyAdhocV2(
  name: string,
  filters: Array<{ key: string; operator: string; value: string; origin?: string }>,
  baseFilters: Array<{ key: string; operator: string; value: string }>
): AdhocVariableKind {
  return {
    kind: 'AdhocVariable',
    group: 'prometheus',
    datasource: { name: DATASOURCE.uid },
    spec: {
      name,
      label: name,
      hide: 'dontHide',
      skipUrlSync: false,
      description: '',
      filters,
      baseFilters,
      defaultKeys: [],
      allowCustomValue: true,
    },
  } as AdhocVariableKind;
}

function buildSnapshotSrv(create: jest.Mock<Promise<SnapshotCreateResponse>>): DashboardSnapshotSrv {
  return {
    create,
    getSnapshots: jest.fn(),
    getSharingOptions: jest.fn().mockResolvedValue({}),
    deleteSnapshot: jest.fn(),
    getSnapshot: jest.fn(),
  };
}
