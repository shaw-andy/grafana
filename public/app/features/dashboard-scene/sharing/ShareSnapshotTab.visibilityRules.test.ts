import { SceneTimeRange, SceneVariableSet, CustomVariable, VizPanel } from '@grafana/scenes';
import { type DashboardLink } from '@grafana/schema';
import {
  getDashboardSnapshotSrv,
  type DashboardSnapshotSrv,
  type SnapshotCreateResponse,
} from 'app/features/dashboard/services/SnapshotSrv';

import { ConditionalRenderingVariable } from '../conditional-rendering/conditions/ConditionalRenderingVariable';
import { ConditionalRenderingGroup } from '../conditional-rendering/group/ConditionalRenderingGroup';
import { DashboardScene } from '../scene/DashboardScene';
import { AutoGridItem } from '../scene/layout-auto-grid/AutoGridItem';
import { AutoGridLayout } from '../scene/layout-auto-grid/AutoGridLayout';
import { AutoGridLayoutManager } from '../scene/layout-auto-grid/AutoGridLayoutManager';
import { RowItem } from '../scene/layout-rows/RowItem';
import { RowsLayoutManager } from '../scene/layout-rows/RowsLayoutManager';
import { TabItem } from '../scene/layout-tabs/TabItem';
import { TabsLayoutManager } from '../scene/layout-tabs/TabsLayoutManager';
import { transformSceneToSaveModelSchemaV2 } from '../serialization/transformSceneToSaveModelSchemaV2';

import { ShareSnapshotTab } from './ShareSnapshotTab';

jest.mock('app/features/dashboard/services/SnapshotSrv', () => ({
  getDashboardSnapshotSrv: jest.fn(),
}));

jest.mock('app/store/store', () => ({
  ...jest.requireActual('app/store/store'),
  dispatch: jest.fn(),
}));

// Values that exist only on show/hide rules. They are not the variable's current
// value, the panel title, or any series name a snapshot viewer is meant to see.
const TAB_EQUALS = 'tab-visibility-account-9f3c2a';
const TAB_PATTERN = 'tab-visibility-pattern-1c8e';
const ROW_EQUALS = 'row-visibility-account-77ab10';
const ROW_PATTERN = 'row-visibility-pattern-55d0';
const GRID_EQUALS = 'grid-visibility-account-44c0d8';
const GRID_PATTERN = 'grid-visibility-pattern-e2a6';

const RULE_SECRETS = [TAB_EQUALS, TAB_PATTERN, ROW_EQUALS, ROW_PATTERN, GRID_EQUALS, GRID_PATTERN];

const VISIBLE_PANEL_TITLE = 'Visible CPU';
const VISIBLE_VARIABLE_VALUE = 'public-visible-account';
const VARIABLE_QUERY = 'custom-var-query-account-list';
const DASHBOARD_LINK_URL = 'https://internal.example/runbook-not-for-snapshot';

const dashboardLink: DashboardLink = {
  title: 'Runbook',
  url: DASHBOARD_LINK_URL,
  asDropdown: false,
  icon: '',
  includeVars: false,
  keepTime: false,
  tags: [],
  targetBlank: false,
  tooltip: '',
  type: 'link',
};

let createSnapshot: jest.Mock<Promise<SnapshotCreateResponse>>;

beforeEach(() => {
  createSnapshot = jest.fn().mockResolvedValue({ key: 'snap-key', url: '/dashboard/snapshot/snap-key', deleteUrl: '' });
  jest.mocked(getDashboardSnapshotSrv).mockReturnValue(buildSnapshotSrv(createSnapshot));
});

describe('schema v2 snapshot publishing', () => {
  it.each([
    { external: false, label: 'local snapshot' },
    { external: true, label: 'external snapshot' },
  ])('omits visibility-rule comparison values and patterns from a $label', async ({ external }) => {
    const scene = buildScene();
    const savedDashboard = JSON.stringify(transformSceneToSaveModelSchemaV2(scene, false));

    // The rules are part of the dashboard the editor saves. Snapshot publishing is what must drop them.
    for (const secret of RULE_SECRETS) {
      expect(savedDashboard).toContain(secret);
    }
    expect(savedDashboard).toContain(VARIABLE_QUERY);
    expect(savedDashboard).toContain(DASHBOARD_LINK_URL);

    const tab = new ShareSnapshotTab({ dashboardRef: scene.getRef() });
    scene.setState({ overlay: tab });

    await tab.onSnapshotCreate(external);

    expect(createSnapshot).toHaveBeenCalledTimes(1);
    const published = JSON.stringify(createSnapshot.mock.calls[0][0].dashboard);

    expect(createSnapshot.mock.calls[0][0].external).toBe(external);
    expect(published).toContain(VISIBLE_PANEL_TITLE);
    expect(published).toContain(VISIBLE_VARIABLE_VALUE);
    expect(published).toContain('"kind":"TabsLayout"');
    // The snapshot trimmer still removes data the share dialog says it strips.
    expect(published).not.toContain(VARIABLE_QUERY);
    expect(published).not.toContain(DASHBOARD_LINK_URL);
    for (const secret of RULE_SECRETS) {
      expect(published).not.toContain(secret);
    }
  });

  it('omits visibility rules from repeated row and tab clones', async () => {
    const scene = buildRepeatedScene();
    const tab = new ShareSnapshotTab({ dashboardRef: scene.getRef() });
    scene.setState({ overlay: tab });

    await tab.onSnapshotCreate(false);

    const published = JSON.stringify(createSnapshot.mock.calls[0][0].dashboard);
    expect(published).toContain('Clone tab');
    expect(published).toContain('Clone row');
    expect(published).not.toContain('conditionalRendering');
    for (const secret of RULE_SECRETS) {
      expect(published).not.toContain(secret);
    }
  });

  it('omits visibility rules from a single-panel snapshot', async () => {
    const scene = buildScene();
    const panel = scene.state.body.getVizPanels()[0];
    const tab = new ShareSnapshotTab({ dashboardRef: scene.getRef(), panelRef: panel.getRef() });
    scene.setState({ overlay: tab });

    await tab.onSnapshotCreate(false);

    const published = JSON.stringify(createSnapshot.mock.calls[0][0].dashboard);
    expect(published).toContain(VISIBLE_PANEL_TITLE);
    for (const secret of RULE_SECRETS) {
      expect(published).not.toContain(secret);
    }
  });
});

function buildRepeatedScene() {
  const scene = new DashboardScene(
    {
      title: 'Account dashboard',
      uid: 'dash-visibility-repeat',
      $timeRange: new SceneTimeRange({ from: 'now-6h', to: 'now' }),
      $variables: new SceneVariableSet({
        variables: [
          new CustomVariable({
            name: 'account',
            query: VARIABLE_QUERY,
            value: VISIBLE_VARIABLE_VALUE,
            text: VISIBLE_VARIABLE_VALUE,
          }),
        ],
      }),
      body: new TabsLayoutManager({
        tabs: [
          new TabItem({
            title: 'Source tab',
            repeatByVariable: 'account',
            conditionalRendering: visibilityRule(TAB_EQUALS, TAB_PATTERN),
            repeatedTabs: [
              new TabItem({
                title: 'Clone tab',
                repeatSourceKey: 'source-tab',
                conditionalRendering: visibilityRule(TAB_EQUALS, TAB_PATTERN),
                layout: new RowsLayoutManager({
                  rows: [
                    new RowItem({
                      title: 'Source row',
                      repeatByVariable: 'account',
                      conditionalRendering: visibilityRule(ROW_EQUALS, ROW_PATTERN),
                      repeatedRows: [
                        new RowItem({
                          title: 'Clone row',
                          repeatSourceKey: 'source-row',
                          conditionalRendering: visibilityRule(GRID_EQUALS, GRID_PATTERN),
                        }),
                      ],
                    }),
                  ],
                }),
              }),
            ],
          }),
        ],
      }),
    },
    'v2'
  );

  scene.serializer.apiVersion = 'dashboard.grafana.app/v2';
  return scene;
}

function visibilityRule(equalsValue: string, pattern: string) {
  return new ConditionalRenderingGroup({
    visibility: 'show',
    condition: 'and',
    result: false,
    renderHidden: false,
    conditions: [
      new ConditionalRenderingVariable({
        variable: 'account',
        operator: '=',
        value: equalsValue,
        result: false,
      }),
      new ConditionalRenderingVariable({
        variable: 'account',
        operator: '=~',
        value: pattern,
        result: false,
      }),
    ],
  });
}

function buildScene() {
  const panel = new VizPanel({
    key: 'panel-1',
    pluginId: 'timeseries',
    title: VISIBLE_PANEL_TITLE,
  });

  const scene = new DashboardScene(
    {
      title: 'Account dashboard',
      uid: 'dash-visibility',
      links: [dashboardLink],
      $timeRange: new SceneTimeRange({ from: 'now-6h', to: 'now' }),
      $variables: new SceneVariableSet({
        variables: [
          new CustomVariable({
            name: 'account',
            query: VARIABLE_QUERY,
            value: VISIBLE_VARIABLE_VALUE,
            text: VISIBLE_VARIABLE_VALUE,
          }),
        ],
      }),
      body: new TabsLayoutManager({
        tabs: [
          new TabItem({
            title: 'Accounts',
            conditionalRendering: visibilityRule(TAB_EQUALS, TAB_PATTERN),
            layout: new RowsLayoutManager({
              rows: [
                new RowItem({
                  title: 'Billing',
                  conditionalRendering: visibilityRule(ROW_EQUALS, ROW_PATTERN),
                  layout: new AutoGridLayoutManager({
                    layout: new AutoGridLayout({
                      children: [
                        new AutoGridItem({
                          body: panel,
                          conditionalRendering: visibilityRule(GRID_EQUALS, GRID_PATTERN),
                        }),
                      ],
                    }),
                  }),
                }),
              ],
            }),
          }),
        ],
      }),
    },
    'v2'
  );

  scene.serializer.apiVersion = 'dashboard.grafana.app/v2';
  return scene;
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
