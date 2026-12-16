import { screen, cleanup } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { of } from 'rxjs';
import { render } from 'test/test-utils';

import { type PanelPluginMeta, getDefaultTimeRange, LoadingState } from '@grafana/data';
import { getPanelPlugin } from '@grafana/data/test';
import { config, setPluginImportUtils, setRunRequest } from '@grafana/runtime';
import { SceneGridLayout, SceneQueryRunner, SceneTimeRange, VizPanel } from '@grafana/scenes';
import { ProfileButton } from 'app/core/components/AppChrome/TopBar/ProfileButton';
import { contextSrv, User } from 'app/core/services/context_srv';
import { DashboardModel } from 'app/features/dashboard/state/DashboardModel';
import { getCopiedPanelPlugin, onPasteCopiedPanel } from 'app/features/dashboard/utils/dashboard';

import { getQueryRunnerFor } from '../utils/getQueryRunnerFor';
import { activateFullSceneTree } from '../utils/test-utils';

import { DashboardDataLayerSet } from './DashboardDataLayerSet';
import { DashboardScene } from './DashboardScene';
import { AutoGridItem } from './layout-auto-grid/AutoGridItem';
import { AutoGridLayout } from './layout-auto-grid/AutoGridLayout';
import { AutoGridLayoutManager } from './layout-auto-grid/AutoGridLayoutManager';
import { DashboardGridItem } from './layout-default/DashboardGridItem';
import { DefaultGridLayoutManager } from './layout-default/DefaultGridLayoutManager';
import { RowItem } from './layout-rows/RowItem';
import { RowsLayoutManager } from './layout-rows/RowsLayoutManager';
import { TabItem } from './layout-tabs/TabItem';
import { TabsLayoutManager } from './layout-tabs/TabsLayoutManager';

jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  getDataSourceSrv: () => ({
    get: () =>
      Promise.resolve({
        meta: { id: 'prometheus' },
        name: 'prometheus',
        type: 'prometheus',
        uid: 'ds-previous-session',
        query: () => Promise.resolve({ data: [] }),
      }),
    getInstanceSettings: (uid: string | null) => ({ uid: uid ?? 'ds-previous-session', type: 'prometheus' }),
  }),
}));

jest.mock('app/features/plugins/extensions/usePluginComponents', () => ({
  ...jest.requireActual('app/features/plugins/extensions/usePluginComponents'),
  usePluginComponents: () => ({ isLoading: false, components: [] }),
}));

setPluginImportUtils({
  importPanelPlugin: () => Promise.resolve(getPanelPlugin({})),
  getPanelPluginFromCache: () => undefined,
});

setRunRequest(() => of({ state: LoadingState.Done, series: [], timeRange: getDefaultTimeRange() }));

/** Query text and datasource uid copied by the first signed-in editor. Not a credential. */
const PRIVATE_QUERY = 'metric{tenant="previous-session-only"}';
const PRIVATE_DATASOURCE = 'ds-previous-session';

const FIRST_USER_ID = 41;
const NEXT_USER_ID = 87;

describe('dashboard panel copy session isolation', () => {
  const originalNewLayouts = config.featureToggles.dashboardNewLayouts;
  const originalUser = contextSrv.user;
  const originalSignedIn = contextSrv.isSignedIn;
  const bootUser = config.bootData?.user;
  const originalBootUser = bootUser
    ? { id: bootUser.id, uid: bootUser.uid, login: bootUser.login, isSignedIn: bootUser.isSignedIn }
    : undefined;
  const deactivate: Array<() => void> = [];

  beforeEach(() => {
    window.localStorage.clear();
    config.featureToggles.dashboardNewLayouts = true;
    config.auth.disableSignoutMenu = false;
  });

  afterEach(() => {
    cleanup();
    while (deactivate.length > 0) {
      deactivate.pop()?.();
    }
    window.localStorage.clear();
    originalUser.isSignedIn = originalSignedIn;
    contextSrv.user = originalUser;
    contextSrv.isSignedIn = originalSignedIn;
    config.featureToggles.dashboardNewLayouts = originalNewLayouts;
    if (bootUser && originalBootUser) {
      bootUser.id = originalBootUser.id;
      bootUser.uid = originalBootUser.uid;
      bootUser.login = originalBootUser.login;
      bootUser.isSignedIn = originalBootUser.isSignedIn;
    }
  });

  it('does not let the next user paste a panel copied from the sidebar before sign-out', async () => {
    signInAs(FIRST_USER_ID);
    const source = autoGridDashboard(privateVizPanel());
    const sameUserDashboard = emptyAutoGridDashboard();

    source.copyPanel(source.state.body.getVizPanels()[0]);
    pasteFromAddPane(sameUserDashboard);
    expect(dashboardShowsPrivateQuery(sameUserDashboard)).toBe(true);

    source.copyPanel(source.state.body.getVizPanels()[0]);
    await signOutThroughProfileMenu();
    signInAs(NEXT_USER_ID);

    const nextUserDashboard = emptyAutoGridDashboard();
    pasteFromAddPane(nextUserDashboard);
    expect(dashboardShowsPrivateQuery(nextUserDashboard)).toBe(false);
  });

  it('does not let the next user paste a custom-grid panel from the add-panel action after sign-out', async () => {
    signInAs(FIRST_USER_ID);
    const source = customGridDashboard(privateVizPanel());
    const panel = source.state.body.getVizPanels()[0];
    const sameUserDashboard = emptyCustomGridDashboard();

    source.copyPanel(panel);
    sameUserDashboard.pastePanel();
    expect(dashboardShowsPrivateQuery(sameUserDashboard)).toBe(true);

    source.copyPanel(panel);
    await signOutThroughProfileMenu();
    signInAs(NEXT_USER_ID);

    const nextUserDashboard = emptyCustomGridDashboard();
    nextUserDashboard.pastePanel();
    expect(dashboardShowsPrivateQuery(nextUserDashboard)).toBe(false);
  });

  it('does not let the next user paste a copied row after sign-out', async () => {
    signInAs(FIRST_USER_ID);
    const sourceRow = new RowItem({
      title: 'Private row',
      layout: new AutoGridLayoutManager({
        layout: new AutoGridLayout({ children: [new AutoGridItem({ body: privateVizPanel() })] }),
      }),
    });
    track(
      new DashboardScene({
        title: 'source rows',
        uid: 'rows-src',
        isEditing: true,
        $timeRange: new SceneTimeRange({ from: 'now-6h', to: 'now' }),
        body: new RowsLayoutManager({ rows: [sourceRow] }),
      })
    );

    const sameUserRows = emptyRowsDashboard();
    sourceRow.onCopy();
    (sameUserRows.state.body as RowsLayoutManager).pasteRow();
    expect(dashboardShowsPrivateQuery(sameUserRows)).toBe(true);

    sourceRow.onCopy();
    await signOutThroughProfileMenu();
    signInAs(NEXT_USER_ID);

    const nextRows = emptyRowsDashboard();
    (nextRows.state.body as RowsLayoutManager).pasteRow();
    expect(dashboardShowsPrivateQuery(nextRows)).toBe(false);
  });

  it('does not let the next user paste a copied tab after sign-out', async () => {
    signInAs(FIRST_USER_ID);
    const sourceTab = new TabItem({
      title: 'Private tab',
      layout: new AutoGridLayoutManager({
        layout: new AutoGridLayout({ children: [new AutoGridItem({ body: privateVizPanel() })] }),
      }),
    });
    track(
      new DashboardScene({
        title: 'source tabs',
        uid: 'tabs-src',
        isEditing: true,
        $timeRange: new SceneTimeRange({ from: 'now-6h', to: 'now' }),
        body: new TabsLayoutManager({ tabs: [sourceTab] }),
      })
    );

    const sameUserTabs = emptyTabsDashboard();
    sourceTab.onCopy();
    (sameUserTabs.state.body as TabsLayoutManager).pasteTab();
    expect(dashboardShowsPrivateQuery(sameUserTabs)).toBe(true);

    sourceTab.onCopy();
    await signOutThroughProfileMenu();
    signInAs(NEXT_USER_ID);

    const nextTabs = emptyTabsDashboard();
    (nextTabs.state.body as TabsLayoutManager).pasteTab();
    expect(dashboardShowsPrivateQuery(nextTabs)).toBe(false);
  });

  it('does not let the next user paste a legacy panel model after sign-out', async () => {
    config.featureToggles.dashboardNewLayouts = false;
    signInAs(FIRST_USER_ID);
    const source = customGridDashboard(privateVizPanel());
    const panel = source.state.body.getVizPanels()[0];
    const sameUserDashboard = emptyCustomGridDashboard();

    source.copyPanel(panel);
    sameUserDashboard.pastePanel();
    expect(dashboardShowsPrivateQuery(sameUserDashboard)).toBe(true);

    source.copyPanel(panel);
    await signOutThroughProfileMenu();
    signInAs(NEXT_USER_ID);

    const nextUserDashboard = emptyCustomGridDashboard();
    nextUserDashboard.pastePanel();
    expect(dashboardShowsPrivateQuery(nextUserDashboard)).toBe(false);
  });

  it('does not let the next user add a legacy copied panel from the add-panel menu after sign-out', async () => {
    config.featureToggles.dashboardNewLayouts = false;
    signInAs(FIRST_USER_ID);
    const source = customGridDashboard(privateVizPanel());
    const plugins = [{ id: 'timeseries', name: 'Time series', sort: 1 } as PanelPluginMeta];

    source.copyPanel(source.state.body.getVizPanels()[0]);
    const sameUserModel = new DashboardModel({ title: 'same user', schemaVersion: 40, panels: [] });
    onPasteCopiedPanel(sameUserModel, getCopiedPanelPlugin(plugins));
    expect(modelShowsPrivateQuery(sameUserModel)).toBe(true);

    source.copyPanel(source.state.body.getVizPanels()[0]);
    await signOutThroughProfileMenu();
    signInAs(NEXT_USER_ID);

    const nextUserModel = new DashboardModel({ title: 'next user', schemaVersion: 40, panels: [] });
    onPasteCopiedPanel(nextUserModel, getCopiedPanelPlugin(plugins));
    expect(modelShowsPrivateQuery(nextUserModel)).toBe(false);
  });

  function track(scene: DashboardScene) {
    deactivate.push(activateFullSceneTree(scene));
    scene.activateSidebar();
    return scene;
  }

  function emptyAutoGridDashboard() {
    return track(
      new DashboardScene({
        title: 'paste target',
        uid: `dash-${deactivate.length}`,
        isEditing: true,
        $timeRange: new SceneTimeRange({ from: 'now-6h', to: 'now' }),
        $data: new DashboardDataLayerSet({ annotationLayers: [] }),
        body: AutoGridLayoutManager.createEmpty(),
      })
    );
  }

  function autoGridDashboard(panel: VizPanel) {
    return track(
      new DashboardScene({
        title: 'source',
        uid: 'dash-source',
        isEditing: true,
        $timeRange: new SceneTimeRange({ from: 'now-6h', to: 'now' }),
        $data: new DashboardDataLayerSet({ annotationLayers: [] }),
        body: new AutoGridLayoutManager({
          layout: new AutoGridLayout({ children: [new AutoGridItem({ body: panel })] }),
        }),
      })
    );
  }

  function emptyCustomGridDashboard() {
    return track(
      new DashboardScene({
        title: 'paste target',
        uid: `grid-${deactivate.length}`,
        isEditing: true,
        $timeRange: new SceneTimeRange({ from: 'now-6h', to: 'now' }),
        body: DefaultGridLayoutManager.createEmpty(),
      })
    );
  }

  function customGridDashboard(panel: VizPanel) {
    return track(
      new DashboardScene({
        title: 'source',
        uid: 'grid-source',
        isEditing: true,
        $timeRange: new SceneTimeRange({ from: 'now-6h', to: 'now' }),
        body: new DefaultGridLayoutManager({
          grid: new SceneGridLayout({
            children: [
              new DashboardGridItem({
                key: 'griditem-1',
                x: 0,
                y: 0,
                width: 12,
                height: 8,
                body: panel,
              }),
            ],
          }),
        }),
      })
    );
  }

  function emptyRowsDashboard() {
    return track(
      new DashboardScene({
        title: 'row target',
        uid: `rows-${deactivate.length}`,
        isEditing: true,
        $timeRange: new SceneTimeRange({ from: 'now-6h', to: 'now' }),
        body: new RowsLayoutManager({ rows: [] }),
      })
    );
  }

  function emptyTabsDashboard() {
    return track(
      new DashboardScene({
        title: 'tab target',
        uid: `tabs-${deactivate.length}`,
        isEditing: true,
        $timeRange: new SceneTimeRange({ from: 'now-6h', to: 'now' }),
        body: new TabsLayoutManager({ tabs: [] }),
      })
    );
  }
});

function privateVizPanel() {
  return new VizPanel({
    title: 'Copied panel',
    pluginId: 'timeseries',
    $data: new SceneQueryRunner({
      datasource: { type: 'prometheus', uid: PRIVATE_DATASOURCE },
      queries: [
        {
          refId: 'A',
          datasource: { type: 'prometheus', uid: PRIVATE_DATASOURCE },
          expr: PRIVATE_QUERY,
        },
      ],
    }),
  });
}

function dashboardShowsPrivateQuery(scene: DashboardScene) {
  return scene.state.body.getVizPanels().some((panel) => {
    const runner = getQueryRunnerFor(panel);
    if (!runner) {
      return false;
    }
    const stored = JSON.stringify({
      datasource: runner.state.datasource,
      queries: runner.state.queries,
    });
    return stored.includes(PRIVATE_QUERY) || stored.includes(PRIVATE_DATASOURCE);
  });
}

function modelShowsPrivateQuery(model: DashboardModel) {
  return model.panels.some((panel) => {
    const stored = JSON.stringify({ datasource: panel.datasource, targets: panel.targets });
    return stored.includes(PRIVATE_QUERY) || stored.includes(PRIVATE_DATASOURCE);
  });
}

function signInAs(id: number) {
  const user = new User();
  user.id = id;
  user.uid = `user-${id}`;
  user.login = `user-${id}`;
  user.isSignedIn = true;
  user.orgId = 1;
  contextSrv.user = user;
  contextSrv.isSignedIn = true;
  if (config.bootData?.user) {
    config.bootData.user.id = id;
    config.bootData.user.uid = user.uid;
    config.bootData.user.login = user.login;
    config.bootData.user.isSignedIn = true;
  }
}

async function signOutThroughProfileMenu() {
  const user = userEvent.setup();
  render(
    <ProfileButton
      profileNode={{ id: 'profile', text: 'Editor', url: '/profile', children: [] }}
      onToggleKioskMode={jest.fn()}
    />
  );
  await user.click(screen.getByRole('button', { name: /profile/i }));
  const signOut = await screen.findByRole('menuitem', { name: /sign out/i });
  signOut.addEventListener('click', (event) => event.preventDefault());
  await user.click(signOut);
  cleanup();

  const reload = jest.fn();
  const previous = window.location;
  Object.defineProperty(window, 'location', {
    configurable: true,
    writable: true,
    value: { reload, assign: jest.fn(), href: previous.href, origin: previous.origin },
  });
  try {
    contextSrv.setLoggedOut();
  } finally {
    Object.defineProperty(window, 'location', {
      configurable: true,
      writable: true,
      value: previous,
    });
  }
}

function pasteFromAddPane(dashboard: DashboardScene) {
  const sidebar = dashboard.state.sidebar;
  sidebar.pastePanel(sidebar.getSelectedObject());
}
