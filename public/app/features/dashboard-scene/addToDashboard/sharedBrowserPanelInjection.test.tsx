import { act, cleanup, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { of } from 'rxjs';
import { render } from 'test/test-utils';

import { store, type DataQuery, type DataQueryRequest, type DataSourceApi } from '@grafana/data';
import { getPanelPlugin } from '@grafana/data/test';
import {
  config,
  locationService,
  setDataSourceSrv,
  setEchoSrv,
  setPluginImportUtils,
  setPluginLinksHook,
  setRunRequest,
  type DataSourceSrv,
} from '@grafana/runtime';
import { type SceneObject, type SceneQueryRunner } from '@grafana/scenes';
import { type Panel, defaultDashboard } from '@grafana/schema';
import {
  defaultPanelSpec,
  defaultSpec as defaultDashboardV2Spec,
  type Spec as DashboardV2Spec,
} from '@grafana/schema/apis/dashboard.grafana.app/v2';
import { ProfileButton } from 'app/core/components/AppChrome/TopBar/ProfileButton';
import { contextSrv } from 'app/core/services/context_srv';
import { Echo } from 'app/core/services/echo/Echo';
import { type DashboardWithAccessInfo } from 'app/features/dashboard/api/types';
import { runRequest } from 'app/features/query/state/runRequest';
import { AccessControlAction } from 'app/types/accessControl';
import { DASHBOARD_FROM_LS_KEY, type DashboardDTO } from 'app/types/dashboard';

import { type DashboardScene } from '../scene/DashboardScene';
import { transformSaveModelSchemaV2ToScene } from '../serialization/transformSaveModelSchemaV2ToScene';
import { transformSaveModelToScene } from '../serialization/transformSaveModelToScene';
import { DashboardSidebarSplitter } from '../sidebar/DashboardSidebarSplitter';
import { getQueryRunnerFor } from '../utils/getQueryRunnerFor';

import { AddToDashboardForm } from './AddToDashboardForm';

// Query the previous user leaves behind. Distinct from anything on the victim dashboard.
const FOREIGN_EXPR = 'sum by (user) (rate(shared_browser_query_injection_total[5m]))';
const SHARED_DS_UID = 'shared-browser-ds';
const PREVIOUS_USER_ID = 11;
const NEXT_USER_ID = 22;
const VICTIM_TITLE = 'Victim overview';

setPluginImportUtils({
  importPanelPlugin: () => Promise.resolve(getPanelPlugin({})),
  getPanelPluginFromCache: () => undefined,
});

setPluginLinksHook(() => ({ links: [], isLoading: false }));

setRunRequest(runRequest);
setEchoSrv(new Echo());

jest.mock('app/core/hooks/useMediaQueryMinWidth', () => ({
  useMediaQueryMinWidth: () => true,
}));

jest.mock('@grafana/assistant', () => ({
  useAssistant: jest.fn().mockReturnValue({
    isAvailable: false,
    isLoading: false,
    openAssistant: jest.fn(),
    closeAssistant: jest.fn(),
    toggleAssistant: jest.fn(),
  }),
}));

jest.mock('app/core/components/AppChrome/ExtensionSidebar/ExtensionSidebarProvider', () => ({
  useExtensionSidebarContext: jest.fn().mockReturnValue({
    isOpen: false,
    dockedComponentId: undefined,
    setDockedComponentId: jest.fn(),
    availableComponents: new Map(),
    extensionSidebarWidth: 400,
    setExtensionSidebarWidth: jest.fn(),
  }),
}));

type IssuedQuery = {
  userId: number;
  targets: DataQuery[];
};

const issuedQueries: IssuedQuery[] = [];

function isForeignQuery(query: DataQuery): boolean {
  return 'expr' in query && query.expr === FOREIGN_EXPR;
}

function signInAs(id: number, login: string) {
  const user = contextSrv.user;
  user.id = id;
  user.uid = `user-${id}`;
  user.login = login;
  user.email = `${login}@example.com`;
  user.name = login;
  user.isSignedIn = true;
  user.permissions = {
    [AccessControlAction.DashboardsCreate]: true,
    [AccessControlAction.DashboardsWrite]: true,
  };
  contextSrv.isSignedIn = true;
  config.bootData = {
    ...config.bootData,
    user: {
      ...config.bootData?.user,
      id,
      uid: user.uid,
      login,
      email: user.email,
      name: user.name,
      isSignedIn: true,
      permissions: user.permissions,
    },
  };
}

function previousUserPanel(): Panel {
  const target = {
    refId: 'A',
    datasource: { type: 'prometheus', uid: SHARED_DS_UID },
    expr: FOREIGN_EXPR,
  } as DataQuery;

  return {
    type: 'timeseries',
    title: 'Previous user panel',
    datasource: { type: 'prometheus', uid: SHARED_DS_UID },
    gridPos: { x: 0, y: 0, w: 12, h: 8 },
    targets: [target],
  };
}

/**
 * Previous user submits Add to dashboard → Open in new tab, then signs out
 * before any dashboard scene reads the stored panel. localStorage survives
 * that navigation, which is the handoff under test.
 */
async function leavePanelForNextBrowserUser(user: ReturnType<typeof userEvent.setup>) {
  signInAs(PREVIOUS_USER_ID, 'previous.user');
  locationService.push('/explore');

  render(
    <AddToDashboardForm
      onClose={() => undefined}
      options={undefined}
      buildPanel={() => previousUserPanel()}
    />
  );

  await user.click(screen.getByRole('button', { name: /open in new tab/i }));
  cleanup();

  render(
    <ProfileButton
      profileNode={{ id: 'profile', text: 'Previous User' }}
      onToggleKioskMode={() => undefined}
    />
  );
  await user.click(screen.getByRole('button', { name: /profile/i }));
  const signOut = await screen.findByRole('menuitem', { name: /sign out/i });
  // The menu item is a link to /logout. Stop the browser from leaving jsdom, but
  // let the component's own click handler run first.
  signOut.addEventListener('click', (event) => event.preventDefault(), { capture: true });
  await user.click(signOut);
  cleanup();

  signInAs(NEXT_USER_ID, 'next.user');
}

function victimV1Scene(): DashboardScene {
  const dto: DashboardDTO = {
    meta: { canEdit: true, canSave: true },
    dashboard: {
      ...defaultDashboard,
      title: 'Victim dashboard',
      uid: 'victim-dash',
      panels: [
        {
          id: 1,
          type: 'text',
          title: VICTIM_TITLE,
          gridPos: { x: 0, y: 0, w: 12, h: 4 },
          targets: [],
        },
      ],
    },
  };
  return transformSaveModelToScene(dto);
}

function victimV2Scene(): DashboardScene {
  const spec: DashboardV2Spec = {
    ...defaultDashboardV2Spec(),
    title: 'Victim dashboard',
    elements: {
      'panel-1': {
        kind: 'Panel',
        spec: {
          ...defaultPanelSpec(),
          id: 1,
          title: VICTIM_TITLE,
        },
      },
    },
    layout: {
      kind: 'GridLayout',
      spec: {
        items: [
          {
            kind: 'GridLayoutItem',
            spec: {
              x: 0,
              y: 0,
              width: 12,
              height: 8,
              element: { kind: 'ElementReference', name: 'panel-1' },
            },
          },
        ],
      },
    },
  };
  const dto: DashboardWithAccessInfo<DashboardV2Spec> = {
    kind: 'DashboardWithAccessInfo',
    apiVersion: 'v2',
    metadata: {
      name: 'victim-dash',
      namespace: 'default',
      labels: {},
      generation: 1,
      resourceVersion: '1',
      creationTimestamp: '2026-01-01T00:00:00Z',
      annotations: {},
    },
    spec,
    access: { canEdit: true, canSave: true },
  };
  return transformSaveModelSchemaV2ToScene(dto);
}

function collectQueryRunners(scene: SceneObject): SceneQueryRunner[] {
  const runners: SceneQueryRunner[] = [];
  const visit = (object: SceneObject) => {
    const runner = getQueryRunnerFor(object);
    if (runner && !runners.includes(runner)) {
      runners.push(runner);
    }
    object.forEachChild(visit);
  };
  visit(scene);
  return runners;
}

/**
 * Panel render measures a width and activates the query runner, which then calls
 * the datasource. Mirror that here for every runner already attached to the scene.
 */
function executeAttachedPanelQueries(scene: DashboardScene) {
  for (const runner of collectQueryRunners(scene)) {
    runner.setContainerWidth(500);
    if (!runner.isActive) {
      runner.activate();
    }
  }
}

type LoadMode = 'sidebar-renderer' | 'sidebar-already-active' | 'layouts-disabled';

async function openVictimDashboard(schema: 'v1' | 'v2', mode: LoadMode) {
  config.featureToggles.dashboardNewLayouts = mode !== 'layouts-disabled';
  locationService.push('/d/victim-dash');
  const scene = schema === 'v1' ? victimV1Scene() : victimV2Scene();
  const releases: Array<() => void> = [];

  try {
    if (mode === 'sidebar-already-active') {
      releases.push(scene.state.sidebar.activate());
    }

    releases.push(scene.activate());

    if (mode === 'sidebar-renderer') {
      render(<DashboardSidebarSplitter dashboard={scene} />);
    }

    executeAttachedPanelQueries(scene);
  } catch (error) {
    releases.forEach((release) => release());
    throw error;
  }

  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 0));
  });

  return { scene, release: () => releases.forEach((release) => release()) };
}

describe('add to dashboard shared browser storage', () => {
  const originalLayouts = config.featureToggles.dashboardNewLayouts;
  const originalNewsFeed = config.newsFeedEnabled;
  const originalDisableSignout = config.auth.disableSignoutMenu;
  let openSpy: jest.SpyInstance;

  beforeEach(() => {
    issuedQueries.length = 0;
    store.delete(DASHBOARD_FROM_LS_KEY);
    config.newsFeedEnabled = false;
    config.auth.disableSignoutMenu = false;
    openSpy = jest.spyOn(window, 'open').mockImplementation(() => ({}) as Window);

    const datasource = {
      name: 'Shared browser datasource',
      type: 'prometheus',
      uid: SHARED_DS_UID,
      meta: { id: 'prometheus' },
      getRef: () => ({ type: 'prometheus', uid: SHARED_DS_UID }),
      filterQuery: () => true,
      query: (request: DataQueryRequest) => {
        issuedQueries.push({ userId: contextSrv.user.id, targets: request.targets });
        return of({ data: [] });
      },
    } as DataSourceApi;

    setDataSourceSrv({
      get: async () => datasource,
      getList: () => [],
      getInstanceSettings: () => undefined,
    } as unknown as DataSourceSrv);
  });

  afterEach(() => {
    cleanup();
    openSpy.mockRestore();
    config.featureToggles.dashboardNewLayouts = originalLayouts;
    config.newsFeedEnabled = originalNewsFeed;
    config.auth.disableSignoutMenu = originalDisableSignout;
    store.delete(DASHBOARD_FROM_LS_KEY);
    window.localStorage.clear();
  });

  it.each<{ schema: 'v1' | 'v2'; mode: LoadMode }>([
    { schema: 'v1', mode: 'sidebar-renderer' },
    { schema: 'v1', mode: 'sidebar-already-active' },
    { schema: 'v1', mode: 'layouts-disabled' },
    { schema: 'v2', mode: 'sidebar-renderer' },
  ])(
    'does not run or save a previous user query when the next user opens a $schema dashboard ($mode)',
    async ({ schema, mode }) => {
      const user = userEvent.setup();
      await leavePanelForNextBrowserUser(user);
      expect(contextSrv.user.id).toBe(NEXT_USER_ID);

      const { scene, release } = await openVictimDashboard(schema, mode);
      try {
        await waitFor(() => {
          const foreignRunners = collectQueryRunners(scene).filter((runner) =>
            runner.state.queries.some(isForeignQuery)
          );
          // Once a foreign query is attached, the runner must have had a chance to execute it.
          if (foreignRunners.length > 0) {
            expect(issuedQueries.some((entry) => entry.targets.some(isForeignQuery))).toBe(true);
          }
        });

        const saved = JSON.stringify(scene.getSaveModel());
        const executedAsNextUser = issuedQueries.filter(
          (entry) => entry.userId === NEXT_USER_ID && entry.targets.some(isForeignQuery)
        );

        expect(saved).toContain(VICTIM_TITLE);
        expect({
          attachedToDashboard: collectQueryRunners(scene).some((runner) => runner.state.queries.some(isForeignQuery)),
          executedAsNextUser: executedAsNextUser.length > 0,
          writtenIntoSaveModel: saved.includes(FOREIGN_EXPR),
        }).toEqual({
          attachedToDashboard: false,
          executedAsNextUser: false,
          writtenIntoSaveModel: false,
        });
      } finally {
        release();
      }
    }
  );
});
