import { config, locationService } from '@grafana/runtime';
import {
  type AdHocFiltersVariable,
  CustomVariable,
  SceneTimeRange,
  SceneVariableSet,
  type TextBoxVariable,
  UrlSyncManager,
} from '@grafana/scenes';
import { contextSrv } from 'app/core/services/context_srv';
import { getTemplateSrv } from 'app/features/templating/template_srv';
import { type DashboardDataDTO } from 'app/types/dashboard';

import { DashboardScene } from '../scene/DashboardScene';
import { AutoGridLayout } from '../scene/layout-auto-grid/AutoGridLayout';
import { AutoGridLayoutManager } from '../scene/layout-auto-grid/AutoGridLayoutManager';
import { RowItem } from '../scene/layout-rows/RowItem';
import { RowsLayoutManager } from '../scene/layout-rows/RowsLayoutManager';
import { transformSaveModelToScene } from '../serialization/transformSaveModelToScene';

import {
  PRESERVED_SCENE_STATE_KEY,
  clearPreservedDashboardState,
  getPreservedSceneStateKey,
  preserveDashboardSceneStateInLocalStorage,
  restoreDashboardStateFromLocalStorage,
} from './dashboardSessionState';

describe('dashboardSessionState', () => {
  beforeAll(() => {
    config.featureToggles.preserveDashboardStateWhenNavigating = true;
  });

  afterAll(() => {
    config.featureToggles.preserveDashboardStateWhenNavigating = false;
  });

  beforeEach(() => {
    window.sessionStorage.clear();
    locationService.replace({ search: '' });
  });

  describe('behavior', () => {
    it('should do nothing if no uid', () => {
      expect(window.sessionStorage.getItem(getPreservedSceneStateKey())).toBeNull();

      preserveDashboardSceneStateInLocalStorage({} as URLSearchParams, undefined);

      expect(window.sessionStorage.getItem(getPreservedSceneStateKey())).toBeNull();
    });

    it('should capture dashboard scene state and save it to session storage', () => {
      const params = new URLSearchParams('from=now-6h&to=now&timezone=browser&var-customVar=a');

      expect(window.sessionStorage.getItem(getPreservedSceneStateKey())).toBeNull();

      preserveDashboardSceneStateInLocalStorage(params, 'uid');

      expect(window.sessionStorage.getItem(getPreservedSceneStateKey())).toBe(
        '?from=now-6h&to=now&timezone=browser&var-customVar=a'
      );
    });
  });

  describe('restoreDashboardStateFromLocalStorage', () => {
    it('should restore dashboard state from session storage', () => {
      window.sessionStorage.setItem(
        getPreservedSceneStateKey(),
        '?var-customVar=b&from=now-5m&to=now&timezone=browser'
      );
      const scene = buildTestScene();

      restoreDashboardStateFromLocalStorage(scene);
      const variable = scene.state.$variables!.getByName('customVar') as CustomVariable;
      const timeRange = scene.state.$timeRange;

      const urlSyncManager = new UrlSyncManager();
      urlSyncManager.initSync(scene);

      expect(variable!.state!.value).toEqual(['b']);
      expect(variable!.state!.text).toEqual(['b']);
      expect(timeRange?.state.from).toEqual('now-5m');
      expect(timeRange?.state.to).toEqual('now');
    });

    it('should use preserved state filters if current location has empty filters state', () => {
      // we have a saved state with filters set
      window.sessionStorage.setItem(
        getPreservedSceneStateKey(),
        '?var-customVar=b&var-nonApplicableVar=b&from=now-5m&to=now&timezone=browser&var-filters=cluster%7C%3D%7Cdev&var-filters=test'
      );

      // but the target location also has filters key with an empty state
      locationService.replace({
        search: 'var-customVar=b&from=now-5m&to=now&timezone=browser&var-filters=',
      });

      // var-filters must also be set on the scene otherwise restore fn will drop the filter url key
      const scene = buildTestScene({
        templating: {
          list: [
            {
              multi: true,
              name: 'customVar',
              query: 'a,b,c',
              type: 'custom',
            },
            {
              name: 'filters',
              type: 'adhoc',
            },
          ],
        },
      });

      restoreDashboardStateFromLocalStorage(scene);

      expect(locationService.getLocation().search).toBe(
        '?var-customVar=b&from=now-5m&to=now&timezone=browser&var-filters=cluster%7C%3D%7Cdev&var-filters=test'
      );

      jest.clearAllMocks();
    });

    it('should remove query params that are not applicable on a target dashboard', () => {
      window.sessionStorage.setItem(
        getPreservedSceneStateKey(),
        '?var-customVar=b&var-nonApplicableVar=b&from=now-5m&to=now&timezone=browser'
      );

      const scene = buildTestScene();

      restoreDashboardStateFromLocalStorage(scene);

      expect(locationService.getLocation().search).toBe('?var-customVar=b&from=now-5m&to=now&timezone=browser');
    });

    it('should preserve valid suffixed variable keys for duplicate names and remove unknown ones', () => {
      window.sessionStorage.setItem(
        getPreservedSceneStateKey(),
        '?var-custom0=dashboardValue&var-custom0-2=rowValue&var-custom0-3=invalidValue&from=now-5m&to=now&timezone=browser'
      );

      const scene = buildDuplicateVariableNameScene();
      restoreDashboardStateFromLocalStorage(scene);

      const restored = new URLSearchParams(locationService.getLocation().search);

      expect(restored.get('var-custom0')).toBe('dashboardValue');
      expect(restored.get('var-custom0-2')).toBe('rowValue');
      expect(restored.has('var-custom0-3')).toBe(false);
      expect(restored.get('from')).toBe('now-5m');
      expect(restored.get('to')).toBe('now');
      expect(restored.get('timezone')).toBe('browser');
    });

    // The same account keeps its own filters. A different account on this tab must not.
    describe('across signed-in accounts', () => {
      const previousFilter = 'previous-account-filter';
      const previousHost = 'previous-account-host';
      let originalUser: { id: number; uid: string; isSignedIn: boolean };
      let originalContextSignedIn: boolean;

      beforeEach(() => {
        originalUser = {
          id: contextSrv.user.id,
          uid: contextSrv.user.uid,
          isSignedIn: contextSrv.user.isSignedIn,
        };
        originalContextSignedIn = contextSrv.isSignedIn;
      });

      afterEach(() => {
        signInAs(originalUser.id, originalUser.uid, originalUser.isSignedIn);
        contextSrv.isSignedIn = originalContextSignedIn;
      });

      it('applies the signed-in account text box and ad hoc filter to the dashboard query', () => {
        signInAs(11, 'account-a');
        preserveAccountFilters(previousFilter, previousHost);

        const scene = buildLeakScene();
        restoreDashboardStateFromLocalStorage(scene);
        syncSceneFromUrl(scene);

        expect(queryForSearchVariable(scene)).toBe(`up{job="${previousFilter}"}`);
        expect(adhocFilterValues(scene)).toContain(previousHost);
      });

      it('does not apply the previous account text box or ad hoc filter after sign-out', () => {
        signInAs(11, 'account-a');
        preserveAccountFilters(previousFilter, previousHost);

        // Logout deletes the session cookie and redirects to login. It leaves this tab's
        // sessionStorage in place, which is what the next account then boots against.
        contextSrv.isSignedIn = false;
        contextSrv.user.isSignedIn = false;
        locationService.replace({ pathname: '/login', search: '' });
        signInAs(22, 'account-b');
        locationService.replace({ pathname: '/d/next-dashboard', search: '' });

        const scene = buildLeakScene();
        restoreDashboardStateFromLocalStorage(scene);
        syncSceneFromUrl(scene);

        expect(queryForSearchVariable(scene)).not.toContain(previousFilter);
        expect(adhocFilterValues(scene)).not.toContain(previousHost);
        expect(locationService.getLocation().search).not.toContain(previousFilter);
        expect(locationService.getLocation().search).not.toContain(previousHost);
        const textbox = scene.state.$variables!.getByName('search') as TextBoxVariable;
        expect(textbox.state.value).not.toBe(previousFilter);
      });

      it('removes the previous account entry from session storage when the next account loads a dashboard', () => {
        signInAs(11, 'account-a');
        preserveAccountFilters(previousFilter, previousHost);
        const previousAccountKey = getPreservedSceneStateKey();

        signInAs(22, 'account-b');
        restoreDashboardStateFromLocalStorage(buildLeakScene());

        expect(window.sessionStorage.getItem(previousAccountKey)).toBeNull();
      });

      it('does not apply state stored under the legacy key that was not scoped to a user', () => {
        signInAs(22, 'account-b');
        window.sessionStorage.setItem(
          PRESERVED_SCENE_STATE_KEY,
          `?var-search=${previousFilter}&var-filters=${encodeURIComponent(`host|=|${previousHost}`)}`
        );

        const scene = buildLeakScene();
        restoreDashboardStateFromLocalStorage(scene);
        syncSceneFromUrl(scene);

        expect(queryForSearchVariable(scene)).not.toContain(previousFilter);
        expect(adhocFilterValues(scene)).not.toContain(previousHost);
        expect(window.sessionStorage.getItem(PRESERVED_SCENE_STATE_KEY)).toBeNull();
      });

      it('clearPreservedDashboardState removes preserved state for every account', () => {
        signInAs(11, 'account-a');
        preserveAccountFilters(previousFilter, previousHost);
        window.sessionStorage.setItem('unrelated-key', 'kept');

        clearPreservedDashboardState();

        expect(window.sessionStorage.getItem(getPreservedSceneStateKey())).toBeNull();
        expect(window.sessionStorage.getItem('unrelated-key')).toBe('kept');
      });
    });

    // handles case when user navigates back to a dashboard with the same state, i.e. using back button
    it('should remove duplicate query params', () => {
      locationService.replace({ search: 'var-customVar=b&from=now-6h&to=now&timezone=browser' });

      window.sessionStorage.setItem(
        getPreservedSceneStateKey(),
        '?var-customVar=b&from=now-5m&to=now&timezone=browser'
      );
      const scene = buildTestScene();

      restoreDashboardStateFromLocalStorage(scene);

      expect(locationService.getLocation().search).toBe('?var-customVar=b&from=now-6h&to=now&timezone=browser');
    });
  });
});

function signInAs(id: number, uid: string, isSignedIn = true) {
  config.bootData.user.id = id;
  config.bootData.user.uid = uid;
  config.bootData.user.isSignedIn = isSignedIn;
  contextSrv.user.id = id;
  contextSrv.user.uid = uid;
  contextSrv.user.isSignedIn = isSignedIn;
  contextSrv.isSignedIn = isSignedIn;
}

function preserveAccountFilters(searchValue: string, hostValue: string) {
  const params = new URLSearchParams();
  params.set('var-search', searchValue);
  params.append('var-filters', `host|=|${hostValue}`);
  params.set('from', 'now-15m');
  params.set('to', 'now');
  params.set('timezone', 'browser');
  preserveDashboardSceneStateInLocalStorage(params, 'previous-dashboard');
}

function syncSceneFromUrl(scene: DashboardScene) {
  new UrlSyncManager().initSync(scene);
}

function queryForSearchVariable(scene: DashboardScene) {
  return getTemplateSrv().replace('up{job="${search}"}', { __sceneObject: { value: scene } });
}

function adhocFilterValues(scene: DashboardScene) {
  const filters = scene.state.$variables!.getByName('filters') as AdHocFiltersVariable;
  return filters.state.filters.map((filter) => filter.value);
}

function buildLeakScene() {
  return buildTestScene({
    templating: {
      list: [
        {
          name: 'search',
          query: 'dashboard-default',
          type: 'textbox',
        },
        {
          name: 'filters',
          type: 'adhoc',
        },
      ],
    },
  });
}

function buildTestScene(overrides?: Partial<DashboardDataDTO>) {
  const testDashboard: DashboardDataDTO = {
    annotations: { list: [] },
    editable: true,
    fiscalYearStartMonth: 0,
    graphTooltip: 0,
    id: 2483,
    links: [],
    panels: [],
    schemaVersion: 39,
    tags: [],
    templating: {
      list: [
        {
          multi: true,
          name: 'customVar',
          query: 'a,b,c',
          type: 'custom',
        },
      ],
    },
    time: {
      from: 'now-6h',
      to: 'now',
    },
    timepicker: {},
    timezone: 'browser',
    title: 'Test dashboard',
    uid: 'edhmd9stpd6o0a',
    version: 24,
    weekStart: '',
    ...overrides,
  };

  const scene = transformSaveModelToScene({ dashboard: testDashboard, meta: {} });

  // Removing data layers to avoid mocking built-in Grafana data source
  scene.setState({ $data: undefined });

  return scene;
}

function buildDuplicateVariableNameScene() {
  const rowScopedVariable = new CustomVariable({ name: 'custom0', query: 'x,y', value: 'x', text: 'x' });
  const row = new RowItem({
    key: 'row-1',
    title: 'row',
    $variables: new SceneVariableSet({ variables: [rowScopedVariable] }),
    layout: new AutoGridLayoutManager({ layout: new AutoGridLayout({ children: [] }) }),
  });

  return new DashboardScene({
    $timeRange: new SceneTimeRange({ from: 'now-6h', to: 'now' }),
    $variables: new SceneVariableSet({
      variables: [new CustomVariable({ name: 'custom0', query: 'a,b', value: 'a', text: 'a' })],
    }),
    body: new RowsLayoutManager({ rows: [row] }),
  });
}
