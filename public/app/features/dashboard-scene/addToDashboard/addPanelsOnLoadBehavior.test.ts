import { store } from '@grafana/data';
import { config } from '@grafana/runtime';
import { SceneGridLayout, SceneTimeRange, VizPanel } from '@grafana/scenes';
import { contextSrv } from 'app/core/services/context_srv';
import { DASHBOARD_FROM_LS_KEY, type DashboardFromLocalStorageDTO } from 'app/types/dashboard';

import { DashboardScene } from '../scene/DashboardScene';
import { DefaultGridLayoutManager } from '../scene/layout-default/DefaultGridLayoutManager';

import { addPanelsOnLoadBehavior } from './addPanelsOnLoadBehavior';

const CURRENT_USER_ID = 7;
const OTHER_USER_ID = 8;

function buildTestDTO(
  overrides: Partial<DashboardFromLocalStorageDTO['dashboard']> = {},
  userId = CURRENT_USER_ID
): DashboardFromLocalStorageDTO {
  return {
    userId,
    meta: {},
    dashboard: {
      title: '',
      uid: '',
      schemaVersion: 42,
      panels: [{ id: 1, type: 'timeseries', title: 'Test Panel', gridPos: { x: 0, y: 0, w: 12, h: 8 } }],
      ...overrides,
    },
  };
}

function buildTestScene(): DashboardScene {
  return new DashboardScene({
    title: 'Test Dashboard',
    uid: 'test-uid',
    $timeRange: new SceneTimeRange({}),
    body: new DefaultGridLayoutManager({
      grid: new SceneGridLayout({ children: [] }),
    }),
  });
}

describe('addPanelsOnLoadBehavior', () => {
  const originalFT = config.featureToggles.dashboardNewLayouts;
  const originalUserId = contextSrv.user.id;

  beforeEach(() => {
    config.featureToggles.dashboardNewLayouts = true;
    contextSrv.user.id = CURRENT_USER_ID;
  });

  afterEach(() => {
    config.featureToggles.dashboardNewLayouts = originalFT;
    contextSrv.user.id = originalUserId;
    store.delete(DASHBOARD_FROM_LS_KEY);
  });

  describe('when there is no data in localStorage', () => {
    it('does not call scene.addPanel and does not throw', () => {
      const scene = buildTestScene();
      scene.state.sidebar.activate();
      const addPanelSpy = jest.spyOn(scene, 'addPanel');

      addPanelsOnLoadBehavior(scene);

      expect(addPanelSpy).not.toHaveBeenCalled();
      expect(() => addPanelsOnLoadBehavior(scene)).not.toThrow();
    });
  });

  describe('when data is present in localStorage', () => {
    it('always clears the LS key', () => {
      store.setObject(DASHBOARD_FROM_LS_KEY, buildTestDTO());
      const scene = buildTestScene();
      scene.state.sidebar.activate();

      addPanelsOnLoadBehavior(scene);
      expect(store.exists(DASHBOARD_FROM_LS_KEY)).toBe(false);
    });

    it('adds each panel to the scene via scene.addPanel', () => {
      store.setObject(DASHBOARD_FROM_LS_KEY, buildTestDTO());
      const scene = buildTestScene();
      scene.state.sidebar.activate();
      const addPanelSpy = jest.spyOn(scene, 'addPanel');

      addPanelsOnLoadBehavior(scene);

      expect(addPanelSpy).toHaveBeenCalledTimes(1);
      expect(addPanelSpy).toHaveBeenCalledWith(expect.any(VizPanel));
    });

    it('adds multiple panels when DTO contains multiple panels', () => {
      store.setObject(
        DASHBOARD_FROM_LS_KEY,
        buildTestDTO({
          panels: [
            { id: 1, type: 'timeseries', title: 'Panel 1', gridPos: { x: 0, y: 0, w: 12, h: 8 } },
            { id: 2, type: 'table', title: 'Panel 2', gridPos: { x: 0, y: 8, w: 12, h: 8 } },
          ],
        })
      );
      const scene = buildTestScene();
      scene.state.sidebar.activate();
      const addPanelSpy = jest.spyOn(scene, 'addPanel');

      addPanelsOnLoadBehavior(scene);

      expect(addPanelSpy).toHaveBeenCalledTimes(2);
    });
  });

  describe('when the stored panels do not belong to the signed-in user', () => {
    it.each([
      { name: 'stored by another user', stored: () => buildTestDTO({}, OTHER_USER_ID) },
      { name: 'without a user id', stored: () => ({ ...buildTestDTO(), userId: undefined }) },
      { name: 'with a non-numeric user id', stored: () => ({ ...buildTestDTO(), userId: String(CURRENT_USER_ID) }) },
    ])('ignores and clears panels $name', ({ stored }) => {
      store.setObject(DASHBOARD_FROM_LS_KEY, stored());
      const scene = buildTestScene();
      scene.state.sidebar.activate();
      const addPanelSpy = jest.spyOn(scene, 'addPanel');

      addPanelsOnLoadBehavior(scene);

      expect(addPanelSpy).not.toHaveBeenCalled();
      expect(store.exists(DASHBOARD_FROM_LS_KEY)).toBe(false);
    });

    it('ignores panels when a different user is signed in by the time the sidebar activates', () => {
      store.setObject(DASHBOARD_FROM_LS_KEY, buildTestDTO());
      const scene = buildTestScene();
      const addPanelSpy = jest.spyOn(scene, 'addPanel');

      addPanelsOnLoadBehavior(scene);
      contextSrv.user.id = OTHER_USER_ID;
      scene.state.sidebar.activate();

      expect(addPanelSpy).not.toHaveBeenCalled();
    });

    it('ignores panels stored by another user when new layouts are disabled', () => {
      config.featureToggles.dashboardNewLayouts = false;
      store.setObject(DASHBOARD_FROM_LS_KEY, buildTestDTO({}, OTHER_USER_ID));
      const scene = buildTestScene();
      const addPanelSpy = jest.spyOn(scene, 'addPanel');

      addPanelsOnLoadBehavior(scene);

      expect(addPanelSpy).not.toHaveBeenCalled();
    });

    it('does not apply the stored time range', () => {
      store.setObject(DASHBOARD_FROM_LS_KEY, buildTestDTO({ time: { from: 'now-6h', to: 'now' } }, OTHER_USER_ID));
      const scene = buildTestScene();
      scene.state.sidebar.activate();
      const originalFrom = scene.state.$timeRange?.state.from;

      addPanelsOnLoadBehavior(scene);

      expect(scene.state.$timeRange?.state.from).toBe(originalFrom);
    });
  });

  it('defers panel addition until sidebar activates when it is not yet active', () => {
    store.setObject(DASHBOARD_FROM_LS_KEY, buildTestDTO());
    const scene = buildTestScene();
    const addPanelSpy = jest.spyOn(scene, 'addPanel');

    addPanelsOnLoadBehavior(scene);

    expect(addPanelSpy).not.toHaveBeenCalled();

    scene.state.sidebar.activate();

    expect(addPanelSpy).toHaveBeenCalledTimes(1);
    expect(addPanelSpy).toHaveBeenCalledWith(expect.any(VizPanel));
  });

  describe('time range', () => {
    it('updates the scene time range when the DTO includes time', () => {
      const dto = buildTestDTO({ time: { from: 'now-6h', to: 'now' } });
      store.setObject(DASHBOARD_FROM_LS_KEY, dto);
      const scene = buildTestScene();
      scene.state.sidebar.activate();

      addPanelsOnLoadBehavior(scene);

      expect(scene.state.$timeRange?.state.from).toBe('now-6h');
      expect(scene.state.$timeRange?.state.to).toBe('now');
    });

    it('does not modify the scene time range when the DTO has no time', () => {
      store.setObject(DASHBOARD_FROM_LS_KEY, buildTestDTO());
      const scene = buildTestScene();
      scene.state.sidebar.activate();
      const originalFrom = scene.state.$timeRange?.state.from;
      const originalTo = scene.state.$timeRange?.state.to;

      addPanelsOnLoadBehavior(scene);

      expect(scene.state.$timeRange?.state.from).toBe(originalFrom);
      expect(scene.state.$timeRange?.state.to).toBe(originalTo);
    });
  });
});
