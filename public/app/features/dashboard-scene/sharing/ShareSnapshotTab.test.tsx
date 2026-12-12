import { SceneTimeRange, VizPanel } from '@grafana/scenes';
import { type Spec as DashboardV2Spec } from '@grafana/schema/apis/dashboard.grafana.app/v2';
import { type notifyApp } from 'app/core/reducers/appNotification';
import { type DashboardWithAccessInfo } from 'app/features/dashboard/api/types';
import {
  getDashboardSnapshotSrv,
  type DashboardSnapshotSrv,
  type SnapshotCreateResponse,
} from 'app/features/dashboard/services/SnapshotSrv';
import { dispatch } from 'app/store/store';
import { type AppNotification, AppNotificationSeverity } from 'app/types/appNotifications';

import { DashboardDataLayerSet } from '../scene/DashboardDataLayerSet';
import { DashboardScene } from '../scene/DashboardScene';
import { DefaultGridLayoutManager } from '../scene/layout-default/DefaultGridLayoutManager';
import { transformSaveModelSchemaV2ToScene } from '../serialization/transformSaveModelSchemaV2ToScene';
import { DashboardInteractions } from '../utils/interactions';

import { ShareSnapshot } from './ShareButton/share-snapshot/ShareSnapshot';
import {
  formatSnapshotSize,
  getExpireOptions,
  getSnapshotPayloadSizeBytes,
  ShareSnapshotTab,
} from './ShareSnapshotTab';

jest.mock('app/features/dashboard/services/SnapshotSrv', () => ({
  getDashboardSnapshotSrv: jest.fn(),
}));

jest.mock('app/store/store', () => ({
  ...jest.requireActual('app/store/store'),
  dispatch: jest.fn(),
}));

const SNAPSHOT_SHARE_CONFIGURATION = 'grafana.dashboard.snapshot.shareConfiguration';

const ONE_HOUR = 60 * 60;
const ONE_WEEK = 60 * 60 * 24 * 7;

let createSnapshot: jest.Mock<Promise<SnapshotCreateResponse>>;

describe('ShareSnapshotTab', () => {
  beforeEach(() => {
    window.localStorage.clear();
    jest.clearAllMocks();
    createSnapshot = jest.fn().mockResolvedValue({ key: 'abc', url: '/dashboard/snapshot/abc', deleteUrl: '' });
    jest.mocked(getDashboardSnapshotSrv).mockReturnValue(buildSnapshotSrv(createSnapshot));
  });

  describe('expire option persistence', () => {
    it('defaults to "1 Week" when nothing is stored', () => {
      const tab = buildSnapshotTab();

      expect(tab.state.selectedExpireOption.value).toBe(ONE_WEEK);
    });

    it('persists the selected expire option to local storage on change', () => {
      const tab = buildSnapshotTab();

      tab.onExpireChange(ONE_HOUR);

      expect(tab.state.selectedExpireOption?.value).toBe(ONE_HOUR);
      expect(readStoredConfiguration()).toEqual({ expirationTime: ONE_HOUR });
    });

    it('persists the "Never" (0) option', () => {
      const tab = buildSnapshotTab();

      tab.onExpireChange(0);

      expect(tab.state.selectedExpireOption?.value).toBe(0);
      expect(readStoredConfiguration()).toEqual({ expirationTime: 0 });
    });

    it('pre-populates the expire option from local storage when opened', () => {
      seedStoredConfiguration({ expirationTime: ONE_HOUR });

      const tab = buildSnapshotTab();

      expect(tab.state.selectedExpireOption.value).toBe(ONE_HOUR);
    });

    it('falls back to the default when the stored value is not a valid option', () => {
      seedStoredConfiguration({ expirationTime: 12345 });

      const tab = buildSnapshotTab();

      expect(tab.state.selectedExpireOption.value).toBe(ONE_WEEK);
    });

    it('does not store anything until the user changes the option', () => {
      buildSnapshotTab();

      expect(readStoredConfiguration()).toBeUndefined();
    });

    it('only stores known expire option values', () => {
      const tab = buildSnapshotTab();
      const validValues = getExpireOptions().map((o) => o.value);

      tab.onExpireChange(ONE_HOUR);

      expect(validValues).toContain(readStoredConfiguration()?.expirationTime);
    });
  });

  describe('getSnapshotPayloadSizeBytes', () => {
    // The request sends UTF-8, so a `.length` measurement would undercount every non-ASCII
    // series name or label value embedded in the snapshot data.
    it.each([
      { desc: 'ASCII only', payload: { a: 'b' }, expected: 9 },
      { desc: 'a two-byte character', payload: { a: 'é' }, expected: 10 },
      { desc: 'a four-byte character', payload: { a: '😀' }, expected: 12 },
    ])('measures $desc as $expected bytes', ({ payload, expected }) => {
      expect(getSnapshotPayloadSizeBytes(payload)).toBe(expected);
    });
  });

  describe('formatSnapshotSize', () => {
    // Rounded up, so a payload fractionally over the limit never renders as equal to the limit
    // the same message quotes — the limit itself renders as "16.0 MiB".
    it.each([
      { desc: 'a payload exactly at the 16 MiB limit', bytes: 16 * 1024 * 1024, expected: '16.0 MiB' },
      { desc: 'a payload one byte over the limit', bytes: 16 * 1024 * 1024 + 1, expected: '16.1 MiB' },
      { desc: 'a payload below one kibibyte', bytes: 341, expected: '341.0 B' },
    ])('renders $desc as $expected', ({ bytes, expected }) => {
      expect(formatSnapshotSize(bytes)).toBe(expected);
    });
  });

  describe('payload size guard', () => {
    it('publishes the snapshot when the payload is under the limit', async () => {
      const reportInteraction = jest.spyOn(DashboardInteractions, 'publishSnapshotLocalClicked');
      const tab = parentToScene((scene) => new ShareSnapshotTab({ dashboardRef: scene.getRef() }));

      const response = await tab.onSnapshotCreate();

      expect(response).toEqual({ key: 'abc', url: '/dashboard/snapshot/abc', deleteUrl: '' });
      expect(createSnapshot).toHaveBeenCalledTimes(1);
      expect(createSnapshot.mock.calls[0][0]).toMatchObject({
        name: 'my dashboard',
        expires: ONE_WEEK,
        external: false,
      });
      expect(reportInteraction).toHaveBeenCalledWith({ expires: ONE_WEEK, shareResource: 'dashboard' });
    });

    it('still reports the publish interaction when the payload is over the limit', async () => {
      const reportInteraction = jest.spyOn(DashboardInteractions, 'publishSnapshotLocalClicked');
      const tab = parentToScene((scene) => new TinyLimitShareSnapshotTab({ dashboardRef: scene.getRef() }));

      await expect(tab.onSnapshotCreate()).rejects.toThrow();

      expect(reportInteraction).toHaveBeenCalledWith({ expires: ONE_WEEK, shareResource: 'dashboard' });
    });

    it('rejects without posting when the payload is over the limit', async () => {
      const tab = parentToScene((scene) => new TinyLimitShareSnapshotTab({ dashboardRef: scene.getRef() }));

      // the limit is rendered from maxPayloadSizeBytes, which the subclass sets to 10
      await expect(tab.onSnapshotCreate()).rejects.toThrow('over the 10.0 B limit');

      expect(createSnapshot).not.toHaveBeenCalled();
    });

    it('notifies the user with a way to shrink the snapshot when the payload is over the limit', async () => {
      const tab = parentToScene((scene) => new TinyLimitShareSnapshotTab({ dashboardRef: scene.getRef() }));

      await expect(tab.onSnapshotCreate()).rejects.toThrow();

      const notification = getDispatchedNotification();
      expect(notification.severity).toBe(AppNotificationSeverity.Error);
      expect(notification.title).toBe('Snapshot is too large to publish');
      expect(notification.text).toContain('Snapshot a single panel, shorten the time range');
    });
  });
});

// Exercises the guard without serializing a payload over the real 16 MiB limit
class TinyLimitShareSnapshotTab extends ShareSnapshotTab {
  protected override maxPayloadSizeBytes = 10;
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

function getDispatchedNotification(): AppNotification {
  const [action] = jest.mocked(dispatch).mock.calls[0];
  // dispatch is typed over the whole action union; these tests only ever dispatch notifyApp
  // eslint-disable-next-line @typescript-eslint/consistent-type-assertions
  return (action as ReturnType<typeof notifyApp>).payload;
}

function buildScene() {
  return new DashboardScene({
    title: 'my dashboard',
    uid: 'dash-1',
    meta: { canEdit: true },
    $timeRange: new SceneTimeRange({}),
    body: DefaultGridLayoutManager.fromVizPanels([]),
  });
}

function buildSnapshotTab() {
  return new ShareSnapshotTab({ dashboardRef: buildScene().getRef() });
}

// onSnapshotCreate resolves the time range through the scene graph, so the tab needs a parent
function parentToScene<T extends ShareSnapshotTab>(build: (scene: DashboardScene) => T): T {
  const scene = buildScene();
  const tab = build(scene);
  scene.setState({ overlay: tab });

  return tab;
}

function readStoredConfiguration(): { expirationTime: number } | undefined {
  const stored = window.localStorage.getItem(SNAPSHOT_SHARE_CONFIGURATION);
  return stored ? JSON.parse(stored) : undefined;
}

function seedStoredConfiguration(config: { expirationTime: number }) {
  window.localStorage.setItem(SNAPSHOT_SHARE_CONFIGURATION, JSON.stringify(config));
}

const PROM_EXPR = 'rate(http_requests_total{job="checkout"}[5m])';
const ELASTIC_QUERY = 'status:500 AND service:checkout';
const LOKI_EXPR = '{job="checkout"} |= "payment-failed"';
const DISABLED_EXPR = 'kube_pod_info{namespace="restricted"}';

describe('schema v2 snapshot publish', () => {
  beforeEach(() => {
    createSnapshot = jest.fn().mockResolvedValue({ key: 'abc', url: '/dashboard/snapshot/abc', deleteUrl: '' });
    jest.mocked(getDashboardSnapshotSrv).mockReturnValue(buildSnapshotSrv(createSnapshot));
  });

  it.each(['dashboard.grafana.app/v2', 'dashboard.grafana.app/v2beta1', 'dashboard.grafana.app/v2alpha1'])(
    'posts a local snapshot without annotation queries for %s',
    async (apiVersion) => {
      const scene = loadV2Dashboard(apiVersion);
      expect(annotationQuery(scene, 'Prom errors')?.target).toMatchObject({ expr: PROM_EXPR, refId: 'Anno' });
      expect(annotationQuery(scene, 'Prom errors')?.datasource).toEqual({
        type: 'prometheus',
        uid: 'prom-datasource-uid',
      });
      expect(annotationQuery(scene, 'Elastic errors')?.target).toMatchObject({ query: ELASTIC_QUERY });
      expect(annotationQuery(scene, 'Checkout logs')?.target).toMatchObject({ expr: LOKI_EXPR });
      expect(annotationQuery(scene, 'Disabled cluster query')?.target).toMatchObject({ expr: DISABLED_EXPR });

      const tab = new ShareSnapshotTab({ dashboardRef: scene.getRef() });
      scene.setState({ overlay: tab });

      await tab.onSnapshotCreate(false);

      const posted = postedDashboard();
      expect(posted.annotations?.map((annotation) => annotation.spec)).toEqual([
        {
          name: 'Annotations & Alerts',
          enable: true,
          iconColor: 'rgba(0, 211, 255, 1)',
          builtIn: true,
          hide: true,
        },
        {
          name: 'Prom errors',
          enable: true,
          iconColor: 'red',
          builtIn: false,
          hide: false,
        },
        {
          name: 'Elastic errors',
          enable: true,
          iconColor: 'orange',
          builtIn: false,
          hide: false,
        },
        {
          name: 'Checkout logs',
          enable: true,
          iconColor: 'blue',
          builtIn: false,
          hide: true,
        },
      ]);
      expect(serializedSnapshot()).not.toContain(PROM_EXPR);
      expect(serializedSnapshot()).not.toContain(ELASTIC_QUERY);
      expect(serializedSnapshot()).not.toContain(LOKI_EXPR);
      expect(serializedSnapshot()).not.toContain(DISABLED_EXPR);
      expect(serializedSnapshot()).not.toContain('prom-datasource-uid');
      expect(serializedSnapshot()).not.toContain('es-datasource-uid');
      expect(serializedSnapshot()).not.toContain('loki-datasource-uid');
    }
  );

  it('posts an external snapshot of one panel without annotation queries', async () => {
    const scene = loadV2Dashboard('dashboard.grafana.app/v2beta1');
    const panel = new VizPanel({ key: 'panel-1', pluginId: 'timeseries', title: 'Requests' });
    const tab = new ShareSnapshot({ dashboardRef: scene.getRef(), panelRef: panel.getRef() });
    scene.setState({ overlay: tab });

    await tab.onSnapshotCreate(true);

    expect(createSnapshot.mock.calls[0][0].external).toBe(true);
    expect(postedDashboard().annotations?.every((annotation) => annotation.spec.query === undefined)).toBe(true);
    expect(serializedSnapshot()).not.toContain(PROM_EXPR);
    expect(serializedSnapshot()).not.toContain(ELASTIC_QUERY);
    expect(serializedSnapshot()).not.toContain(LOKI_EXPR);
    expect(serializedSnapshot()).not.toContain('prom-datasource-uid');
    expect(serializedSnapshot()).not.toContain('es-datasource-uid');
  });
});

function annotationQuery(scene: DashboardScene, name: string) {
  const layers = (scene.state.$data as DashboardDataLayerSet).state.annotationLayers;
  return layers.find((layer) => layer.state.query.name === name)?.state.query;
}

function postedDashboard(): DashboardV2Spec {
  return createSnapshot.mock.calls[0][0].dashboard as DashboardV2Spec;
}

function serializedSnapshot(): string {
  return JSON.stringify(createSnapshot.mock.calls[0][0]);
}

function loadV2Dashboard(apiVersion: string): DashboardScene {
  const dto: DashboardWithAccessInfo<DashboardV2Spec> = {
    kind: 'DashboardWithAccessInfo',
    apiVersion,
    metadata: {
      name: 'checkout-dash',
      creationTimestamp: '2024-01-01T00:00:00.000Z',
      resourceVersion: '1',
      generation: 1,
    },
    spec: {
      title: 'Checkout',
      editable: true,
      preload: false,
      liveNow: false,
      cursorSync: 'Off',
      links: [],
      tags: [],
      timeSettings: {
        from: 'now-6h',
        to: 'now',
        timezone: 'browser',
        hideTimepicker: false,
        autoRefresh: '',
        autoRefreshIntervals: ['5s'],
        fiscalYearStartMonth: 0,
      },
      variables: [],
      elements: {},
      layout: { kind: 'GridLayout', spec: { items: [] } },
      annotations: [
        {
          kind: 'AnnotationQuery',
          spec: {
            name: 'Annotations & Alerts',
            enable: true,
            hide: true,
            iconColor: 'rgba(0, 211, 255, 1)',
            builtIn: true,
            query: {
              kind: 'DataQuery',
              group: 'grafana',
              version: 'v0',
              datasource: { name: '-- Grafana --' },
              spec: {},
            },
          },
        },
        {
          kind: 'AnnotationQuery',
          spec: {
            name: 'Prom errors',
            enable: true,
            hide: false,
            iconColor: 'red',
            builtIn: false,
            filter: { exclude: false, ids: [3, 9] },
            query: {
              kind: 'DataQuery',
              group: 'prometheus',
              version: 'v0',
              datasource: { name: 'prom-datasource-uid' },
              spec: { expr: PROM_EXPR, refId: 'Anno' },
            },
          },
        },
        {
          kind: 'AnnotationQuery',
          spec: {
            name: 'Elastic errors',
            enable: true,
            hide: false,
            iconColor: 'orange',
            builtIn: false,
            query: {
              kind: 'DataQuery',
              group: 'elasticsearch',
              version: 'v0',
              datasource: { name: 'es-datasource-uid' },
              spec: { query: ELASTIC_QUERY, timeField: '@timestamp' },
            },
          },
        },
        {
          kind: 'AnnotationQuery',
          spec: {
            name: 'Checkout logs',
            enable: true,
            hide: true,
            iconColor: 'blue',
            builtIn: false,
            query: {
              kind: 'DataQuery',
              group: 'loki',
              version: 'v0',
              datasource: { name: 'loki-datasource-uid' },
              spec: { expr: LOKI_EXPR },
            },
          },
        },
        {
          kind: 'AnnotationQuery',
          spec: {
            name: 'Disabled cluster query',
            enable: false,
            hide: false,
            iconColor: 'green',
            builtIn: false,
            query: {
              kind: 'DataQuery',
              group: 'prometheus',
              version: 'v0',
              datasource: { name: 'prom-datasource-uid' },
              spec: { expr: DISABLED_EXPR },
            },
          },
        },
      ],
    },
    access: { canEdit: true, canShare: true },
  };

  return transformSaveModelSchemaV2ToScene(dto);
}
