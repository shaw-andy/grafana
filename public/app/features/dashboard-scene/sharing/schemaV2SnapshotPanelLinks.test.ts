import { SceneGridLayout, SceneTimeRange, VizPanel } from '@grafana/scenes';
import { type DashboardLink } from '@grafana/schema';
import { type Spec as DashboardV2Spec } from '@grafana/schema/apis/dashboard.grafana.app/v2';
import { ensureV2Response } from 'app/features/dashboard/api/ResponseTransformers';
import {
  getDashboardSnapshotSrv,
  type DashboardSnapshotSrv,
  type SnapshotCreateResponse,
} from 'app/features/dashboard/services/SnapshotSrv';
import { type DashboardDTO } from 'app/types/dashboard';

import { DashboardScene } from '../scene/DashboardScene';
import { VizPanelLinks, VizPanelLinksMenu } from '../scene/PanelLinks';
import { getPanelLinks } from '../scene/PanelMenuBehavior';
import { AutoGridItem } from '../scene/layout-auto-grid/AutoGridItem';
import { AutoGridLayout } from '../scene/layout-auto-grid/AutoGridLayout';
import { AutoGridLayoutManager } from '../scene/layout-auto-grid/AutoGridLayoutManager';
import { DashboardGridItem } from '../scene/layout-default/DashboardGridItem';
import { DefaultGridLayoutManager } from '../scene/layout-default/DefaultGridLayoutManager';
import { RowItem } from '../scene/layout-rows/RowItem';
import { RowsLayoutManager } from '../scene/layout-rows/RowsLayoutManager';
import { TabItem } from '../scene/layout-tabs/TabItem';
import { TabsLayoutManager } from '../scene/layout-tabs/TabsLayoutManager';
import { type DashboardLayoutManager } from '../scene/types/DashboardLayoutManager';
import { transformSaveModelSchemaV2ToScene } from '../serialization/transformSaveModelSchemaV2ToScene';
import { dashboardSceneGraph } from '../utils/dashboardSceneGraph';

import { ShareSnapshot } from './ShareButton/share-snapshot/ShareSnapshot';

jest.mock('app/features/dashboard/services/SnapshotSrv', () => ({
  getDashboardSnapshotSrv: jest.fn(),
}));

jest.mock('app/store/store', () => ({
  ...jest.requireActual('app/store/store'),
  dispatch: jest.fn(),
}));

// Same-site paths Grafana will follow for a signed-in viewer: GET /logout clears the session
// cookie, and a same-site path whose orgId differs from the active org is switched by
// OrgRedirect before the page renders. The external URL is a destination the editor did not
// mean to publish once the share dialog says panel links are removed.
const LOGOUT_URL = '/logout';
const ORG_SWITCH_URL = '/d/other-org?orgId=2';
const EXTERNAL_URL = 'https://example.com/not-published';

const V2_API_VERSIONS = ['dashboard.grafana.app/v2beta1', 'dashboard.grafana.app/v2'] as const;

describe('schema v2 snapshot panel links', () => {
  let createSnapshot: jest.Mock<Promise<SnapshotCreateResponse>>;

  beforeEach(() => {
    jest.clearAllMocks();
    createSnapshot = jest
      .fn()
      .mockResolvedValue({ key: 'snap-key', url: '/dashboard/snapshot/snap-key', deleteUrl: '' });
    jest.mocked(getDashboardSnapshotSrv).mockReturnValue(buildSnapshotSrv(createSnapshot));
  });

  describe.each(V2_API_VERSIONS)('apiVersion %s', (apiVersion) => {
    it.each([
      ['grid', () => gridWithPanelLinks()],
      ['rows', () => rowsWithPanelLinks()],
      ['tabs', () => tabsWithPanelLinks()],
      ['auto grid', () => autoGridWithPanelLinks()],
    ])('publishes a %s dashboard snapshot with no panel link the viewer can open', async (_layout, buildBody) => {
      const scene = buildV2Dashboard(buildBody(), apiVersion);
      const published = await publishSnapshot(scene);

      expectNoSensitiveLinks(published);
    });

    it('publishes a single-panel snapshot without that panel link', async () => {
      const panel = panelWithLinks('panel-7', [ORG_SWITCH_URL, EXTERNAL_URL]);
      const scene = buildV2Dashboard(
        new DefaultGridLayoutManager({
          grid: gridOf([panel, panelWithLinks('panel-8', [LOGOUT_URL])]),
        }),
        apiVersion
      );
      const published = await publishSnapshot(scene, panel);

      expectNoSensitiveLinks(published);
    });

    it('publishes an external snapshot with the same panel links removed', async () => {
      const scene = buildV2Dashboard(gridWithPanelLinks(), apiVersion);
      const published = await publishSnapshot(scene, undefined, true);

      expectNoSensitiveLinks(published);
    });
  });
});

function gridWithPanelLinks(): DashboardLayoutManager {
  const source = panelWithLinks('panel-1', [LOGOUT_URL, EXTERNAL_URL]);
  const clone = source.clone({ key: 'panel-1-clone-1', repeatSourceKey: source.state.key });
  return new DefaultGridLayoutManager({
    grid: gridOf([source, clone, panelWithLinks('panel-2', [ORG_SWITCH_URL])]),
  });
}

function rowsWithPanelLinks(): DashboardLayoutManager {
  return new RowsLayoutManager({
    rows: [
      new RowItem({
        key: 'row-1',
        title: 'Row',
        layout: new DefaultGridLayoutManager({
          grid: gridOf([panelWithLinks('panel-3', [LOGOUT_URL, ORG_SWITCH_URL, EXTERNAL_URL])]),
        }),
      }),
    ],
  });
}

function tabsWithPanelLinks(): DashboardLayoutManager {
  return new TabsLayoutManager({
    tabs: [
      new TabItem({
        key: 'tab-1',
        title: 'Tab',
        layout: new DefaultGridLayoutManager({
          grid: gridOf([panelWithLinks('panel-4', [LOGOUT_URL, ORG_SWITCH_URL, EXTERNAL_URL])]),
        }),
      }),
    ],
  });
}

function autoGridWithPanelLinks(): DashboardLayoutManager {
  const source = panelWithLinks('panel-5', [LOGOUT_URL]);
  const clone = source.clone({ key: 'panel-5-clone-1', repeatSourceKey: source.state.key });
  return new AutoGridLayoutManager({
    layout: new AutoGridLayout({
      children: [
        new AutoGridItem({
          key: 'auto-grid-item-1',
          body: source,
          repeatedPanels: [clone],
        }),
        new AutoGridItem({
          key: 'auto-grid-item-2',
          body: panelWithLinks('panel-6', [ORG_SWITCH_URL, EXTERNAL_URL]),
        }),
      ],
    }),
  });
}

function gridOf(panels: VizPanel[]) {
  return new SceneGridLayout({
    children: panels.map(
      (panel, index) =>
        new DashboardGridItem({
          key: `grid-item-${panel.state.key}`,
          x: 0,
          y: index * 10,
          width: 12,
          height: 8,
          body: panel,
        })
    ),
  });
}

function panelWithLinks(key: string, urls: string[]): VizPanel {
  return new VizPanel({
    key,
    pluginId: 'timeseries',
    title: key,
    titleItems: [
      new VizPanelLinks({
        rawLinks: urls.map((url) => ({ title: url, url })),
        menu: new VizPanelLinksMenu({}),
      }),
    ],
  });
}

function buildV2Dashboard(body: DashboardLayoutManager, apiVersion: string): DashboardScene {
  const scene = new DashboardScene(
    {
      title: 'Ops dashboard',
      uid: 'dash-1',
      meta: { canEdit: true },
      $timeRange: new SceneTimeRange({ from: 'now-6h', to: 'now' }),
      links: [dashboardLink(LOGOUT_URL)],
      body,
    },
    'v2'
  );
  scene.setInitialSaveModel(undefined, { name: 'dash-1' }, apiVersion);
  return scene;
}

function dashboardLink(url: string): DashboardLink {
  return {
    title: 'Sign out',
    url,
    type: 'link',
    icon: '',
    tooltip: '',
    tags: [],
    asDropdown: false,
    targetBlank: false,
    includeVars: false,
    keepTime: false,
  };
}

async function publishSnapshot(scene: DashboardScene, panel?: VizPanel, external = false): Promise<DashboardV2Spec> {
  const tab = new ShareSnapshot({
    dashboardRef: scene.getRef(),
    panelRef: panel?.getRef(),
  });
  scene.setState({ overlay: tab });

  await tab.onSnapshotCreate(external);

  const payload = createPayload();
  if (!isV2Spec(payload.dashboard)) {
    throw new Error('snapshot publish did not produce a schema v2 dashboard');
  }
  return payload.dashboard;
}

function expectNoSensitiveLinks(spec: DashboardV2Spec) {
  const stored = publishedLinkUrls(spec).filter((url) =>
    [LOGOUT_URL, ORG_SWITCH_URL, EXTERNAL_URL].some((sensitive) => url.includes(sensitive))
  );
  const hrefs = viewerHrefs(spec).filter(
    (href) => href.includes('logout') || href.includes('orgId=2') || href.includes('example.com')
  );
  expect({ stored, hrefs }).toEqual({ stored: [], hrefs: [] });
}

function createPayload(): { dashboard: unknown } {
  const create = jest.mocked(getDashboardSnapshotSrv()).create as jest.Mock;
  const call = create.mock.calls.at(-1);
  if (!call) {
    throw new Error('snapshot was not published');
  }
  return call[0];
}

function hasWrapperLinks(element: object): element is { links: Array<{ url?: string }> } {
  if (!('links' in element)) {
    return false;
  }
  const links = element.links;
  return Array.isArray(links);
}

function isV2Spec(value: unknown): value is DashboardV2Spec {
  return typeof value === 'object' && value !== null && 'elements' in value;
}

function publishedLinkUrls(spec: DashboardV2Spec): string[] {
  const urls: string[] = [];
  for (const link of spec.links ?? []) {
    if (link.url) {
      urls.push(link.url);
    }
  }
  for (const element of Object.values(spec.elements ?? {})) {
    if (element.kind === 'Panel') {
      for (const link of element.spec.links ?? []) {
        if (link.url) {
          urls.push(link.url);
        }
      }
    }
    if (hasWrapperLinks(element)) {
      for (const link of element.links) {
        if (link?.url) {
          urls.push(link.url);
        }
      }
    }
  }
  return urls;
}

function viewerHrefs(spec: DashboardV2Spec): string[] {
  const dto = {
    dashboard: spec,
    meta: { isSnapshot: true },
  } as DashboardDTO;
  const scene = transformSaveModelSchemaV2ToScene(ensureV2Response(dto));
  return dashboardSceneGraph.getVizPanels(scene).flatMap((panel) => getPanelLinks(panel).map((link) => link.href));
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
