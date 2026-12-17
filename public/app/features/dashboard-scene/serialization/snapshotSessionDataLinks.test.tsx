import { render, screen } from 'test/test-utils';

import {
  FieldType,
  type GrafanaConfig,
  getLinksSupplier,
  locationUtil,
  toDataFrame,
  type DataLink,
} from '@grafana/data';
import {
  LocalValueVariable,
  SceneGridLayout,
  SceneGridRow,
  SceneTimeRange,
  SceneVariableSet,
  VizPanel,
} from '@grafana/scenes';
import { type Dashboard, type Panel, type RowPanel } from '@grafana/schema';
import { type Spec as DashboardV2Spec } from '@grafana/schema/apis/dashboard.grafana.app/v2';
import { DataLinkButton } from '@grafana/ui';
import { getDashboardSnapshotSrv } from 'app/features/dashboard/services/SnapshotSrv';
import { PanelModel } from 'app/features/dashboard/state/PanelModel';
import { LinkSrv } from 'app/features/panel/panellinks/link_srv';

import { DashboardScene } from '../scene/DashboardScene';
import { VizPanelLinks, VizPanelLinksMenu } from '../scene/PanelLinks';
import { DashboardGridItem } from '../scene/layout-default/DashboardGridItem';
import { DefaultGridLayoutManager } from '../scene/layout-default/DefaultGridLayoutManager';
import { ShareSnapshotTab } from '../sharing/ShareSnapshotTab';

import { buildVizPanelState } from './layoutSerializers/utils';
import { buildGridItemForPanel } from './transformSaveModelToScene';

jest.mock('app/features/dashboard/services/SnapshotSrv', () => ({
  getDashboardSnapshotSrv: jest.fn(),
}));

jest.mock('app/store/store', () => ({
  ...jest.requireActual('app/store/store'),
  dispatch: jest.fn(),
}));

const PAGE_ORIGIN = 'http://localhost';
const LOGOUT_URL = '/logout';
const ORG_SWITCH_URL = '/profile/switch-org/2';

const createSnapshot = jest.fn();

beforeEach(() => {
  jest.clearAllMocks();
  locationUtil.initialize({
    config: { appSubUrl: '', disableSanitizeHtml: false } as GrafanaConfig,
    getTimeRangeForUrl: () => ({ from: 'now-1h', to: 'now' }),
    getVariablesUrlParams: () => ({}),
  });
  createSnapshot.mockResolvedValue({
    key: 'snapshot-key',
    url: '/dashboard/snapshot/snapshot-key',
    deleteUrl: '/api/snapshots-delete/delete-key',
  });
  jest.mocked(getDashboardSnapshotSrv).mockReturnValue({
    create: createSnapshot,
    getSnapshots: jest.fn(),
    getSharingOptions: jest.fn().mockResolvedValue({
      externalEnabled: false,
      externalSnapshotName: '',
      externalSnapshotURL: '',
      snapshotEnabled: true,
    }),
    deleteSnapshot: jest.fn(),
    getSnapshot: jest.fn(),
  });
});

function requestsSessionAction(href: string): boolean {
  let url: URL;
  try {
    url = new URL(href, PAGE_ORIGIN);
  } catch {
    return false;
  }
  if (url.origin !== PAGE_ORIGIN) {
    return false;
  }
  const path = url.pathname.replace(/\/+$/, '') || '/';
  return path === '/logout' || path.startsWith('/profile/switch-org/');
}

function fieldConfigWithSessionLinks() {
  return {
    defaults: {
      links: [{ title: 'Details', url: LOGOUT_URL }],
    },
    overrides: [
      {
        matcher: { id: 'byName', options: 'Value' },
        properties: [{ id: 'links', value: [{ title: 'Switch organization', url: ORG_SWITCH_URL }] }],
      },
    ],
  };
}

function panelWithSessionLinks(key: string, title: string) {
  return new VizPanel({
    key,
    pluginId: 'stat',
    title,
    fieldConfig: fieldConfigWithSessionLinks(),
    titleItems: [
      new VizPanelLinks({
        rawLinks: [{ title: 'Header', url: LOGOUT_URL }],
        menu: new VizPanelLinksMenu({}),
      }),
    ],
  });
}

function buildScene(version: 'v1' | 'v2') {
  const repeated = panelWithSessionLinks('panel-10', 'Repeated');
  repeated.setState({
    $variables: new SceneVariableSet({
      variables: [new LocalValueVariable({ name: 'server', value: '1', text: 'A' })],
    }),
  });
  const repeatedClone = repeated.clone({
    key: 'panel-10-clone-1',
    repeatSourceKey: repeated.state.key,
    $variables: new SceneVariableSet({
      variables: [new LocalValueVariable({ name: 'server', value: '2', text: 'B' })],
    }),
  });

  const scene = new DashboardScene(
    {
      title: 'Shared snapshot',
      uid: 'dash-1',
      $timeRange: new SceneTimeRange({ from: 'now-1h', to: 'now' }),
      body: new DefaultGridLayoutManager({
        grid: new SceneGridLayout({
          children: [
            new DashboardGridItem({
              key: 'grid-item-1',
              x: 0,
              y: 0,
              width: 12,
              height: 8,
              body: panelWithSessionLinks('panel-1', 'Top'),
            }),
            new DashboardGridItem({
              key: 'grid-item-10',
              x: 12,
              y: 0,
              width: 12,
              height: 8,
              variableName: 'server',
              body: repeated,
              repeatedPanels: [repeatedClone],
            }),
            new SceneGridRow({
              key: 'panel-3',
              title: 'Collapsed',
              isCollapsed: true,
              y: 8,
              children: [
                new DashboardGridItem({
                  key: 'grid-item-4',
                  body: panelWithSessionLinks('panel-4', 'Inside collapsed row'),
                }),
              ],
            }),
          ],
        }),
      }),
    },
    version
  );

  if (version === 'v2') {
    scene.serializer.apiVersion = 'dashboard.grafana.app/v2beta1';
  }

  return scene;
}

async function publishSnapshot(scene: DashboardScene) {
  const tab = new ShareSnapshotTab({ dashboardRef: scene.getRef() });
  scene.setState({ overlay: tab });
  await tab.onSnapshotCreate(false);
  expect(createSnapshot).toHaveBeenCalled();
  return createSnapshot.mock.calls[createSnapshot.mock.calls.length - 1][0].dashboard as Dashboard | DashboardV2Spec;
}

function navigationTargetsForLink(link: DataLink): string[] {
  const linkModel = new LinkSrv().getDataLinkUIModel(link, (value) => value, {});
  const frame = toDataFrame({
    fields: [
      {
        name: 'Value',
        type: FieldType.number,
        values: [1],
        config: { links: [link] },
      },
    ],
  });
  const field = frame.fields[0];
  const supplied = getLinksSupplier(frame, field, {}, (value) => value)({});
  const view = render(<DataLinkButton link={linkModel} />);
  const href = screen.getByRole('link').getAttribute('href') ?? '';
  view.unmount();
  return [linkModel.href, href, ...supplied.map((item) => item.href)];
}

function linksFromFieldConfig(
  fieldConfig:
    | {
        defaults?: { links?: DataLink[] };
        overrides?: Array<{ properties?: Array<{ id?: string; value?: DataLink[] }> }>;
      }
    | undefined
): DataLink[] {
  const links: DataLink[] = [];
  for (const link of fieldConfig?.defaults?.links ?? []) {
    if (link?.url) {
      links.push(link);
    }
  }
  for (const override of fieldConfig?.overrides ?? []) {
    for (const property of override.properties ?? []) {
      if (property.id === 'links' && Array.isArray(property.value)) {
        for (const link of property.value) {
          if (link?.url) {
            links.push(link);
          }
        }
      }
    }
  }
  return links;
}

function sessionTargetsFromV1(dashboard: Dashboard): string[] {
  const targets: string[] = [];
  const walk = (panels: Array<Panel | RowPanel> | undefined) => {
    for (const panel of panels ?? []) {
      if (panel.type === 'row') {
        walk(panel.panels);
        continue;
      }
      const gridItem = buildGridItemForPanel(new PanelModel(panel));
      const vizPanel = gridItem.state.body;
      if (!(vizPanel instanceof VizPanel)) {
        continue;
      }
      const header = vizPanel.state.titleItems?.find((item) => item instanceof VizPanelLinks);
      for (const link of header?.state.rawLinks ?? []) {
        targets.push(...navigationTargetsForLink(link));
      }
      for (const link of linksFromFieldConfig(vizPanel.state.fieldConfig)) {
        targets.push(...navigationTargetsForLink(link));
      }
    }
  };
  walk(dashboard.panels);
  return targets.filter(requestsSessionAction);
}

function sessionTargetsFromV2(dashboard: DashboardV2Spec): string[] {
  const targets: string[] = [];
  for (const element of Object.values(dashboard.elements ?? {})) {
    if (element.kind !== 'Panel') {
      continue;
    }
    const state = buildVizPanelState(element);
    const header = state.titleItems?.find((item) => item instanceof VizPanelLinks);
    for (const link of header?.state.rawLinks ?? []) {
      targets.push(...navigationTargetsForLink(link));
    }
    for (const link of linksFromFieldConfig(state.fieldConfig)) {
      targets.push(...navigationTargetsForLink(link));
    }
  }
  return targets.filter(requestsSessionAction);
}

describe('snapshot data links', () => {
  it('resolves a same-origin data link to the session route on a normal panel', () => {
    const logout = navigationTargetsForLink({ title: 'Details', url: LOGOUT_URL });
    const orgSwitch = navigationTargetsForLink({ title: 'Switch organization', url: ORG_SWITCH_URL });

    expect(logout.some(requestsSessionAction)).toBe(true);
    expect(orgSwitch.some(requestsSessionAction)).toBe(true);
  });

  it('does not leave a session logout or organization switch link in a published v1 snapshot', async () => {
    const dashboard = await publishSnapshot(buildScene('v1'));
    expect(sessionTargetsFromV1(dashboard as Dashboard)).toEqual([]);
  });

  it('does not leave a session logout or organization switch link in a published v2 snapshot', async () => {
    const dashboard = await publishSnapshot(buildScene('v2'));
    expect(sessionTargetsFromV2(dashboard as DashboardV2Spec)).toEqual([]);
  });
});
