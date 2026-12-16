import { getPanelPlugin } from '@grafana/data/test';
import { setPluginImportUtils } from '@grafana/runtime';
import { sceneGraph, VizPanel, type SceneObject } from '@grafana/scenes';
import { type LibraryPanel } from '@grafana/schema';
import { type LibraryPanelKind } from '@grafana/schema/apis/dashboard.grafana.app/v2';
import { setTestFlags } from '@grafana/test-utils/unstable';
import { createDashboardModelFixture } from 'app/features/dashboard/state/__fixtures__/dashboardFixtures';
import { LibraryPanelBehavior } from 'app/features/dashboard-scene/scene/LibraryPanelBehavior';
import { DashboardGridItem } from 'app/features/dashboard-scene/scene/layout-default/DashboardGridItem';
import { buildLibraryPanel } from 'app/features/dashboard-scene/serialization/layoutSerializers/utils';
import { transformSaveModelToScene } from 'app/features/dashboard-scene/serialization/transformSaveModelToScene';
import { type DashboardDataDTO } from 'app/types/dashboard';

import { type PanelModelWithLibraryPanel } from '../types';

import {
  deleteLibraryPanel,
  getLibraryPanel,
  getLibraryPanelConnectedDashboards,
  saveLibPanel,
  updateLibraryPanel,
} from './api';

// `<base href="/">` when server.root_url has no subpath (the default). fetch() resolves
// relative URLs against this base the same way the browser does.
const PAGE_ORIGIN = 'http://grafana.example';

const LOGOUT_UID = '../../logout';
const SWITCH_ORG_UID = '../../profile/switch-org/2';
// The connections URL always appends `/connections`. A trailing `?` keeps that suffix out of
// the path so the browser resolves the request onto the session route itself.
const LOGOUT_CONNECTIONS_UID = '../../logout?';
const SWITCH_ORG_CONNECTIONS_UID = '../../profile/switch-org/2?';

setPluginImportUtils({
  importPanelPlugin: () => Promise.resolve(getPanelPlugin({})),
  getPanelPluginFromCache: () => undefined,
});

interface CapturedRequest {
  input: RequestInfo | URL;
  init?: RequestInit;
}

const captured: CapturedRequest[] = [];

function installPageBase() {
  document.head.querySelectorAll('base').forEach((node) => node.remove());
  const base = document.createElement('base');
  base.href = `${PAGE_ORIGIN}/`;
  document.head.appendChild(base);
}

function browserUrl(input: RequestInfo | URL): URL {
  const raw = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
  return new URL(raw, document.baseURI);
}

function credentialedSessionRoutes(requests: CapturedRequest[]): string[] {
  const page = new URL(document.baseURI);
  const hits: string[] = [];
  for (const request of requests) {
    const target = browserUrl(request.input);
    if (target.origin !== page.origin) {
      continue;
    }
    // fetch() defaults to same-origin credentials, which sends the session cookie.
    const credentials = request.init?.credentials ?? 'same-origin';
    if (credentials === 'omit') {
      continue;
    }
    const path = target.pathname;
    const isLogout = path === '/logout' || path === '/logout/';
    const isOrgSwitch = /^\/profile\/switch-org\/[^/]+\/?$/.test(path);
    if (!isLogout && !isOrgSwitch) {
      continue;
    }
    const method = (request.init?.method ?? 'GET').toUpperCase();
    hits.push(`${method} ${target.pathname}${target.search}`);
  }
  return hits;
}

async function flushRequests() {
  for (let i = 0; i < 20; i++) {
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
}

async function run(action: () => Promise<unknown>) {
  captured.length = 0;
  await action().catch(() => undefined);
  await flushRequests();
}

function libraryElementBody() {
  return {
    result: {
      uid: 'panel',
      name: 'Panel',
      type: 'text',
      version: 1,
      model: { type: 'text', title: 'Panel' },
    },
    message: 'ok',
  };
}

function panelSaveModel(uid: string): PanelModelWithLibraryPanel {
  const model = {
    type: 'text',
    title: 'Panel',
    libraryPanel: { uid, name: 'Panel', version: 1 },
  };
  // The client only reads libraryPanel plus the panel model fields it forwards.
  return model as unknown as PanelModelWithLibraryPanel;
}

function libraryBehavior(root: SceneObject): LibraryPanelBehavior | undefined {
  const found = sceneGraph.findObject(root, (obj) => obj instanceof LibraryPanelBehavior);
  return found instanceof LibraryPanelBehavior ? found : undefined;
}

async function activateLibraryPanel(behavior: LibraryPanelBehavior | undefined) {
  if (!behavior) {
    return;
  }
  const deactivate = behavior.activate();
  await flushRequests();
  deactivate();
}

async function openSavedDashboard(uid: string) {
  const editorModel = createDashboardModelFixture({
    schemaVersion: 42,
    uid: 'shared-dash',
    title: 'Shared',
    panels: [
      {
        id: 1,
        title: 'Panel',
        type: 'timeseries',
        gridPos: { x: 0, y: 0, w: 12, h: 8 },
        libraryPanel: { uid, name: 'Reusable' },
      },
    ],
  });
  const saved = editorModel.getSaveModelClone();
  editorModel.destroy();

  const scene = transformSaveModelToScene({
    dashboard: saved as DashboardDataDTO,
    meta: { canEdit: false, canSave: false },
  });
  await activateLibraryPanel(libraryBehavior(scene));
}

async function openV2LibraryPanel(uid: string) {
  const panel: LibraryPanelKind = {
    kind: 'LibraryPanel',
    spec: {
      id: 1,
      title: 'Library',
      libraryPanel: { uid, name: 'Reusable' },
    },
  };
  const vizPanel = buildLibraryPanel(panel);
  await activateLibraryPanel(libraryBehavior(vizPanel));
}

async function saveLoadedLibraryPanel(uid: string) {
  const vizPanel = new VizPanel({ key: 'panel-1', pluginId: 'text', title: 'Panel' });
  const loaded: LibraryPanel = {
    uid,
    name: 'Panel',
    type: 'text',
    version: 1,
    model: { type: 'text', title: 'Panel' },
  };
  const behavior = new LibraryPanelBehavior({
    isLoaded: true,
    uid,
    name: 'Panel',
    _loadedPanel: loaded,
  });
  vizPanel.setState({ $behaviors: [behavior] });
  new DashboardGridItem({
    key: 'griditem-1',
    x: 0,
    y: 0,
    width: 12,
    height: 8,
    body: vizPanel,
  });
  await saveLibPanel(vizPanel);
}

describe('library panel uid requests', () => {
  beforeEach(() => {
    // Default in pkg/services/featuremgmt/registry.go: the legacy client handles these requests.
    setTestFlags({ 'libraryelements.kubernetesLibraryPanels': false });
    installPageBase();
    captured.length = 0;
    jest.spyOn(global, 'fetch').mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      captured.push({ input, init });
      return new Response(JSON.stringify(libraryElementBody()), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    });
  });

  afterEach(() => {
    jest.restoreAllMocks();
    setTestFlags({});
  });

  it('does not send the session cookie to logout when a dashboard library panel uid walks up to /logout', async () => {
    await run(() => getLibraryPanel(LOGOUT_UID, true));
    expect(credentialedSessionRoutes(captured)).toEqual([]);
  });

  it('does not send the session cookie to an organization switch when a library panel uid walks up to that route', async () => {
    await run(() => getLibraryPanel(SWITCH_ORG_UID, true));
    expect(credentialedSessionRoutes(captured)).toEqual([]);
  });

  it('does not send the session cookie to logout or an organization switch when patching a library panel', async () => {
    await run(() => updateLibraryPanel(panelSaveModel(LOGOUT_UID)));
    expect(credentialedSessionRoutes(captured)).toEqual([]);
    await run(() => updateLibraryPanel(panelSaveModel(SWITCH_ORG_UID)));
    expect(credentialedSessionRoutes(captured)).toEqual([]);
  });

  it('does not send the session cookie to logout or an organization switch when deleting a library panel', async () => {
    await run(() => deleteLibraryPanel(LOGOUT_UID));
    expect(credentialedSessionRoutes(captured)).toEqual([]);
    await run(() => deleteLibraryPanel(SWITCH_ORG_UID));
    expect(credentialedSessionRoutes(captured)).toEqual([]);
  });

  it('does not send the session cookie to logout or an organization switch when loading library panel connections', async () => {
    await run(() => getLibraryPanelConnectedDashboards(LOGOUT_CONNECTIONS_UID));
    expect(credentialedSessionRoutes(captured)).toEqual([]);
    await run(() => getLibraryPanelConnectedDashboards(SWITCH_ORG_CONNECTIONS_UID));
    expect(credentialedSessionRoutes(captured)).toEqual([]);
  });

  it('does not send the session cookie to logout or an organization switch when saving a library panel from a dashboard', async () => {
    await run(() => saveLoadedLibraryPanel(LOGOUT_UID));
    expect(credentialedSessionRoutes(captured)).toEqual([]);
    await run(() => saveLoadedLibraryPanel(SWITCH_ORG_UID));
    expect(credentialedSessionRoutes(captured)).toEqual([]);
  });

  it('does not log the viewer out when they open a saved dashboard whose library panel uid is ../../logout', async () => {
    captured.length = 0;
    await openSavedDashboard(LOGOUT_UID);
    expect(credentialedSessionRoutes(captured)).toEqual([]);
  });

  it('does not switch the viewer organization when they open a saved dashboard whose library panel uid walks to switch-org', async () => {
    captured.length = 0;
    await openSavedDashboard(SWITCH_ORG_UID);
    expect(credentialedSessionRoutes(captured)).toEqual([]);
  });

  it('does not log the viewer out when a v2 dashboard library panel uid is ../../logout', async () => {
    captured.length = 0;
    await openV2LibraryPanel(LOGOUT_UID);
    expect(credentialedSessionRoutes(captured)).toEqual([]);
  });

  it('does not switch the viewer organization when a v2 dashboard library panel uid walks to switch-org', async () => {
    captured.length = 0;
    await openV2LibraryPanel(SWITCH_ORG_UID);
    expect(credentialedSessionRoutes(captured)).toEqual([]);
  });
});
