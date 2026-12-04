import { waitFor } from '@testing-library/react';
import { HttpResponse, http } from 'msw';
import { wellFormedPanelModel } from 'test/fixtures/panelModel.fixture';

import { PluginType, type PanelModel, type PanelPluginMeta } from '@grafana/data';
import { config, setBackendSrv, setPluginImportUtils } from '@grafana/runtime';
import { EmbeddedScene, SceneTimeRange, VizPanel } from '@grafana/scenes';
import server, { setupMockServer } from '@grafana/test-utils/server';
import { backendSrv } from 'app/core/services/backend_srv';
import { mockFolderDTO } from 'app/features/browse-dashboards/fixtures/folder.fixture';
import { PanelModel as DashboardPanelModel } from 'app/features/dashboard/state/PanelModel';
import { buildGridItemForPanel } from 'app/features/dashboard-scene/serialization/transformSaveModelToScene';
import { activateFullSceneTree } from 'app/features/dashboard-scene/utils/test-utils';

import { dashlistMigrationHandler, type AngularModel } from './migrations';
import { plugin as dashlistPlugin } from './module';

setBackendSrv(backendSrv);
setupMockServer();

describe('dashlist migrations', () => {
  it('migrates angular panel model to react model', async () => {
    const basePanelModel = wellFormedPanelModel({});
    basePanelModel.pluginVersion = '5.1';

    const angularPanel: PanelModel & AngularModel = {
      ...basePanelModel,
      // pluginVersion: '5.1',
      starred: true,
      recent: true,
      search: true,
      headings: true,
      limit: 7,
      query: 'hello, query',
    };

    const newOptions = await dashlistMigrationHandler(angularPanel);
    expect(newOptions).toEqual({
      showStarred: true,
      showRecentlyViewed: true,
      showSearch: true,
      showHeadings: true,
      maxItems: 7,
      query: 'hello, query',
      includeVars: undefined,
      keepTime: undefined,
    });
    expect(angularPanel).toStrictEqual(basePanelModel);
  });

  it('migrates folder id to folder UID', async () => {
    const folderDTO = mockFolderDTO(1, {
      id: 77,
      uid: 'abc-124',
    });
    server.use(http.get('/api/folders/id/77', () => HttpResponse.json(folderDTO)));

    const basePanelOptions = {
      showStarred: true,
      showRecentlyViewed: true,
      showSearch: true,
      showHeadings: true,
      showFolderNames: true,
      maxItems: 7,
      query: 'hello, query',
      includeVars: false,
      keepTime: false,
      tags: [],
    };
    const panelModel = wellFormedPanelModel({
      ...basePanelOptions,
      folderId: 77,
    });

    const newOptions = await dashlistMigrationHandler(panelModel);

    expect(newOptions).toStrictEqual({
      ...basePanelOptions,
      folderUID: 'abc-124',
    });
  });

  it("doesn't fail if the api request fails", async () => {
    const spyConsoleWarn = jest.spyOn(console, 'warn').mockImplementation();

    server.use(
      http.get('/api/folders/id/:id', () =>
        HttpResponse.json(
          {
            accessErrorId: 'ACE0577385389',
            message: "You'll need additional permissions to perform this action. Permissions needed: folders:read",
            title: 'Access denied',
          },
          { status: 403 }
        )
      )
    );

    const basePanelOptions = {
      showStarred: true,
      showRecentlyViewed: true,
      showSearch: true,
      showHeadings: true,
      showFolderNames: true,
      maxItems: 7,
      query: 'hello, query',
      includeVars: false,
      keepTime: false,
      tags: [],
      folderId: 77,
    };
    const panelModel = wellFormedPanelModel(basePanelOptions);

    // We expect it to not reject
    const newOptions = await dashlistMigrationHandler(panelModel);

    expect(newOptions).toStrictEqual(basePanelOptions);
    expect(spyConsoleWarn).toHaveBeenCalledTimes(1);

    spyConsoleWarn.mockRestore();
  });
});

// index.html sets <base href="[[.AppSubUrl]]/">. With the default empty subpath that base is `/`,
// so a path with the leading slash removed is resolved from the origin root, not from /d/<uid>/....
const GRAFANA_PAGE_BASE = 'http://grafana.example/';
const LOGOUT_FOLDER_ID = '../'.repeat(8) + 'logout';
const SWITCH_ORG_FOLDER_ID = '../'.repeat(8) + 'profile/switch-org/2';
const BACKSLASH_LOGOUT_FOLDER_ID = '..\\'.repeat(8) + 'logout';

type IssuedRequest = {
  url: string;
  credentials: RequestCredentials | undefined;
  resolvedPathname: string;
};

function installGrafanaBaseHref() {
  let base = document.querySelector('base');
  if (!base) {
    base = document.createElement('base');
    document.head.appendChild(base);
  }
  base.setAttribute('href', GRAFANA_PAGE_BASE);
}

function isSessionChangingPath(pathname: string): boolean {
  return pathname === '/logout' || pathname.startsWith('/profile/switch-org/');
}

/**
 * Records the URL and credentials the real BackendSrv passes to fetch, then lets that fetch run.
 * Path resolution uses document.baseURI, which the base element above sets the way Grafana's index does.
 */
async function withIssuedRequests(run: (issued: IssuedRequest[]) => Promise<void>) {
  installGrafanaBaseHref();
  expect(new URL(document.baseURI).href).toBe(GRAFANA_PAGE_BASE);

  const issued: IssuedRequest[] = [];
  const resolvedByFetch: string[] = [];
  server.use(
    http.all('*', ({ request }) => {
      resolvedByFetch.push(new URL(request.url).pathname);
      return HttpResponse.json({ message: 'not found' }, { status: 404 });
    })
  );

  const dependencies = backendSrv['dependencies'];
  const originalFromFetch = dependencies.fromFetch;
  dependencies.fromFetch = (input, init) => {
    const url = typeof input === 'string' ? input : input.url;
    const resolvedPathname = new URL(url, document.baseURI).pathname;
    issued.push({ url, credentials: init?.credentials, resolvedPathname });
    return originalFromFetch(input, init);
  };

  const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
  let error: unknown;
  try {
    await run(issued);
  } catch (err) {
    error = err;
  } finally {
    dependencies.fromFetch = originalFromFetch;
    warn.mockRestore();
  }
  // The URL the browser requested must be the URL resolved against Grafana's <base href>.
  expect(issued.map((request) => request.resolvedPathname)).toEqual(resolvedByFetch);
  if (error) {
    throw error;
  }
}

function sessionChangingRequests(issued: IssuedRequest[]): string[] {
  return issued
    .filter((request) => request.credentials === 'same-origin' && isSessionChangingPath(request.resolvedPathname))
    .map((request) => request.resolvedPathname);
}

function assignDashlistPluginMeta() {
  dashlistPlugin.meta = {
    id: 'dashlist',
    name: 'Dashboard list',
    type: PluginType.panel,
    module: '',
    baseUrl: '',
    skipDataQuery: true,
    info: {
      author: { name: 'Grafana Labs' },
      description: '',
      links: [],
      logos: { large: '', small: '' },
      screenshots: [],
      updated: '',
      version: '',
    },
  } as PanelPluginMeta;
}

setPluginImportUtils({
  importPanelPlugin: async (id: string) => {
    if (id !== 'dashlist') {
      throw new Error(`unexpected plugin ${id}`);
    }
    assignDashlistPluginMeta();
    return dashlistPlugin;
  },
  getPanelPluginFromCache: () => undefined,
});

describe('dashlist folder id migration', () => {
  const savedOptions = {
    showStarred: true,
    showRecentlyViewed: false,
    showSearch: false,
    showHeadings: true,
    showFolderNames: true,
    maxItems: 10,
    query: '',
    includeVars: false,
    keepTime: false,
    tags: [] as string[],
  };

  it('requests /api/folders/id/<integer> with the viewer session when the saved folder id is a non-negative integer', async () => {
    await withIssuedRequests(async (issued) => {
      const panel = wellFormedPanelModel({
        ...savedOptions,
        folderId: 77,
      });
      panel.pluginVersion = '0.0.0';

      await dashlistMigrationHandler(panel);

      expect(issued.map((request) => request.resolvedPathname)).toEqual(['/api/folders/id/77']);
      expect(issued.map((request) => request.credentials)).toEqual(['same-origin']);
    });
  });

  it.each([
    ['parent-directory segments', LOGOUT_FOLDER_ID, '/logout'],
    ['parent-directory segments to another organization', SWITCH_ORG_FOLDER_ID, '/profile/switch-org/2'],
    ['parent-directory segments written with backslashes', BACKSLASH_LOGOUT_FOLDER_ID, '/logout'],
  ])(
    'does not send the viewer session to %s when that value is the saved folder id',
    async (_label, folderId, forbiddenPath) => {
      await withIssuedRequests(async (issued) => {
        const panel = wellFormedPanelModel({
          ...savedOptions,
          // Saved dashboard JSON is not checked against the numeric folderId type.
          folderId,
        } as typeof savedOptions & { folderId: string });
        panel.pluginVersion = '0.0.0';

        const migrated = await dashlistMigrationHandler(panel as PanelModel<typeof savedOptions> & AngularModel);

        expect(migrated.maxItems).toBe(10);
        expect(sessionChangingRequests(issued)).toEqual([]);
        expect(issued.map((request) => request.resolvedPathname)).not.toContain(forbiddenPath);
      });
    }
  );

  it('does not send the viewer session to /logout when the legacy folderId property is parent-directory segments', async () => {
    await withIssuedRequests(async (issued) => {
      const panel = wellFormedPanelModel(savedOptions);
      panel.pluginVersion = '0.0.0';
      const angularPanel = panel as PanelModel<typeof savedOptions> & AngularModel;
      angularPanel.folderId = LOGOUT_FOLDER_ID as unknown as number;

      const migrated = await dashlistMigrationHandler(angularPanel);

      expect(migrated.showHeadings).toBe(true);
      expect(sessionChangingRequests(issued)).toEqual([]);
    });
  });

  it('does not send the viewer session to /logout when the legacy panel loader migrates a mismatched plugin version', async () => {
    assignDashlistPluginMeta();
    expect(config.buildInfo.version).not.toBe('0.0.0');

    await withIssuedRequests(async (issued) => {
      const panel = new DashboardPanelModel({
        id: 3,
        type: 'dashlist',
        title: 'Saved list',
        pluginVersion: '0.0.0',
        gridPos: { x: 0, y: 0, h: 8, w: 12 },
        options: { ...savedOptions, folderId: LOGOUT_FOLDER_ID },
      });

      await panel.pluginLoaded(dashlistPlugin);

      expect(panel.options.maxItems).toBe(10);
      expect(sessionChangingRequests(issued)).toEqual([]);
    });
  });

  it('requests the folder API when the legacy panel loader migrates a numeric folder id', async () => {
    assignDashlistPluginMeta();

    await withIssuedRequests(async (issued) => {
      const panel = new DashboardPanelModel({
        id: 4,
        type: 'dashlist',
        title: 'Saved list',
        pluginVersion: '0.0.0',
        gridPos: { x: 0, y: 0, h: 8, w: 12 },
        options: { ...savedOptions, folderId: 77 },
      });

      await panel.pluginLoaded(dashlistPlugin);

      expect(issued.map((request) => request.resolvedPathname)).toEqual(['/api/folders/id/77']);
      expect(issued.map((request) => request.credentials)).toEqual(['same-origin']);
    });
  });

  it('does not send the viewer session to /logout when a scene panel loads a mismatched plugin version', async () => {
    expect(config.buildInfo.version).not.toBe('0.0.0');

    await withIssuedRequests(async (issued) => {
      const saved = new DashboardPanelModel({
        id: 5,
        type: 'dashlist',
        title: 'Saved list',
        pluginVersion: '0.0.0',
        gridPos: { x: 0, y: 0, h: 8, w: 12 },
        options: { ...savedOptions, folderId: LOGOUT_FOLDER_ID },
      });
      const copied = buildGridItemForPanel(saved).state.body as VizPanel;
      expect(copied.state.pluginVersion).toBe('0.0.0');
      expect(copied.state.options).toMatchObject({ folderId: LOGOUT_FOLDER_ID });

      const live = new VizPanel({
        key: 'panel-5',
        pluginId: 'dashlist',
        title: copied.state.title,
        pluginVersion: copied.state.pluginVersion,
        options: copied.state.options,
      });
      const scene = new EmbeddedScene({
        $timeRange: new SceneTimeRange(),
        body: live,
      });
      const deactivate = activateFullSceneTree(scene);
      try {
        await waitFor(() => {
          expect(live.getPlugin()?.meta.id).toBe('dashlist');
        });
        expect(sessionChangingRequests(issued)).toEqual([]);
      } finally {
        deactivate();
      }
    });
  });

  it('requests the folder API when a scene panel loads a numeric folder id on a mismatched plugin version', async () => {
    await withIssuedRequests(async (issued) => {
      const live = new VizPanel({
        key: 'panel-6',
        pluginId: 'dashlist',
        title: 'Saved list',
        pluginVersion: '0.0.0',
        options: { ...savedOptions, folderId: 77 },
      });
      const scene = new EmbeddedScene({
        $timeRange: new SceneTimeRange(),
        body: live,
      });
      const deactivate = activateFullSceneTree(scene);
      try {
        await waitFor(() => {
          expect(issued.map((request) => request.resolvedPathname)).toEqual(['/api/folders/id/77']);
        });
        expect(issued.map((request) => request.credentials)).toEqual(['same-origin']);
      } finally {
        deactivate();
      }
    });
  });

  it('does not migrate when the scene panel version is already the running Grafana version', async () => {
    await withIssuedRequests(async (issued) => {
      const live = new VizPanel({
        key: 'panel-7',
        pluginId: 'dashlist',
        title: 'Saved list',
        pluginVersion: config.buildInfo.version,
        options: { ...savedOptions, folderId: LOGOUT_FOLDER_ID },
      });
      const scene = new EmbeddedScene({
        $timeRange: new SceneTimeRange(),
        body: live,
      });
      const deactivate = activateFullSceneTree(scene);
      try {
        await waitFor(() => {
          expect(live.getPlugin()?.meta.id).toBe('dashlist');
        });
        expect(issued).toEqual([]);
      } finally {
        deactivate();
      }
    });
  });

  it('does not send the viewer session to /logout when a scene panel omits the plugin version', async () => {
    await withIssuedRequests(async (issued) => {
      const live = new VizPanel({
        key: 'panel-8',
        pluginId: 'dashlist',
        title: 'Saved list',
        options: { ...savedOptions, folderId: SWITCH_ORG_FOLDER_ID },
      });
      const scene = new EmbeddedScene({
        $timeRange: new SceneTimeRange(),
        body: live,
      });
      const deactivate = activateFullSceneTree(scene);
      try {
        await waitFor(() => {
          expect(live.getPlugin()?.meta.id).toBe('dashlist');
        });
        expect(sessionChangingRequests(issued)).toEqual([]);
      } finally {
        deactivate();
      }
    });
  });
});
