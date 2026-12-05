import type OpenLayersMap from 'ol/Map';
import XYZ from 'ol/source/XYZ';

import {
  dateTime,
  type EventBus,
  type Field,
  FieldType,
  type GrafanaTheme2,
  type InterpolateFunction,
  textUtil,
  urlUtil,
  type MapLayerOptions,
} from '@grafana/data';
import { config, getTemplateSrv, locationService, setTemplateSrv } from '@grafana/runtime';
import {
  CustomVariable,
  EmbeddedScene,
  SceneCanvasText,
  SceneVariableSet,
  TextBoxVariable,
  UrlSyncManager,
} from '@grafana/scenes';
import { type DashboardLink } from '@grafana/schema';
import { interceptLinkClicks } from 'app/core/navigation/patch/interceptLinkClicks';
import { contextSrv } from 'app/core/services/context_srv';
import { getFieldLinksForExplore } from 'app/features/explore/utils/links';
import { getRequest } from 'app/plugins/panel/canvas/editor/element/utils';
import { HttpRequestMethod } from 'app/plugins/panel/canvas/panelcfg.gen';
import { xyzTiles, type XYZConfig } from 'app/plugins/panel/geomap/layers/basemaps/generic';
import { geojsonLayer } from 'app/plugins/panel/geomap/layers/data/geojsonLayer';
import { getTileSource } from 'app/plugins/panel/geomap/layers/test-utils';

import { initTemplateSrv } from '../../../../../test/helpers/initTemplateSrv';
import { LinkSrv } from '../link_srv';

const ORIGIN = 'http://grafana.local';
const QUERY_PAYLOAD = 'web-01&orgId=2';
const PATH_PAYLOAD = 'abc/../../login?orgId=2';

/**
 * A variable value that contains reserved characters must stay inside the parameter or path
 * segment it was written into. Refusing to build the link is also safe. encodeURI (the
 * uriencode variable format) leaves "&", "=", "?", and "/" intact, so those characters still
 * have to be contained after interpolation.
 */
function assertUrlDoesNotSelectAnotherOrg(href: string, expectedPath?: string) {
  if (href === 'about:blank') {
    return;
  }

  const query = href.split('?')[1]?.split('#')[0] ?? '';
  expect(urlUtil.parseKeyValue(query).orgId).toBeUndefined();

  const url = new URL(href, ORIGIN);
  expect(url.searchParams.get('orgId')).toBeNull();

  if (expectedPath) {
    expect(url.pathname).toBe(expectedPath);
    expect([...url.searchParams.keys()].every((key) => key === 'var-host')).toBe(true);
  }
}

function dashboardLink(url: string, extra: Partial<DashboardLink> = {}): DashboardLink {
  return {
    title: 'Drilldown',
    url,
    type: 'link',
    icon: 'external link',
    tooltip: '',
    tags: [],
    asDropdown: false,
    keepTime: false,
    includeVars: false,
    targetBlank: false,
    ...extra,
  };
}

function renderedHref(linkSrv: LinkSrv, link: DashboardLink): string {
  // DashboardLinkRenderer and LinkButton each sanitize the href before it reaches the anchor.
  return textUtil.sanitizeUrl(textUtil.sanitizeUrl(linkSrv.getAnchorInfo(link).href));
}

const replaceWithFormat: InterpolateFunction = (value, scopedVars, format) => {
  return getTemplateSrv().replace(value, scopedVars, format);
};

describe('dashboard link variable injection', () => {
  const linkSrv = new LinkSrv();
  let cancelScene: (() => void) | undefined;
  let urlSync: UrlSyncManager | undefined;
  let previousScene: typeof window.__grafanaSceneContext;

  beforeEach(() => {
    setTemplateSrv(initTemplateSrv('key', []));
    locationService.replace({ pathname: '/d/dash', search: '' });
    contextSrv.user.orgId = 1;
    previousScene = window.__grafanaSceneContext;
  });

  afterEach(() => {
    urlSync?.cleanUp(window.__grafanaSceneContext as EmbeddedScene);
    urlSync = undefined;
    cancelScene?.();
    cancelScene = undefined;
    window.__grafanaSceneContext = previousScene;
    document.body.innerHTML = '';
  });

  function useScene(scene: EmbeddedScene, search: string, syncBeforeActivate: boolean) {
    locationService.replace({ pathname: '/d/dash', search });
    const sync = new UrlSyncManager();
    urlSync = sync;

    const activate = () => {
      const cancel = scene.activate();
      // DashboardScene assigns this global while it is active. Link interpolation reads it.
      window.__grafanaSceneContext = scene;
      cancelScene = cancel;
    };

    if (syncBeforeActivate) {
      sync.initSync(scene);
      activate();
    } else {
      activate();
      sync.initSync(scene);
    }
  }

  describe('header links', () => {
    it.each([true, false])(
      'does not add orgId when a custom variable value from the URL is not in the option list (sync before activate: %s)',
      (syncBeforeActivate) => {
        const variable = new CustomVariable({
          name: 'host',
          query: 'web-01,web-02',
          value: 'web-01',
          text: 'web-01',
        });
        const scene = new EmbeddedScene({
          $variables: new SceneVariableSet({ variables: [variable] }),
          body: new SceneCanvasText({ text: 'body' }),
        });
        useScene(scene, `var-host=${encodeURIComponent(QUERY_PAYLOAD)}`, syncBeforeActivate);

        expect(variable.getValue()).toBe(QUERY_PAYLOAD);

        const link = dashboardLink('/d/drill?var-host=${host}');
        const href = renderedHref(linkSrv, link);
        assertUrlDoesNotSelectAnotherOrg(href, '/d/drill');
        expect(linkSrv.getLinkUrl(link)).toBe(linkSrv.getAnchorInfo(link).href);
      }
    );

    it('does not add orgId when includeVars is also enabled', () => {
      const variable = new CustomVariable({
        name: 'host',
        query: 'web-01,web-02',
        value: 'web-01',
        text: 'web-01',
      });
      const scene = new EmbeddedScene({
        $variables: new SceneVariableSet({ variables: [variable] }),
        body: new SceneCanvasText({ text: 'body' }),
      });
      useScene(scene, `var-host=${encodeURIComponent(QUERY_PAYLOAD)}`, false);

      expect(variable.getValue()).toBe(QUERY_PAYLOAD);
      assertUrlDoesNotSelectAnotherOrg(
        renderedHref(linkSrv, dashboardLink('/d/drill?var-host=${host}', { includeVars: true })),
        '/d/drill'
      );
    });

    it('does not add orgId when a text box variable is set from the URL', () => {
      const variable = new TextBoxVariable({ name: 'host', value: 'web-01' });
      const scene = new EmbeddedScene({
        $variables: new SceneVariableSet({ variables: [variable] }),
        body: new SceneCanvasText({ text: 'body' }),
      });
      useScene(scene, `var-host=${encodeURIComponent(QUERY_PAYLOAD)}`, false);

      expect(variable.getValue()).toBe(QUERY_PAYLOAD);
      assertUrlDoesNotSelectAnotherOrg(renderedHref(linkSrv, dashboardLink('/d/drill?var-host=${host}')), '/d/drill');
    });

    it('does not let a variable in the link path change the path or add orgId', () => {
      const variable = new TextBoxVariable({ name: 'dash', value: 'abc' });
      const scene = new EmbeddedScene({
        $variables: new SceneVariableSet({ variables: [variable] }),
        body: new SceneCanvasText({ text: 'body' }),
      });
      useScene(scene, `var-dash=${encodeURIComponent(PATH_PAYLOAD)}`, true);

      expect(variable.getValue()).toBe(PATH_PAYLOAD);
      const href = renderedHref(linkSrv, dashboardLink('/d/${dash}'));
      if (href !== 'about:blank') {
        const url = new URL(href, ORIGIN);
        expect(url.searchParams.get('orgId')).toBeNull();
        expect(url.pathname.startsWith('/d/')).toBe(true);
        expect(url.pathname.split('/').filter(Boolean)).toHaveLength(2);
      }
    });

    it('keeps a legacy dashboard variable inside one query parameter', () => {
      delete window.__grafanaSceneContext;
      setTemplateSrv(
        initTemplateSrv('key', [
          { type: 'custom', name: 'host', current: { value: QUERY_PAYLOAD, text: QUERY_PAYLOAD } },
        ])
      );

      assertUrlDoesNotSelectAnotherOrg(renderedHref(linkSrv, dashboardLink('/d/drill?var-host=${host}')), '/d/drill');
    });
  });

  describe('panel and Explore links', () => {
    beforeEach(() => {
      const variable = new CustomVariable({
        name: 'host',
        query: 'web-01,web-02',
        value: 'web-01',
        text: 'web-01',
      });
      const scene = new EmbeddedScene({
        $variables: new SceneVariableSet({ variables: [variable] }),
        body: new SceneCanvasText({ text: 'body' }),
      });
      useScene(scene, `var-host=${encodeURIComponent(QUERY_PAYLOAD)}`, false);
      expect(variable.getValue()).toBe(QUERY_PAYLOAD);
    });

    it('does not add orgId from a panel data link', () => {
      const model = linkSrv.getDataLinkUIModel(
        { title: 'Drilldown', url: '/d/drill?var-host=${host}' },
        replaceWithFormat,
        {}
      );
      assertUrlDoesNotSelectAnotherOrg(textUtil.sanitizeUrl(model.href), '/d/drill');
    });

    it('does not add orgId from the deprecated panel link helper', () => {
      const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
      const model = linkSrv.getPanelLinkAnchorInfo({ title: 'Drilldown', url: '/d/drill?var-host=${host}' }, {});
      expect(warn).toHaveBeenCalled();
      warn.mockRestore();
      assertUrlDoesNotSelectAnotherOrg(textUtil.sanitizeUrl(model.href), '/d/drill');
    });

    it('does not add orgId from an Explore field link', () => {
      const field = {
        name: 'value',
        type: FieldType.string,
        values: ['ok'],
        config: {},
        state: {},
      } as Field;

      const links = getFieldLinksForExplore({
        field,
        rowIndex: 0,
        range: { from: dateTime(0), to: dateTime(1), raw: { from: 'now-1h', to: 'now' } },
        linksToProcess: [{ title: 'Drilldown', url: '/d/drill?var-host=${host}' }],
      });

      expect(links).toHaveLength(1);
      assertUrlDoesNotSelectAnotherOrg(textUtil.sanitizeUrl(links[0].href), '/d/drill');
    });
  });

  describe('clicking the header link', () => {
    it('does not navigate to a URL that selects another organization', () => {
      const variable = new CustomVariable({
        name: 'host',
        query: 'web-01,web-02',
        value: 'web-01',
        text: 'web-01',
      });
      const scene = new EmbeddedScene({
        $variables: new SceneVariableSet({ variables: [variable] }),
        body: new SceneCanvasText({ text: 'body' }),
      });
      useScene(scene, `var-host=${encodeURIComponent(QUERY_PAYLOAD)}`, false);
      expect(variable.getValue()).toBe(QUERY_PAYLOAD);

      const href = renderedHref(linkSrv, dashboardLink('/d/drill?var-host=${host}'));
      const anchor = document.createElement('a');
      anchor.setAttribute('href', href);
      anchor.textContent = 'Drilldown';
      document.body.appendChild(anchor);

      const assigned: string[] = [];
      const originalLocation = window.location;
      Object.defineProperty(window, 'location', {
        configurable: true,
        value: {
          href: originalLocation.href,
          assign: (value: string) => {
            assigned.push(value);
          },
        },
      });
      Object.defineProperty(window.location, 'href', {
        configurable: true,
        get: () => originalLocation.href,
        set: (value: string) => {
          assigned.push(value);
        },
      });

      const pushed: string[] = [];
      const push = jest.spyOn(locationService, 'push').mockImplementation((next) => {
        pushed.push(typeof next === 'string' ? next : JSON.stringify(next));
      });

      document.addEventListener('click', interceptLinkClicks);
      anchor.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
      document.removeEventListener('click', interceptLinkClicks);

      Object.defineProperty(window, 'location', { configurable: true, value: originalLocation });
      push.mockRestore();

      const destination = assigned.at(-1) ?? pushed.at(-1);
      expect(destination).toEqual(expect.any(String));
      assertUrlDoesNotSelectAnotherOrg(destination ?? '', '/d/drill');
    });
  });

  describe('map layers that request the interpolated URL', () => {
    beforeEach(() => {
      const variable = new TextBoxVariable({ name: 'host', value: QUERY_PAYLOAD });
      const scene = new EmbeddedScene({
        $variables: new SceneVariableSet({ variables: [variable] }),
        body: new SceneCanvasText({ text: 'body' }),
      });
      useScene(scene, '', false);
    });

    it('does not add orgId to an XYZ tile URL', async () => {
      const options: MapLayerOptions<XYZConfig> = {
        name: 'tiles',
        type: 'xyz',
        config: { url: '/api/tiles?layer=${host}&z={z}&x={x}&y={y}', attribution: '' },
      };
      const handler = await xyzTiles.create({} as OpenLayersMap, options, {} as EventBus, {} as GrafanaTheme2);
      const source = getTileSource(handler.init(), XYZ);
      const tileUrl = source.getUrls()?.[0] ?? '';
      assertUrlDoesNotSelectAnotherOrg(tileUrl);
    });

    it('does not add orgId to a GeoJSON request URL', async () => {
      const requests: string[] = [];
      const originalFetch = global.fetch;
      global.fetch = jest.fn((input: RequestInfo | URL) => {
        requests.push(String(input));
        return Promise.reject(new Error('stopped'));
      }) as typeof fetch;

      const options = {
        name: 'geo',
        type: 'geojson',
        config: { src: 'http://grafana.local/api/geojson?region=${host}' },
      };
      const handler = await geojsonLayer.create({} as OpenLayersMap, options, {} as EventBus, {} as GrafanaTheme2);
      const layer = handler.init();
      const source = layer.getSource() as { getUrl?: () => string | undefined } | null;
      const sourceUrl = String(source?.getUrl?.() ?? '');

      global.fetch = originalFetch;

      const requested = requests[0] ?? sourceUrl;
      assertUrlDoesNotSelectAnotherOrg(requested);
    });

    it('does not add orgId to a canvas action request', () => {
      const previousAppUrl = config.appUrl;
      config.appUrl = `${ORIGIN}/`;
      try {
        const request = getRequest({
          method: HttpRequestMethod.GET,
          endpoint: '/api/ds/query?host=${host}',
          successMessage: 'ok',
        });
        assertUrlDoesNotSelectAnotherOrg(request.url ?? '');
      } finally {
        config.appUrl = previousAppUrl;
      }
    });
  });
});
