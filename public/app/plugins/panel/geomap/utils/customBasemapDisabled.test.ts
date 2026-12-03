// ol-mapbox-style and geotiff fail to parse under jest; stub them so the real
// layer registry (and everything it transitively imports) can still load.
jest.mock('ol-mapbox-style', () => ({
  apply: jest.fn().mockResolvedValue(undefined),
}));
jest.mock('geotiff', () => ({}));
jest.mock('app/features/geo/gazetteer/gazetteer', () => ({
  ...jest.requireActual('app/features/geo/gazetteer/gazetteer'),
  getGazetteer: jest.fn().mockResolvedValue(undefined),
}));

import type BaseLayer from 'ol/layer/Base';
import LayerGroup from 'ol/layer/Group';
import TileLayer from 'ol/layer/Tile';
import type TileSource from 'ol/source/Tile';

import { type MapLayerOptions } from '@grafana/data';
import { config, setTemplateSrv, type TemplateSrv } from '@grafana/runtime';

import { type GeomapPanel } from '../GeomapPanel';
import { DEFAULT_BASEMAP_CONFIG, getLayersOptions } from '../layers/registry';
import { type MapLayerState } from '../types';

import { getActions } from './actions';
import { initLayer } from './layers';

const SESSION_PATH = '/$target';
const RESOLVED_SESSION_PATH = '/logout';
const EXTERNAL_TEMPLATE = 'https://tiles.example.test/{z}/{x}/{y}.png';
const EXTERNAL_TILE = 'https://tiles.example.test/1/0/0.png';
const OSM_HOST = 'tile.openstreetmap.org';

const BASEMAP_IDS = ['osm-standard', 'carto', 'esri-xyz', 'xyz', 'maplibre'];
const DATA_LAYER_IDS = ['markers', 'heatmap', 'geojson', 'route', 'photos', 'network'];

const passthroughTemplateSrv: TemplateSrv = {
  getVariables: () => [],
  replace: (target?: string) => (target ?? '').split('$target').join('logout'),
  containsTemplate: (target?: string) => (target ?? '').includes('$target'),
  updateTimeRange: () => undefined,
};

const fetched: string[] = [];

function createPanel(): GeomapPanel {
  return {
    layers: [],
    byName: new Map<string, MapLayerState>(),
    map: {
      addLayer: jest.fn(),
      removeLayer: jest.fn(),
    },
    props: {
      eventBus: {},
      data: { series: [] },
      options: { controls: { showAttribution: true } },
    },
    doOptionsUpdate: jest.fn(),
    setState: jest.fn(),
  } as unknown as GeomapPanel;
}

function tileRequestUrls(layer: BaseLayer): string[] {
  const urls: string[] = [];
  const visit = (candidate: BaseLayer) => {
    if (candidate instanceof LayerGroup) {
      candidate.getLayers().forEach((child) => visit(child));
      return;
    }
    if (!(candidate instanceof TileLayer)) {
      return;
    }
    const source = candidate.getSource() as
      | (TileSource & {
          getTileUrlFunction?: () => (
            tileCoord: number[],
            pixelRatio: number,
            projection: unknown
          ) => string | undefined;
          getProjection?: () => unknown;
        })
      | null;
    const urlFunction = source?.getTileUrlFunction?.();
    if (!urlFunction) {
      return;
    }
    const url = urlFunction([1, 0, 0], 1, source?.getProjection?.());
    if (url) {
      urls.push(url);
    }
  };
  visit(layer);
  return urls;
}

function requestsFor(layer: BaseLayer): string[] {
  return [...tileRequestUrls(layer), ...fetched];
}

async function loadOverlay(type: string, layerConfig: Record<string, unknown> = {}): Promise<MapLayerState> {
  return initLayer(
    createPanel(),
    {} as never,
    {
      type,
      name: 'overlay',
      config: layerConfig,
    } as MapLayerOptions,
    false
  );
}

describe('custom basemaps disabled', () => {
  const originalDisable = config.geomapDisableCustomBaseLayer;
  const originalDefaultName = DEFAULT_BASEMAP_CONFIG.name;

  beforeEach(() => {
    fetched.length = 0;
    setTemplateSrv(passthroughTemplateSrv);
    jest.spyOn(global, 'fetch').mockImplementation((input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      fetched.push(url);
      return Promise.resolve(new Response(JSON.stringify({ version: 8, layers: [] }), { status: 200 }));
    });
  });

  afterEach(() => {
    config.geomapDisableCustomBaseLayer = originalDisable;
    DEFAULT_BASEMAP_CONFIG.name = originalDefaultName;
    jest.restoreAllMocks();
  });

  describe('when enable_custom_baselayers is false', () => {
    beforeEach(() => {
      config.geomapDisableCustomBaseLayer = true;
    });

    it('does not offer basemap types in the add-layer menu', () => {
      const values = getLayersOptions(false).options.map((option) => option.value);

      expect(values).toEqual(expect.arrayContaining(DATA_LAYER_IDS));
      for (const id of BASEMAP_IDS) {
        expect(values).not.toContain(id);
      }
    });

    it.each([
      ['xyz session path', 'xyz', { url: SESSION_PATH, attribution: '' }, RESOLVED_SESSION_PATH],
      ['xyz external template', 'xyz', { url: EXTERNAL_TEMPLATE, attribution: '' }, EXTERNAL_TILE],
      [
        'arcgis custom server',
        'esri-xyz',
        { server: 'custom', url: SESSION_PATH, attribution: '' },
        RESOLVED_SESSION_PATH,
      ],
      ['maplibre style', 'maplibre', { url: RESOLVED_SESSION_PATH }, RESOLVED_SESSION_PATH],
    ])(
      'loads a saved %s overlay as the server default and does not request it',
      async (_label, type, layerConfig, forbidden) => {
        const state = await loadOverlay(type, layerConfig);

        expect(state.options.type).toBe('default');
        expect(state.isBasemap).toBe(false);
        expect(requestsFor(state.layer).some((url) => url.includes(forbidden))).toBe(false);
      }
    );

    it('does not request OpenStreetMap when a saved overlay uses that basemap type', async () => {
      const state = await loadOverlay('osm-standard');

      expect(state.options.type).toBe('default');
      expect(requestsFor(state.layer).some((url) => url.includes(OSM_HOST))).toBe(false);
    });

    it('does not keep a CARTO overlay as its own basemap type', async () => {
      const state = await loadOverlay('carto', { theme: 'light', showLabels: true });

      expect(state.options.type).toBe('default');
    });

    it('still loads a markers data layer', async () => {
      const state = await loadOverlay('markers');

      expect(state.options.type).toBe('markers');
      expect(requestsFor(state.layer).some((url) => url.includes(RESOLVED_SESSION_PATH))).toBe(false);
    });

    it('replaces a basemap slot that names a custom xyz url', async () => {
      const state = await initLayer(
        createPanel(),
        {} as never,
        { type: 'xyz', name: 'base', config: { url: SESSION_PATH, attribution: '' } } as MapLayerOptions,
        true
      );

      expect(state.options.type).toBe('default');
      expect(requestsFor(state.layer).some((url) => url.includes(RESOLVED_SESSION_PATH))).toBe(false);
    });

    it('does not request the address after the editor changes an overlay to a basemap type', async () => {
      const panel = createPanel();
      const initial = await initLayer(
        panel,
        {} as never,
        { type: 'markers', name: 'overlay' } as MapLayerOptions,
        false
      );
      const installed: BaseLayer[] = [initial.layer];
      panel.layers = [initial];
      panel.map!.getLayers = () =>
        ({
          getLength: () => installed.length,
          item: (index: number) => installed[index],
          setAt: (index: number, layer: BaseLayer) => {
            installed[index] = layer;
          },
        }) as never;

      initial.onChange({
        type: 'xyz',
        name: 'overlay',
        config: { url: SESSION_PATH, attribution: '' },
      });
      await new Promise((resolve) => setTimeout(resolve, 0));

      expect(panel.layers[0].options.type).toBe('default');
      expect(requestsFor(installed[0]).some((url) => url.includes(RESOLVED_SESSION_PATH))).toBe(false);
    });

    it('does not create an xyz source when the add-layer action is given a basemap type', async () => {
      const panel = createPanel();

      getActions(panel).addlayer('xyz');
      await new Promise((resolve) => setTimeout(resolve, 0));

      const added = panel.layers[panel.layers.length - 1];
      expect(added.options.type).toBe('default');
      expect(requestsFor(added.layer).some((url) => url.includes('arcgisonline.com'))).toBe(false);
    });
  });

  describe('when custom basemaps are enabled', () => {
    beforeEach(() => {
      config.geomapDisableCustomBaseLayer = false;
    });

    it('requests the interpolated overlay address', async () => {
      const state = await loadOverlay('xyz', { url: SESSION_PATH, attribution: '' });

      expect(state.options.type).toBe('xyz');
      expect(tileRequestUrls(state.layer)).toContain(RESOLVED_SESSION_PATH);
    });

    it('offers basemap types in the add-layer menu', () => {
      const values = getLayersOptions(false).options.map((option) => option.value);

      expect(values).toEqual(expect.arrayContaining(BASEMAP_IDS));
    });

    it('fetches a maplibre overlay address with the browser default credentials', async () => {
      await loadOverlay('maplibre', { url: RESOLVED_SESSION_PATH });

      expect(fetched).toContain(RESOLVED_SESSION_PATH);
      const fetchMock = jest.mocked(global.fetch);
      expect(fetchMock).toHaveBeenCalledWith(RESOLVED_SESSION_PATH);
    });
  });
});
