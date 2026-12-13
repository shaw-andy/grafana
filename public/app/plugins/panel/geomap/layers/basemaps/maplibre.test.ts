import type OpenLayersMap from 'ol/Map';
import LayerGroup from 'ol/layer/Group';

import { type EventBus, type GrafanaTheme2, type MapLayerOptions } from '@grafana/data';

// ol-mapbox-style is untransformed ESM under jest and only its side effect (apply) matters here.
const applyMock = jest.fn().mockResolvedValue(undefined);
jest.mock('ol-mapbox-style', () => ({
  apply: (...args: unknown[]) => applyMock(...args),
}));

import { ensureInstanceOf } from '../test-utils';

import { type MaplibreConfig, maplibreLayers } from './maplibre';

const [maplibreLayer] = maplibreLayers;

const DEFAULT_STYLE_URL = 'https://tiles.stadiamaps.com/styles/alidade_smooth.json';

const map = {} as OpenLayersMap;
const eventBus = {} as EventBus;
const theme = { isDark: false } as GrafanaTheme2;

async function initLayer(overrides: Partial<MapLayerOptions<Partial<MaplibreConfig>>>): Promise<LayerGroup> {
  const options: MapLayerOptions<Partial<MaplibreConfig>> = {
    name: 'maplibre',
    type: 'maplibre',
    config: {},
    ...overrides,
  };
  const handler = await maplibreLayer.create(map, options, eventBus, theme);
  return ensureInstanceOf(handler.init(), LayerGroup);
}

describe('maplibre basemap', () => {
  beforeEach(() => {
    applyMock.mockClear();
    jest.spyOn(global, 'fetch').mockResolvedValue(new Response(JSON.stringify({ layers: [] }), { status: 200 }));
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('returns a LayerGroup and defaults opacity to 1', async () => {
    const layer = await initLayer({});
    expect(layer).toBeInstanceOf(LayerGroup);
    expect(layer.getOpacity()).toBe(1);
  });

  it('applies the configured layer opacity to the group', async () => {
    const layer = await initLayer({ opacity: 0.4 });
    expect(layer.getOpacity()).toBe(0.4);
  });

  it('fetches the default style URL when no config url is set', async () => {
    await initLayer({ config: {} });
    expect(fetch).toHaveBeenCalledWith(DEFAULT_STYLE_URL, { credentials: 'omit' });
  });

  it('fetches the configured style URL when one is provided', async () => {
    const url = 'https://tiles.example.com/style.json';
    await initLayer({ config: { url } });
    expect(fetch).toHaveBeenCalledWith(url, { credentials: 'omit' });
  });

  it.each([
    '/logout',
    '/profile/switch-org/2',
    `${window.location.origin}/logout`,
    `//${window.location.host}/logout`,
    `  ${window.location.origin.toUpperCase()}/logout`,
    'data:application/json,{}',
  ])('does not request %s', async (url) => {
    jest.spyOn(console, 'warn').mockImplementation(() => {});
    await initLayer({ config: { url } });
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(fetch).not.toHaveBeenCalled();
    expect(applyMock).not.toHaveBeenCalled();
  });

  it('reads the saved style URL once', async () => {
    jest.spyOn(console, 'warn').mockImplementation(() => {});
    let reads = 0;
    const config = {
      get url() {
        reads += 1;
        return reads === 1 ? 'https://tiles.example.com/style.json' : '/logout';
      },
    };
    await initLayer({ config });
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(reads).toBe(1);
    expect(fetch).toHaveBeenCalledWith('https://tiles.example.com/style.json', { credentials: 'omit' });
  });

  it('passes mapbox:// style URLs to ol-mapbox-style without fetching them directly', async () => {
    await initLayer({ config: { url: 'mapbox://styles/mapbox/streets-v12', accessToken: 'test-token' } });
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(fetch).not.toHaveBeenCalled();
    expect(applyMock).toHaveBeenCalledWith(expect.anything(), 'mapbox://styles/mapbox/streets-v12', expect.anything());
  });

  describe('resources referenced by the style', () => {
    async function getTransformRequest() {
      await initLayer({ config: { url: 'https://tiles.example.com/style.json' } });
      await new Promise((resolve) => setTimeout(resolve, 0));
      const options = applyMock.mock.calls[0][2];
      return options.transformRequest;
    }

    it.each(['Sprite', 'SpriteImage', 'Source', 'Glyphs', 'GeoJSON', 'Tiles'])(
      'blocks %s requests to this Grafana origin',
      async (resourceType) => {
        const transformRequest = await getTransformRequest();
        const result = await transformRequest(`${window.location.origin}/logout`, resourceType);
        expect(result).toBeInstanceOf(Response);
        expect(result.ok).toBe(false);
      }
    );

    it('loads external resources without credentials', async () => {
      const transformRequest = await getTransformRequest();
      const result = transformRequest('https://tiles.example.com/sprite.json', 'Sprite');
      expect(result).toBeInstanceOf(Request);
      expect(result.credentials).toBe('omit');
      expect(transformRequest('https://tiles.example.com/1/2/3.png', 'Tiles')).toBe(
        'https://tiles.example.com/1/2/3.png'
      );
    });
  });
});
