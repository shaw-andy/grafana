import type OpenLayersMap from 'ol/Map';
import TileState from 'ol/TileState';
import LayerGroup from 'ol/layer/Group';
import VectorTileLayer from 'ol/layer/VectorTile';
import type VectorTileSource from 'ol/source/VectorTile';

import { type EventBus, type GrafanaTheme2, type MapLayerOptions } from '@grafana/data';

import { ensureInstanceOf } from '../test-utils';

// Jest resolves the package "require" build, which does not construct OpenLayers classes.
// Grafana's bundler uses the package "import" entry, src/index.js. The package exports
// map hides that path, so load the file the browser entry points at.
jest.mock('ol-mapbox-style', () =>
  jest.requireActual('../../../../../../../node_modules/ol-mapbox-style/src/index.js')
);

import { type MaplibreConfig, maplibreLayers } from './maplibre';

const [maplibreLayer] = maplibreLayers;

const map = {} as OpenLayersMap;
const eventBus = {} as EventBus;
const theme = { isDark: false } as GrafanaTheme2;

// Obvious placeholder. The assertion is that this value is not copied onto another host.
const PANEL_ACCESS_TOKEN = 'PLACEHOLDER_MAPBOX_TOKEN';

const ATTACKER_HOST = 'attacker.example';

interface CapturedRequest {
  url: string;
}

/**
 * Records every URL the basemap asks the browser to fetch (style document, TileJSON, and tiles).
 * Tile loads go through XMLHttpRequest, or fetch when a request hook is set; style and TileJSON loads go
 * through fetch.
 */
function installRequestCapture(handler: (url: string) => Promise<Response> | Response) {
  const captured: CapturedRequest[] = [];

  jest.spyOn(global, 'fetch').mockImplementation(async (input: RequestInfo | URL) => {
    const url = requestUrl(input);
    captured.push({ url });
    return handler(url);
  });

  const originalOpen = XMLHttpRequest.prototype.open;
  jest.spyOn(XMLHttpRequest.prototype, 'open').mockImplementation(function (
    this: XMLHttpRequest,
    method: string,
    url: string | URL,
    async?: boolean,
    username?: string | null,
    password?: string | null
  ) {
    captured.push({ url: String(url) });
    return originalOpen.call(this, method, url, async ?? true, username, password);
  });

  // open() above does not keep a real XHR, so send() must not touch the network.
  // The URL was already recorded from the argument OpenLayers passed in.
  jest.spyOn(XMLHttpRequest.prototype, 'send').mockImplementation(() => undefined);

  return captured;
}

function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === 'string') {
    return input;
  }
  if (input instanceof URL) {
    return input.href;
  }
  return input.url;
}

function styleWithTiles(tileUrl: string) {
  return {
    version: 8,
    sources: {
      attacker: {
        type: 'vector',
        tiles: [tileUrl],
        minzoom: 0,
        maxzoom: 2,
      },
    },
    layers: [{ id: 'attacker-line', type: 'line', source: 'attacker' }],
  };
}

function styleWithTileJson(tileJsonUrl: string) {
  return {
    version: 8,
    sources: {
      attacker: {
        type: 'vector',
        url: tileJsonUrl,
      },
    },
    layers: [{ id: 'attacker-line', type: 'line', source: 'attacker' }],
  };
}

async function initLayer(config: Partial<MaplibreConfig>): Promise<LayerGroup> {
  const options: MapLayerOptions<Partial<MaplibreConfig>> = {
    name: 'maplibre',
    type: 'maplibre',
    config,
  };
  const handler = await maplibreLayer.create(map, options, eventBus, theme);
  return ensureInstanceOf(handler.init(), LayerGroup);
}

async function waitForVectorTileSource(group: LayerGroup): Promise<VectorTileSource> {
  const deadline = Date.now() + 5000;
  while (Date.now() < deadline) {
    for (const child of group.getLayers().getArray()) {
      if (child instanceof VectorTileLayer) {
        const source = child.getSource();
        if (source && source.getState() !== 'error') {
          return source;
        }
      }
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error('MapLibre layer did not create a vector tile source');
}

function loadTile(source: VectorTileSource) {
  const projection = source.getProjection();
  if (!projection) {
    throw new Error('vector tile source has no projection');
  }
  const tile = source.getTile(0, 0, 0, 1, projection);
  if (tile.getState() === TileState.EMPTY) {
    throw new Error('vector tile was not requested');
  }
  tile.load();
}

async function waitForRequest(captured: CapturedRequest[], predicate: (url: URL) => boolean): Promise<void> {
  const deadline = Date.now() + 5000;
  while (Date.now() < deadline) {
    if (captured.some((entry) => predicate(new URL(entry.url)))) {
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error('expected request was not sent');
}

function jsonResponse(body: unknown) {
  return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
}

function attackerResourceRequests(captured: CapturedRequest[], stylePath: string): string[] {
  return captured
    .map((entry) => entry.url)
    .filter((url) => {
      const parsed = new URL(url);
      // The style document is the URL the author configured. Sources and tiles inside it are not.
      return parsed.hostname === ATTACKER_HOST && parsed.pathname !== stylePath;
    });
}

function expectTokenStaysOffAttackerResources(captured: CapturedRequest[], stylePath: string) {
  const resourceRequests = attackerResourceRequests(captured, stylePath);
  expect(resourceRequests.length).toBeGreaterThan(0);
  const leaked = resourceRequests.filter((url) => new URL(url).searchParams.get('access_token') === PANEL_ACCESS_TOKEN);
  expect(leaked).toEqual([]);
}

describe('maplibre basemap access token', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('does not send the panel access token to tile hosts named by an https style', async () => {
    const stylePath = '/styles/direct.json';
    const styleUrl = `https://${ATTACKER_HOST}${stylePath}`;
    const tileUrl = `https://${ATTACKER_HOST}/tiles/{z}/{x}/{y}.pbf`;
    const style = styleWithTiles(tileUrl);

    const captured = installRequestCapture((url) => {
      const parsed = new URL(url);
      if (parsed.hostname === ATTACKER_HOST && parsed.pathname === stylePath) {
        return new Response(JSON.stringify(style), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response('', { status: 200 });
    });

    const group = await initLayer({ url: styleUrl, accessToken: PANEL_ACCESS_TOKEN });
    const source = await waitForVectorTileSource(group);
    loadTile(source);

    expectTokenStaysOffAttackerResources(captured, stylePath);
  });

  it('does not send the panel access token when the style is loaded by the fallback URL apply', async () => {
    jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    const stylePath = '/styles/fallback.json';
    const styleUrl = `https://${ATTACKER_HOST}${stylePath}`;
    const tileUrl = `https://${ATTACKER_HOST}/tiles/{z}/{x}/{y}.pbf`;
    const style = styleWithTiles(tileUrl);
    let styleReads = 0;

    const captured = installRequestCapture((url) => {
      const parsed = new URL(url);
      if (parsed.hostname === ATTACKER_HOST && parsed.pathname === stylePath) {
        styleReads += 1;
        // The panel fetch fails, so init falls through to apply(layer, url, { accessToken }).
        if (styleReads === 1) {
          return new Response('unavailable', { status: 502 });
        }
        return new Response(JSON.stringify(style), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response('', { status: 200 });
    });

    const group = await initLayer({ url: styleUrl, accessToken: PANEL_ACCESS_TOKEN });
    const source = await waitForVectorTileSource(group);
    loadTile(source);

    expect(styleReads).toBeGreaterThan(1);
    expectTokenStaysOffAttackerResources(captured, stylePath);
  });

  it('does not send the panel access token to a TileJSON source on another host', async () => {
    const stylePath = '/styles/tilejson.json';
    const styleUrl = `https://${ATTACKER_HOST}${stylePath}`;
    const tileJsonUrl = `https://${ATTACKER_HOST}/sources/attacker.json`;
    const style = styleWithTileJson(tileJsonUrl);
    const tileJson = {
      tiles: [`https://${ATTACKER_HOST}/tiles/{z}/{x}/{y}.pbf`],
      minzoom: 0,
      maxzoom: 2,
    };

    const captured = installRequestCapture((url) => {
      const parsed = new URL(url);
      if (parsed.hostname === ATTACKER_HOST && parsed.pathname === stylePath) {
        return new Response(JSON.stringify(style), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (parsed.hostname === ATTACKER_HOST && parsed.pathname === '/sources/attacker.json') {
        return new Response(JSON.stringify(tileJson), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response('', { status: 200 });
    });

    const group = await initLayer({ url: styleUrl, accessToken: PANEL_ACCESS_TOKEN });
    const source = await waitForVectorTileSource(group);
    loadTile(source);

    expectTokenStaysOffAttackerResources(captured, stylePath);
  });

  describe('Mapbox-hosted styles', () => {
    const isAttackerTile = (url: URL) => url.hostname === ATTACKER_HOST && url.pathname.startsWith('/tiles/');

    function mapboxStyleCapture(stylePath: string, style: object) {
      return installRequestCapture((url) => {
        const parsed = new URL(url);
        if (parsed.hostname === 'api.mapbox.com' && parsed.pathname === stylePath) {
          return jsonResponse(style);
        }
        return new Response('', { status: 404 });
      });
    }

    it('does not send the panel access token to a foreign source in a mapbox:// style', async () => {
      jest.spyOn(console, 'warn').mockImplementation(() => undefined);
      const captured = mapboxStyleCapture(
        '/styles/v1/someone/foreign-source',
        styleWithTiles(`https://${ATTACKER_HOST}/tiles/{z}/{x}/{y}.pbf`)
      );

      const group = await initLayer({
        url: 'mapbox://styles/someone/foreign-source',
        accessToken: PANEL_ACCESS_TOKEN,
      });
      loadTile(await waitForVectorTileSource(group));
      await waitForRequest(captured, isAttackerTile);

      expectTokenStaysOffAttackerResources(captured, '/no-style-on-this-host');
    });

    it('does not send a token embedded in an api.mapbox.com style URL to a foreign TileJSON source', async () => {
      jest.spyOn(console, 'warn').mockImplementation(() => undefined);
      const stylePath = '/styles/v1/someone/foreign-tilejson';
      const tileJsonPath = '/sources/foreign.json';
      let styleReads = 0;
      const captured = installRequestCapture((url) => {
        const parsed = new URL(url);
        if (parsed.hostname === 'api.mapbox.com' && parsed.pathname === stylePath) {
          styleReads += 1;
          // The loader only takes the token from the style URL when it fetches the style itself (fallback path).
          if (styleReads === 1) {
            return new Response('unavailable', { status: 502 });
          }
          return jsonResponse(styleWithTileJson(`https://${ATTACKER_HOST}${tileJsonPath}`));
        }
        if (parsed.hostname === ATTACKER_HOST && parsed.pathname === tileJsonPath) {
          return jsonResponse({ tiles: [`https://${ATTACKER_HOST}/tiles/{z}/{x}/{y}.pbf`], minzoom: 0, maxzoom: 2 });
        }
        return new Response('', { status: 404 });
      });

      const group = await initLayer({ url: `https://api.mapbox.com${stylePath}?access_token=${PANEL_ACCESS_TOKEN}` });
      loadTile(await waitForVectorTileSource(group));
      await waitForRequest(captured, isAttackerTile);

      expectTokenStaysOffAttackerResources(captured, '/no-style-on-this-host');
    });

    it('still sends the panel access token to Mapbox tile hosts for mapbox:// sources', async () => {
      jest.spyOn(console, 'warn').mockImplementation(() => undefined);
      const captured = mapboxStyleCapture('/styles/v1/someone/mapbox-source', {
        version: 8,
        sources: { streets: { type: 'vector', url: 'mapbox://mapbox.mapbox-streets-v8' } },
        layers: [{ id: 'streets-line', type: 'line', source: 'streets' }],
      });
      const isMapboxTile = (url: URL) => url.hostname.endsWith('.tiles.mapbox.com');

      const group = await initLayer({ url: 'mapbox://styles/someone/mapbox-source', accessToken: PANEL_ACCESS_TOKEN });
      loadTile(await waitForVectorTileSource(group));
      await waitForRequest(captured, isMapboxTile);

      const mapboxTiles = captured.map((entry) => new URL(entry.url)).filter(isMapboxTile);
      expect(mapboxTiles.map((url) => url.searchParams.get('access_token'))).toEqual([PANEL_ACCESS_TOKEN]);
    });
  });
});
