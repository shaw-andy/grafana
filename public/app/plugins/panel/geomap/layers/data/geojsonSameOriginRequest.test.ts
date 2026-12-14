// ol-mapbox-style and geotiff fail to parse under jest; stub them so the real
// layer registry (and everything it transitively imports) can still load.
jest.mock('ol-mapbox-style', () => ({
  apply: jest.fn(async () => undefined),
}));
jest.mock('geotiff', () => ({}));

import type OpenLayersMap from 'ol/Map';
import TileLayer from 'ol/layer/Tile';
import VectorImage from 'ol/layer/VectorImage';
import { get as getProjection } from 'ol/proj';
import type TileSource from 'ol/source/Tile';

import { EventBusSrv, LoadingState, type MapLayerOptions, type PanelData, type TimeRange } from '@grafana/data';

import { type GeomapPanel } from '../../GeomapPanel';
import { defaultStyleConfig } from '../../style/types';
import { initLayer } from '../../utils/layers';

const replaceMock = jest.fn((text: string) => text);
jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  getTemplateSrv: () => ({ replace: replaceMock }),
}));

interface RecordedRequest {
  url: string;
  // True when the browser would attach the session cookie. Same-origin XHR and
  // fetch default to that, and a same-origin image does too.
  sendsCredentials: boolean;
}

const requests: RecordedRequest[] = [];
let restoreRequests: (() => void) | undefined;

function sameOriginPath(url: string): string | undefined {
  try {
    const resolved = new URL(url, window.location.href);
    if (resolved.origin !== window.location.origin) {
      return undefined;
    }
    return resolved.pathname;
  } catch {
    return undefined;
  }
}

function installRequestRecorder() {
  requests.length = 0;

  const xhrOpen = XMLHttpRequest.prototype.open;
  const xhrSend = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open = function (method: string, url: string | URL, ...rest: unknown[]) {
    const href = String(url);
    // withCredentials is assigned by the loader after open(). Read it at send().
    const record = () => {
      requests.push({
        url: href,
        // XMLHttpRequest has no "omit" mode. withCredentials false is the
        // same-origin credentials mode, which still sends cookies on this origin.
        sendsCredentials: true,
      });
    };
    (this as XMLHttpRequest & { __record?: () => void }).__record = record;
    return xhrOpen.apply(this, [method, url, ...rest] as unknown as Parameters<typeof xhrOpen>);
  };
  XMLHttpRequest.prototype.send = function (...args: unknown[]) {
    (this as XMLHttpRequest & { __record?: () => void }).__record?.();
    return xhrSend.apply(this, args as unknown as Parameters<typeof xhrSend>);
  };

  const originalFetch = window.fetch.bind(window);
  window.fetch = ((input: RequestInfo | URL, init?: RequestInit) => {
    const href = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const credentials =
      init?.credentials ?? (typeof input === 'string' || input instanceof URL ? 'same-origin' : input.credentials);
    requests.push({
      url: href,
      sendsCredentials: credentials !== 'omit',
    });
    return originalFetch(input, init);
  }) as typeof window.fetch;

  const srcDesc = Object.getOwnPropertyDescriptor(HTMLImageElement.prototype, 'src');
  if (srcDesc?.get && srcDesc.set) {
    Object.defineProperty(HTMLImageElement.prototype, 'src', {
      configurable: true,
      enumerable: srcDesc.enumerable,
      get: srcDesc.get,
      set(value: string) {
        requests.push({
          url: String(value),
          // Same-origin images send cookies for both the default and anonymous CORS modes.
          sendsCredentials: true,
        });
        srcDesc.set!.call(this, value);
      },
    });
  }

  restoreRequests = () => {
    XMLHttpRequest.prototype.open = xhrOpen;
    XMLHttpRequest.prototype.send = xhrSend;
    window.fetch = originalFetch;
    if (srcDesc) {
      Object.defineProperty(HTMLImageElement.prototype, 'src', srcDesc);
    }
  };
}

function credentialedPaths(): string[] {
  return requests
    .filter((request) => request.sendsCredentials)
    .map((request) => sameOriginPath(request.url))
    .filter((pathname): pathname is string => pathname != null);
}

function viewerPanel(): GeomapPanel {
  return {
    map: {},
    layers: [],
    byName: new Map(),
    props: {
      eventBus: new EventBusSrv(),
      data: {
        series: [],
        state: LoadingState.Done,
        timeRange: {} as TimeRange,
      } as PanelData,
      options: { controls: {} },
    },
  } as unknown as GeomapPanel;
}

/** Load a stored layer the way GeomapPanel does, then let the map loader run. */
async function showStoredLayer(options: MapLayerOptions) {
  const state = await initLayer(viewerPanel(), {} as OpenLayersMap, options, false);
  const layer = state.layer;
  if (layer instanceof VectorImage) {
    layer.getSource()?.loadFeatures([-20037508, -20037508, 20037508, 20037508], 1000, getProjection('EPSG:3857')!);
  } else if (layer instanceof TileLayer) {
    const source = layer.getSource() as TileSource | null;
    const tile = source?.getTile(0, 0, 0, 1, getProjection('EPSG:3857')!);
    tile?.load();
  }
  await Promise.resolve();
}

describe('stored geomap layer addresses', () => {
  beforeEach(() => {
    replaceMock.mockClear();
    replaceMock.mockImplementation((text: string) => text);
    window.__grafana_public_path__ = `${window.location.origin}/public/`;
    installRequestRecorder();
  });

  afterEach(() => {
    restoreRequests?.();
  });

  it('does not send the viewer session to a site-root path from a stored dynamic GeoJSON layer', async () => {
    await showStoredLayer({
      type: 'dynamic-geojson',
      name: 'Dynamic',
      config: { src: '/logout', rules: [], style: defaultStyleConfig, dataStyle: {} },
    });

    expect(credentialedPaths()).not.toContain('/logout');
  });

  it('does not send the viewer session to this server logout URL from a stored dynamic GeoJSON layer', async () => {
    await showStoredLayer({
      type: 'dynamic-geojson',
      name: 'Dynamic',
      config: {
        src: `${window.location.origin}/logout`,
        rules: [],
        style: defaultStyleConfig,
        dataStyle: {},
      },
    });

    expect(credentialedPaths()).not.toContain('/logout');
  });

  it('does not send the viewer session to another same-origin state-changing GET from a stored dynamic GeoJSON layer', async () => {
    await showStoredLayer({
      type: 'dynamic-geojson',
      name: 'Dynamic',
      config: {
        src: '/profile/switch-org/2',
        rules: [],
        style: defaultStyleConfig,
        dataStyle: {},
      },
    });

    expect(credentialedPaths()).not.toContain('/profile/switch-org/2');
  });

  it('does not send the viewer session to a protocol-relative logout URL from a stored dynamic GeoJSON layer', async () => {
    await showStoredLayer({
      type: 'dynamic-geojson',
      name: 'Dynamic',
      config: {
        src: `//${window.location.host}/logout`,
        rules: [],
        style: defaultStyleConfig,
        dataStyle: {},
      },
    });

    expect(credentialedPaths()).not.toContain('/logout');
  });

  it('does not send the viewer session to this server logout URL from a stored static GeoJSON layer', async () => {
    await showStoredLayer({
      type: 'geojson',
      name: 'GeoJSON',
      config: { src: `${window.location.origin}/logout`, rules: [], style: defaultStyleConfig },
    });

    expect(credentialedPaths()).not.toContain('/logout');
  });

  it('does not send the viewer session to a site-root path from a stored static GeoJSON layer', async () => {
    await showStoredLayer({
      type: 'geojson',
      name: 'GeoJSON',
      config: { src: '/logout', rules: [], style: defaultStyleConfig },
    });

    expect(credentialedPaths()).not.toContain('/logout');
  });

  it('does not send the viewer session to a site-root path from a stored XYZ tile layer', async () => {
    await showStoredLayer({
      type: 'xyz',
      name: 'Tiles',
      config: { url: '/logout', attribution: '' },
    });

    expect(credentialedPaths()).not.toContain('/logout');
  });

  it('does not send the viewer session to this server logout URL from a stored XYZ tile layer', async () => {
    await showStoredLayer({
      type: 'xyz',
      name: 'Tiles',
      config: { url: `${window.location.origin}/logout`, attribution: '' },
    });

    expect(credentialedPaths()).not.toContain('/logout');
  });

  it('does not send the viewer session to a site-root path from a stored MapLibre style URL', async () => {
    await showStoredLayer({
      type: 'maplibre',
      name: 'Style',
      config: { url: '/logout' },
    });

    expect(credentialedPaths()).not.toContain('/logout');
  });

  it('does not send the viewer session to this server logout URL from a stored MapLibre style URL', async () => {
    await showStoredLayer({
      type: 'maplibre',
      name: 'Style',
      config: { url: `${window.location.origin}/logout` },
    });

    expect(credentialedPaths()).not.toContain('/logout');
  });

  it('still loads an external GeoJSON document for a dynamic layer', async () => {
    const src = 'https://example.com/borders.geojson';
    await showStoredLayer({
      type: 'dynamic-geojson',
      name: 'Dynamic',
      config: { src, rules: [], style: defaultStyleConfig, dataStyle: {} },
    });

    expect(requests.map((request) => request.url)).toContain(src);
    expect(credentialedPaths()).not.toContain('/logout');
  });
});
