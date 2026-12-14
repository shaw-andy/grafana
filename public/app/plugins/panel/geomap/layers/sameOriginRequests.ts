import type BaseLayer from 'ol/layer/Base';
import VectorImage from 'ol/layer/VectorImage';
import { get as getProjection } from 'ol/proj';
import type Tile from 'ol/Tile';
import type TileSource from 'ol/source/Tile';

import { ensureInstanceOf } from './test-utils';

export interface RecordedRequest {
  method: string;
  url: string;
  via: 'xhr' | 'fetch' | 'image';
}

/**
 * Resolves a loader URL the way XMLHttpRequest.open and HTML image fetching do:
 * the WHATWG URL parser, relative to the document.
 */
export function resolveRequestUrl(rawUrl: string): URL | undefined {
  try {
    return new URL(rawUrl, window.location.href);
  } catch {
    return undefined;
  }
}

/** True when the browser would send this request to pathname on the page's own origin. */
export function isSameOriginPath(rawUrl: string, pathname: string): boolean {
  const resolved = resolveRequestUrl(rawUrl);
  return resolved?.origin === window.location.origin && resolved.pathname === pathname;
}

export function requestsToPath(requests: RecordedRequest[], pathname: string): RecordedRequest[] {
  return requests.filter((request) => request.method === 'GET' && isSameOriginPath(request.url, pathname));
}

/**
 * Records the URLs OpenLayers actually hands to the browser. Network transmission is stopped
 * after that hand-off so the assertion is about the request the loader chose.
 */
export function installRequestRecorder(): { requests: RecordedRequest[]; restore: () => void } {
  const requests: RecordedRequest[] = [];
  const originalOpen = XMLHttpRequest.prototype.open;
  const originalSend = XMLHttpRequest.prototype.send;
  const originalFetch = window.fetch.bind(window);
  const imageSrc = Object.getOwnPropertyDescriptor(HTMLImageElement.prototype, 'src');

  XMLHttpRequest.prototype.open = function open(
    method: string,
    url: string | URL,
    async?: boolean,
    username?: string | null,
    password?: string | null
  ) {
    requests.push({ method: method.toUpperCase(), url: String(url), via: 'xhr' });
    return originalOpen.call(this, method, url, async ?? true, username ?? null, password ?? null);
  };

  XMLHttpRequest.prototype.send = function send() {
    // open() has already recorded the URL the browser would fetch.
  };

  window.fetch = ((input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase();
    requests.push({ method, url, via: 'fetch' });
    return Promise.resolve(new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } }));
  }) as typeof window.fetch;

  if (imageSrc?.set && imageSrc.get) {
    Object.defineProperty(HTMLImageElement.prototype, 'src', {
      configurable: true,
      enumerable: imageSrc.enumerable,
      get: imageSrc.get,
      set(value: string) {
        requests.push({ method: 'GET', url: String(value), via: 'image' });
        imageSrc.set!.call(this, value);
      },
    });
  }

  return {
    requests,
    restore() {
      XMLHttpRequest.prototype.open = originalOpen;
      XMLHttpRequest.prototype.send = originalSend;
      window.fetch = originalFetch;
      if (imageSrc) {
        Object.defineProperty(HTMLImageElement.prototype, 'src', imageSrc);
      }
    },
  };
}

/** Runs the vector feature loader the map calls once the layer is on screen. */
export function loadVectorFeatures(layer: BaseLayer) {
  const source = ensureInstanceOf(layer, VectorImage).getSource();
  const projection = getProjection('EPSG:3857');
  if (!source || !projection) {
    throw new Error('vector layer has no source');
  }
  source.loadFeatures([0, 0, 1, 1], 1, projection);
}

/** Loads one tile through the source's own tile loader, which assigns the image address. */
export function loadTile(source: TileSource) {
  const projection = getProjection('EPSG:3857');
  if (!projection) {
    throw new Error('missing projection');
  }
  const tile = source.getTile(0, 0, 0, 1, projection) as Tile;
  tile.load();
}
