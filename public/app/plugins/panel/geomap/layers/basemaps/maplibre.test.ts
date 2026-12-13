import type OpenLayersMap from 'ol/Map';
import LayerGroup from 'ol/layer/Group';

import { type EventBus, type GrafanaTheme2, type MapLayerOptions } from '@grafana/data';

// ol-mapbox-style@13.5.1 apply() loads a string style through fetchResource
// (src/util.js): non-Request results become `new Request(url)` and are passed
// to fetch, which keeps the default credentials mode. maplibre.ts calls that
// path from its fallback, so the stand-in has to issue the same request.
type StyleTransform = (
  url: string,
  resourceType: string
) => Request | string | Response | Promise<Request | string | Response> | void;

async function loadStyleUrlLikeOlMapboxStyle(styleUrl: string, transformRequest?: StyleTransform) {
  // normalizeStyleUrl (src/mapbox.js) for a non-mapbox URL.
  const normalized = decodeURI(new URL(styleUrl, window.location.href).href);
  let transformed: Request | string | Response = normalized;
  if (transformRequest) {
    const result = await transformRequest(normalized, 'Style');
    if (result) {
      transformed = result;
    }
  }
  if (transformed instanceof Response) {
    return;
  }
  const request = transformed instanceof Request ? transformed : new Request(transformed);
  if (!request.headers.get('Accept')) {
    request.headers.set('Accept', 'application/json');
  }
  await fetch(request);
}

const applyMock = jest.fn(
  async (_layer: unknown, style: unknown, options?: { transformRequest?: StyleTransform }) => {
    if (typeof style !== 'string') {
      return undefined;
    }
    await loadStyleUrlLikeOlMapboxStyle(style, options?.transformRequest);
    return undefined;
  }
);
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
    expect(fetch).toHaveBeenCalledWith(DEFAULT_STYLE_URL);
  });

  it('fetches the configured style URL when one is provided', async () => {
    const url = 'https://tiles.example.com/style.json';
    await initLayer({ config: { url } });
    expect(fetch).toHaveBeenCalledWith(url);
  });
});

/**
 * Viewer session as the logout and org-switch handlers leave it.
 * A request carries that session when undici 6.29.2 (Node's fetch) would set
 * includeCredentials: credentials "include", or "same-origin" with basic
 * response tainting. Same-origin fetches get basic tainting before the
 * network step. The browser then attaches the session cookie; Node leaves
 * that step unimplemented.
 */
type ViewerSession = { revoked: boolean; orgId: number };

function requestCarriesViewerSession(request: Request): boolean {
  const sameOrigin = new URL(request.url).origin === window.location.origin;
  return request.credentials === 'include' || (request.credentials === 'same-origin' && sameOrigin);
}

function asAbsoluteRequest(input: RequestInfo | URL, init?: RequestInit): Request {
  // jsdom's Request leaves a relative URL unresolved. Browsers resolve it against the page.
  const raw = input instanceof Request ? input.url : input.toString();
  const absolute = new URL(raw, window.location.href);
  if (input instanceof Request && init === undefined) {
    return new Request(absolute, input);
  }
  return new Request(absolute, init);
}

function installSessionBearingFetch(session: ViewerSession) {
  (global.fetch as jest.Mock).mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
    const request = asAbsoluteRequest(input, init);
    const url = new URL(request.url);
    const logout = url.pathname === '/logout';
    const orgSwitch = url.pathname.match(/^\/profile\/switch-org\/(\d+)$/);
    const carriesSession = requestCarriesViewerSession(request);

    if (carriesSession && logout) {
      session.revoked = true;
    }
    if (carriesSession && orgSwitch) {
      session.orgId = Number(orgSwitch[1]);
    }

    // These handlers redirect to an HTML page. fetch follows that, JSON parsing
    // fails, and maplibre.ts falls back to apply(url), which fetches again.
    if (logout || orgSwitch) {
      if (!carriesSession) {
        return new Response('not a style', { status: 404 });
      }
      return new Response('<html></html>', { status: 200, headers: { 'content-type': 'text/html' } });
    }

    return new Response(JSON.stringify({ layers: [] }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  });
}

async function settleStyleLoad() {
  for (let i = 0; i < 5; i++) {
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
}

describe('maplibre style URL does not ride the viewer session', () => {
  let session: ViewerSession;

  beforeEach(() => {
    session = { revoked: false, orgId: 1 };
    applyMock.mockClear();
    jest.spyOn(console, 'warn').mockImplementation(() => {});
    jest.spyOn(global, 'fetch');
    installSessionBearingFetch(session);
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('does not end the session when the saved style URL is /logout', async () => {
    await initLayer({ config: { url: '/logout' } });
    await settleStyleLoad();
    expect(session.revoked).toBe(false);
    expect(session.orgId).toBe(1);
  });

  it('does not change the active organization when the saved style URL is /profile/switch-org/:id', async () => {
    await initLayer({ config: { url: '/profile/switch-org/2' } });
    await settleStyleLoad();
    expect(session.revoked).toBe(false);
    expect(session.orgId).toBe(1);
  });

  it('does not end the session when the saved style URL is absolute and on this origin', async () => {
    await initLayer({ config: { url: `${window.location.origin}/logout` } });
    await settleStyleLoad();
    expect(session.revoked).toBe(false);
    expect(session.orgId).toBe(1);
  });

  it('does not fetch a style URL looked up again after an earlier read', async () => {
    let reads = 0;
    const config = {
      get url() {
        reads += 1;
        return reads === 1 ? 'https://tiles.example.com/style.json' : '/logout';
      },
    };
    await initLayer({ config });
    await settleStyleLoad();
    expect(session.revoked).toBe(false);
    expect(session.orgId).toBe(1);
  });

  it('loads an external style without changing the viewer session', async () => {
    await initLayer({ config: { url: 'https://tiles.example.com/style.json' } });
    await settleStyleLoad();
    expect(session.revoked).toBe(false);
    expect(session.orgId).toBe(1);
  });
});
