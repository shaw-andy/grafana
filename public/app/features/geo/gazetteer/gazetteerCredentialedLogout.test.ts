import { createTheme, EventBusSrv, FieldType, type MapLayerRegistryItem, toDataFrame } from '@grafana/data';
import { FrameGeometrySourceMode } from '@grafana/schema';
import { lastValueFrom, of } from 'rxjs';

import { fieldLookupTransformer } from 'app/features/transformers/lookupGazetteer/fieldLookup';
import { SpatialAction, SpatialOperation } from 'app/features/transformers/spatial/models.gen';
import { getSpatialTransformer } from 'app/features/transformers/spatial/spatialTransformer';
import { heatmapLayer } from 'app/plugins/panel/geomap/layers/data/heatMap';
import { markersLayer } from 'app/plugins/panel/geomap/layers/data/markersLayer';
import { networkLayer } from 'app/plugins/panel/geomap/layers/data/networkLayer';
import { photosLayer } from 'app/plugins/panel/geomap/layers/data/photosLayer';
import { routeLayer } from 'app/plugins/panel/geomap/layers/data/routeLayer';

import { getLocationMatchers } from '../utils/location';

import { getGazetteer } from './gazetteer';

/**
 * A same-origin GET whose path is the logout route, sent with the browser's
 * default or explicit cookie credentials. That is the request that deletes
 * the viewer's session when a dashboard loads a gazetteer path.
 */
interface IssuedRequest {
  url: string;
  credentials: RequestCredentials;
}

const issued: IssuedRequest[] = [];

function installFetchRecorder() {
  jest.spyOn(global, 'fetch').mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
    issued.push(describeFetch(input, init));
    return new Response(JSON.stringify({ type: 'FeatureCollection', features: [] }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  });
}

function describeFetch(input: RequestInfo | URL, init?: RequestInit): IssuedRequest {
  // Resolve the way the browser does, then apply Request's credential default
  // when the caller omits RequestInit. A relative gazetteer path is same-origin.
  if (input instanceof Request) {
    const request = init ? new Request(input, init) : input;
    return { url: request.url, credentials: request.credentials };
  }
  const href = new URL(input.toString(), window.location.href).href;
  const request = new Request(href, init);
  return { url: request.url, credentials: request.credentials };
}

function credentialedLogoutRequests(): IssuedRequest[] {
  return issued.filter((request) => {
    const url = new URL(request.url);
    if (url.origin !== window.location.origin || url.pathname !== '/logout') {
      return false;
    }
    return request.credentials === 'include' || request.credentials === 'same-origin';
  });
}

async function loadLayer(layer: MapLayerRegistryItem<unknown>, gazetteer: string) {
  await layer.create(
    {} as never,
    {
      type: layer.id,
      name: layer.id,
      location: { mode: FrameGeometrySourceMode.Lookup, gazetteer },
      config: {},
    },
    new EventBusSrv(),
    createTheme()
  );
}

describe('gazetteer paths must not log the viewer out', () => {
  beforeEach(() => {
    issued.length = 0;
    window.__grafana_build_path__ = `${window.location.origin}/public/build/`;
    jest.spyOn(console, 'warn').mockImplementation(() => {});
    installFetchRecorder();
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  it.each([
    ['root-relative logout', '/logout'],
    ['absolute same-origin logout', `${window.location.origin}/logout`],
    ['scheme-relative logout', `//${window.location.host}/logout`],
    ['legacy gazetteer traversal', 'public/gazetteer/../../../logout'],
    ['encoded parent segments under the build path', '/public/build/gazetteer/%2e%2e/%2e%2e/%2e%2e/logout'],
  ])('getGazetteer does not send a credentialed logout request for %s', async (_label, path) => {
    await getGazetteer(path);
    expect(credentialedLogoutRequests()).toEqual([]);
  });

  it('getLocationMatchers loads the saved gazetteer even when the geometry mode is not lookup', async () => {
    await getLocationMatchers({
      mode: FrameGeometrySourceMode.Coords,
      latitude: 'lat',
      longitude: 'lon',
      gazetteer: '/logout?entry=coords',
    });
    expect(credentialedLogoutRequests()).toEqual([]);
  });

  it('getLocationMatchers does not send a credentialed logout request in lookup mode', async () => {
    await getLocationMatchers({
      mode: FrameGeometrySourceMode.Lookup,
      lookup: 'country',
      gazetteer: '/logout?entry=matchers',
    });
    expect(credentialedLogoutRequests()).toEqual([]);
  });

  it('the field lookup transformer does not send a credentialed logout request', async () => {
    const frame = toDataFrame({
      fields: [{ name: 'country', type: FieldType.string, values: ['US'] }],
    });
    const operator = fieldLookupTransformer.operator(
      { lookupField: 'country', gazetteer: '/logout?entry=field-lookup' },
      { interpolate: (value) => value }
    );

    await lastValueFrom(of([frame]).pipe(operator)).catch(() => undefined);
    expect(credentialedLogoutRequests()).toEqual([]);
  });

  it('the spatial transformer does not send a credentialed logout request for its source gazetteer', async () => {
    const frame = toDataFrame({
      fields: [{ name: 'country', type: FieldType.string, values: ['US'] }],
    });
    const operator = getSpatialTransformer().operator(
      {
        action: SpatialAction.Prepare,
        source: { mode: FrameGeometrySourceMode.Lookup, lookup: 'country', gazetteer: '/logout?entry=spatial' },
      },
      { interpolate: (value) => value }
    );

    await lastValueFrom(of([frame]).pipe(operator));
    expect(credentialedLogoutRequests()).toEqual([]);
  });

  it('the spatial line builder does not send a credentialed logout request for its target gazetteer', async () => {
    const frame = toDataFrame({
      fields: [
        { name: 'src', type: FieldType.string, values: ['US'] },
        { name: 'dst', type: FieldType.string, values: ['FR'] },
      ],
    });
    const operator = getSpatialTransformer().operator(
      {
        action: SpatialAction.Modify,
        source: {
          mode: FrameGeometrySourceMode.Lookup,
          lookup: 'src',
          gazetteer: '/public/build/gazetteer/countries.json',
        },
        modify: {
          op: SpatialOperation.LineBuilder,
          target: { mode: FrameGeometrySourceMode.Lookup, lookup: 'dst', gazetteer: '/logout?entry=line-target' },
        },
      },
      { interpolate: (value) => value }
    );

    await lastValueFrom(of([frame]).pipe(operator)).catch(() => undefined);
    expect(credentialedLogoutRequests()).toEqual([]);
  });

  it.each([
    ['markers', markersLayer],
    ['heatmap', heatmapLayer],
    ['photos', photosLayer],
    ['route', routeLayer],
    ['network', networkLayer],
  ])('the %s geomap layer does not send a credentialed logout request', async (name, layer) => {
    await loadLayer(layer, `/logout?entry=${encodeURIComponent(name)}`);
    expect(credentialedLogoutRequests()).toEqual([]);
  });
});
