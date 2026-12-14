import type OpenLayersMap from 'ol/Map';
import VectorImage from 'ol/layer/VectorImage';

import { createTheme, EventBusSrv, type MapLayerOptions } from '@grafana/data';

import { defaultStyleConfig } from '../../style/types';
import {
  installRequestRecorder,
  loadVectorFeatures,
  requestsToPath,
  type RecordedRequest,
} from '../sameOriginRequests';
import { ensureInstanceOf } from '../test-utils';

import { dynamicGeoJSONLayer, type DynamicGeoJSONMapperConfig } from './geojsonDynamic';
import { geojsonLayer, type GeoJSONMapperConfig } from './geojsonLayer';

const replaceMock = jest.fn((text: string) => text);
jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  getTemplateSrv: () => ({ replace: replaceMock }),
}));

const LOGOUT_PATH = '/logout';
const SWITCH_ORG_PATH = '/profile/switch-org/1';
const EXTERNAL_GEOJSON = 'https://example.com/borders.geojson';

function dashboardLocation() {
  window.history.pushState({}, '', '/d/uid/slug');
  window.__grafana_public_path__ = '/public/';
}

async function loadStatic(src: string) {
  const options: MapLayerOptions<GeoJSONMapperConfig> = {
    type: 'geojson',
    name: 'GeoJSON',
    config: { rules: [], style: defaultStyleConfig, src },
  };
  const handler = await geojsonLayer.create({} as OpenLayersMap, options, new EventBusSrv(), createTheme());
  loadVectorFeatures(ensureInstanceOf(handler.init(), VectorImage));
}

async function loadDynamic(src: string) {
  const options: MapLayerOptions<DynamicGeoJSONMapperConfig> = {
    type: 'dynamic-geojson',
    name: 'Dynamic GeoJSON',
    config: { rules: [], style: defaultStyleConfig, dataStyle: {}, src },
  };
  const handler = await dynamicGeoJSONLayer.create({} as OpenLayersMap, options, new EventBusSrv(), createTheme());
  loadVectorFeatures(ensureInstanceOf(handler.init(), VectorImage));
}

/**
 * A refusal before the loader runs is the safe outcome. Any other failure still has to leave
 * no same-origin state-changing GET behind.
 */
async function loadAllowingRefusal(load: () => Promise<void>, requests: RecordedRequest[]) {
  try {
    await load();
  } catch {
    // Building the layer may throw once the address is rejected.
  }
  expect(requestsToPath(requests, LOGOUT_PATH)).toEqual([]);
  expect(requestsToPath(requests, SWITCH_ORG_PATH)).toEqual([]);
}

describe('geomap GeoJSON same-origin file addresses', () => {
  let restore: () => void;
  let requests: RecordedRequest[];

  beforeEach(() => {
    replaceMock.mockReset();
    replaceMock.mockImplementation((text: string) => text);
    dashboardLocation();
    ({ requests, restore } = installRequestRecorder());
  });

  afterEach(() => {
    restore();
  });

  it('still requests an external https GeoJSON file', async () => {
    await loadStatic(EXTERNAL_GEOJSON);
    expect(requests.some((request) => request.url === EXTERNAL_GEOJSON)).toBe(true);
  });

  it.each([
    ['absolute logout on this origin', () => `${window.location.origin}${LOGOUT_PATH}`],
    ['parent-directory segments', () => '../logout'],
    ['parent-directory segments under the bundled maps directory', () => 'public/maps/../../logout'],
    ['percent-encoded parent-directory segments', () => '%2e%2e/logout'],
    ['percent-encoded segments under the bundled maps directory', () => 'public/maps/%2e%2e/%2e%2e/logout'],
  ])('does not GET %s from a saved static GeoJSON address', async (_label, src) => {
    await loadAllowingRefusal(() => loadStatic(src()), requests);
  });

  it('does not GET logout when a dashboard variable expands to a same-origin logout address', async () => {
    replaceMock.mockImplementation((text: string) =>
      text === '$file' ? `${window.location.origin}${LOGOUT_PATH}` : text
    );
    await loadAllowingRefusal(() => loadStatic('$file'), requests);
    expect(replaceMock).toHaveBeenCalledWith('$file');
  });

  it('does not GET logout when a dashboard variable expands to parent-directory segments', async () => {
    replaceMock.mockImplementation((text: string) => text.replace('$file', 'maps/../../logout'));
    await loadAllowingRefusal(() => loadStatic('public/$file'), requests);
  });

  it('does not GET the active-organization switch from a saved static GeoJSON address', async () => {
    await loadAllowingRefusal(() => loadStatic(`${window.location.origin}${SWITCH_ORG_PATH}`), requests);
    await loadAllowingRefusal(() => loadStatic('public/maps/../../profile/switch-org/1'), requests);
  });

  it.each([
    ['absolute logout on this origin', () => `${window.location.origin}${LOGOUT_PATH}`],
    ['parent-directory segments from the dashboard path', () => '../../logout'],
    ['percent-encoded parent-directory segments', () => '%2e%2e/%2e%2e/logout'],
  ])('does not GET %s from a saved dynamic GeoJSON address', async (_label, src) => {
    await loadAllowingRefusal(() => loadDynamic(src()), requests);
  });

  it('still requests an external https file from the dynamic GeoJSON layer', async () => {
    await loadDynamic(EXTERNAL_GEOJSON);
    expect(requests.some((request) => request.url === EXTERNAL_GEOJSON)).toBe(true);
  });

  it('does not GET the active-organization switch from a saved dynamic GeoJSON address', async () => {
    await loadAllowingRefusal(() => loadDynamic(`${window.location.origin}${SWITCH_ORG_PATH}`), requests);
    await loadAllowingRefusal(() => loadDynamic('../../profile/switch-org/1'), requests);
  });
});
