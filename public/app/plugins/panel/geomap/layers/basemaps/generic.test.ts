import type OpenLayersMap from 'ol/Map';
import TileLayer from 'ol/layer/Tile';
import XYZ from 'ol/source/XYZ';

import { type EventBus, type GrafanaTheme2, type MapLayerOptions } from '@grafana/data';

import { installRequestRecorder, loadTile, requestsToPath, type RecordedRequest } from '../sameOriginRequests';
import { getTileSource } from '../test-utils';

import { xyzTiles, type XYZConfig } from './generic';

const replaceMock = jest.fn((text: string) => text);
jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  getTemplateSrv: () => ({
    replace: replaceMock,
  }),
}));

describe('XYZ tile layer', () => {
  let mockMap: OpenLayersMap;
  let mockEventBus: EventBus;
  let mockTheme: GrafanaTheme2;

  beforeEach(() => {
    mockMap = {} as OpenLayersMap;
    mockEventBus = {} as EventBus;
    mockTheme = {} as GrafanaTheme2;
    replaceMock.mockClear();
  });

  it('should interpolate variables in URL and attribution', async () => {
    const rawUrl = 'https://example.com/$version/{z}/{x}/{y}.png';
    const interpolatedUrl = 'https://example.com/v1/{z}/{x}/{y}.png';
    const rawAttr = 'Map version $version';
    const interpolatedAttr = 'Map version v1';

    replaceMock.mockImplementation((text) => {
      if (text === rawUrl) {
        return interpolatedUrl;
      }
      if (text === rawAttr) {
        return interpolatedAttr;
      }
      return text;
    });

    const options: MapLayerOptions<XYZConfig> = {
      name: 'Test Layer',
      type: 'xyz',
      config: {
        url: rawUrl,
        attribution: rawAttr,
      },
    };

    const result = await xyzTiles.create(mockMap, options, mockEventBus, mockTheme);
    const layer = result.init();
    const source = getTileSource(layer, XYZ);

    expect(replaceMock).toHaveBeenCalledWith(rawUrl);
    expect(replaceMock).toHaveBeenCalledWith(rawAttr);
    expect(source.getUrls()).toContain(interpolatedUrl);
    // attribution and url are normalized before use
    expect(source.getAttributions()).toBeDefined();
  });

  describe('noRepeat functionality', () => {
    it('should set wrapX to false when noRepeat is true', async () => {
      const options: MapLayerOptions<XYZConfig> = {
        name: 'Test Layer',
        type: 'xyz',
        config: {
          url: 'https://example.com/{z}/{x}/{y}.png',
          attribution: 'Test Attribution',
        },
        noRepeat: true,
      };

      const result = await xyzTiles.create(mockMap, options, mockEventBus, mockTheme);
      const layer = result.init();

      expect(layer).toBeInstanceOf(TileLayer);
      const source = getTileSource(layer, XYZ);
      expect(source).toBeInstanceOf(XYZ);
      expect(source.getWrapX()).toBe(false);
    });

    it('should set wrapX to true when noRepeat is false', async () => {
      const options: MapLayerOptions<XYZConfig> = {
        name: 'Test Layer',
        type: 'xyz',
        config: {
          url: 'https://example.com/{z}/{x}/{y}.png',
          attribution: 'Test Attribution',
        },
        noRepeat: false,
      };

      const result = await xyzTiles.create(mockMap, options, mockEventBus, mockTheme);
      const layer = result.init();

      const source = getTileSource(layer, XYZ);
      expect(source.getWrapX()).toBe(true);
    });

    it('should set wrapX to true when noRepeat is undefined', async () => {
      const options: MapLayerOptions<XYZConfig> = {
        name: 'Test Layer',
        type: 'xyz',
        config: {
          url: 'https://example.com/{z}/{x}/{y}.png',
          attribution: 'Test Attribution',
        },
      };

      const result = await xyzTiles.create(mockMap, options, mockEventBus, mockTheme);
      const layer = result.init();
      const source = getTileSource(layer, XYZ);
      expect(source.getWrapX()).toBe(true);
    });
  });

  describe('zoom configuration', () => {
    it('should apply minZoom to both Layer and Source', async () => {
      const options: MapLayerOptions<XYZConfig> = {
        name: 'Zoom Test Layer',
        type: 'xyz',
        config: {
          url: 'https://example.com',
          attribution: 'Test Attribution',
          minZoom: 4,
        },
      };

      const result = await xyzTiles.create(mockMap, options, mockEventBus, mockTheme);
      const layer = result.init();
      const source = getTileSource(layer, XYZ);

      expect(layer.getMinZoom()).toBe(4);
      expect(source.getTileGrid()?.getMinZoom()).toBe(4);
    });

    it('should apply maxZoom ONLY to Source (to enable digital zoom)', async () => {
      const options: MapLayerOptions<XYZConfig> = {
        name: 'Digital Zoom Layer',
        type: 'xyz',
        config: {
          url: 'https://example.com',
          attribution: 'Test Attribution',
          maxZoom: 18,
        },
      };

      const result = await xyzTiles.create(mockMap, options, mockEventBus, mockTheme);
      const layer = result.init();
      const source = getTileSource(layer, XYZ);

      expect(layer.getMaxZoom()).toBe(Infinity);
      expect(source.getTileGrid()?.getMaxZoom()).toBe(18);
    });

    it('should handle undefined zoom options correctly', async () => {
      const options: MapLayerOptions<XYZConfig> = {
        name: 'Default Zoom Layer',
        type: 'xyz',
        config: {
          url: 'https://example.com',
          attribution: 'Test Attribution',
        },
      };

      const result = await xyzTiles.create(mockMap, options, mockEventBus, mockTheme);
      const layer = result.init();
      const source = getTileSource(layer, XYZ);

      expect(layer.getMinZoom()).toBe(-Infinity);
      expect(layer.getMaxZoom()).toBe(Infinity);
      expect(source.getTileGrid()?.getMinZoom()).toBe(0);
    });
  });
});

describe('XYZ tile same-origin addresses', () => {
  let restore: () => void;
  let requests: RecordedRequest[];
  const map = {} as OpenLayersMap;
  const eventBus = {} as EventBus;
  const theme = {} as GrafanaTheme2;

  beforeEach(() => {
    window.history.pushState({}, '', '/d/uid/slug');
    replaceMock.mockReset();
    replaceMock.mockImplementation((text: string) => text);
    ({ requests, restore } = installRequestRecorder());
  });

  afterEach(() => {
    restore();
  });

  async function load(url: string) {
    const options: MapLayerOptions<XYZConfig> = {
      name: 'tiles',
      type: 'xyz',
      config: { url, attribution: '' },
    };
    const result = await xyzTiles.create(map, options, eventBus, theme);
    loadTile(getTileSource(result.init(), XYZ));
  }

  async function expectNoStateChangingGet(url: string) {
    requests.length = 0;
    try {
      await load(url);
    } catch {
      // Refusing the address before the tile loader runs is safe.
    }
    expect(requestsToPath(requests, '/logout')).toEqual([]);
    expect(requestsToPath(requests, '/profile/switch-org/1')).toEqual([]);
  }

  it('still requests an external tile', async () => {
    await load('https://example.com/{z}/{x}/{y}.png');
    expect(requests.some((request) => request.url.includes('https://example.com/'))).toBe(true);
  });

  it.each([
    ['absolute logout on this origin', () => `${window.location.origin}/logout`],
    ['parent-directory segments', () => '../../logout'],
    ['percent-encoded parent-directory segments', () => '%2e%2e/%2e%2e/logout'],
    ['the active-organization switch', () => `${window.location.origin}/profile/switch-org/1`],
    ['parent-directory segments to the active-organization switch', () => '../../profile/switch-org/1'],
  ])('does not GET %s from a saved tile address', async (_label, url) => {
    await expectNoStateChangingGet(url());
  });

  it('does not GET logout when a dashboard variable expands to this origin', async () => {
    replaceMock.mockImplementation((text: string) => (text === '$file' ? `${window.location.origin}/logout` : text));
    await expectNoStateChangingGet('$file');
    expect(replaceMock).toHaveBeenCalledWith('$file');
  });
});
