import type OpenLayersMap from 'ol/Map';
import TileLayer from 'ol/layer/Tile';
import XYZ from 'ol/source/XYZ';

import { type EventBus, type GrafanaTheme2, type MapLayerOptions } from '@grafana/data';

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

    // The layer editor stops at 30. A stored dashboard is not edited through that control,
    // so these bounds are the contract for values that arrive from saved panel JSON.
    const editorMinZoom = 0;
    const editorMaxZoom = 30;

    async function initZoom(config: XYZConfig) {
      const options: MapLayerOptions<XYZConfig> = {
        name: 'Saved zoom',
        type: 'xyz',
        config: {
          url: 'https://example.com/{z}/{x}/{y}.png',
          attribution: 'Test',
          ...config,
        },
      };
      const result = await xyzTiles.create(mockMap, options, mockEventBus, mockTheme);
      const layer = result.init();
      const source = getTileSource(layer, XYZ);
      const grid = source.getTileGrid();
      if (!grid) {
        throw new Error('expected an XYZ tile grid');
      }
      return { layer, grid };
    }

    it.each([
      [31, editorMaxZoom],
      [90, editorMaxZoom],
      [100_000, editorMaxZoom],
      [editorMaxZoom, editorMaxZoom],
      [18, 18],
      [editorMinZoom, editorMinZoom],
    ])('builds one tile-grid level per saved max zoom %s, capped at %s', async (saved, expected) => {
      const { layer, grid } = await initZoom({ url: '', attribution: '', maxZoom: saved });

      expect(layer.getMaxZoom()).toBe(Infinity);
      expect(grid.getMaxZoom()).toBe(expected);
      expect(grid.getResolutions().length).toBe(expected + 1);
      expect(Number.isFinite(grid.getResolution(0))).toBe(true);
      expect(Number.isFinite(grid.getResolution(expected))).toBe(true);
    });

    it('drops the fractional part of a saved max zoom so the grid length stays an integer inside the editor range', async () => {
      const { grid } = await initZoom({ url: '', attribution: '', maxZoom: 30.9 });

      expect(grid.getMaxZoom()).toBe(editorMaxZoom);
      expect(grid.getResolutions().length).toBe(editorMaxZoom + 1);
    });

    it('raises a negative saved max zoom to the editor minimum instead of rejecting the layer', async () => {
      const { grid } = await initZoom({ url: '', attribution: '', maxZoom: -4 });

      expect(grid.getMaxZoom()).toBe(editorMinZoom);
      expect(grid.getResolutions().length).toBe(1);
    });

    it.each([Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, Number.NaN])(
      'ignores non-finite saved max zoom %s',
      async (saved) => {
        const { grid } = await initZoom({ url: '', attribution: '', maxZoom: saved });

        expect(Number.isFinite(grid.getMaxZoom())).toBe(true);
        // OpenLayers' own default grid is 42. Anything past that was sized from the saved value.
        expect(grid.getMaxZoom()).toBeLessThanOrEqual(42);
        expect(grid.getResolutions().length).toBe(grid.getMaxZoom() + 1);
      }
    );

    it('does not size the tile grid from a numeric string saved as max zoom', async () => {
      const { grid } = await initZoom({
        url: '',
        attribution: '',
        maxZoom: '90' as unknown as number,
      });

      expect(Number.isFinite(grid.getMaxZoom())).toBe(true);
      expect(grid.getMaxZoom()).toBeLessThanOrEqual(42);
      expect(grid.getResolutions().length).toBe(grid.getMaxZoom() + 1);
    });

    it.each([
      [40, editorMaxZoom],
      [-8, editorMinZoom],
      [4, 4],
      [editorMinZoom, editorMinZoom],
      [editorMaxZoom, editorMaxZoom],
    ])('clamps saved min zoom %s to %s on the layer and the tile grid', async (saved, expected) => {
      const { layer, grid } = await initZoom({ url: '', attribution: '', minZoom: saved });

      expect(layer.getMinZoom()).toBe(expected);
      expect(grid.getMinZoom()).toBe(expected);
    });

    it.each([Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, Number.NaN])(
      'ignores non-finite saved min zoom %s',
      async (saved) => {
        const { layer, grid } = await initZoom({ url: '', attribution: '', minZoom: saved });
        const layerMin = layer.getMinZoom();
        const gridMin = grid.getMinZoom();

        expect(layerMin === -Infinity || (layerMin >= editorMinZoom && layerMin <= editorMaxZoom)).toBe(true);
        expect(gridMin).toBeGreaterThanOrEqual(editorMinZoom);
        expect(gridMin).toBeLessThanOrEqual(editorMaxZoom);
        expect(Number.isFinite(gridMin)).toBe(true);
      }
    );
  });
});
