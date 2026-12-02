import Feature, { type FeatureLike } from 'ol/Feature';
import { LineString, Point } from 'ol/geom';
import type OpenLayersMap from 'ol/Map';
import { Group as LayerGroup } from 'ol/layer';
import VectorImage from 'ol/layer/VectorImage';
import WebGLPointsLayer from 'ol/layer/WebGLPoints.js';
import { Icon, RegularShape, Style } from 'ol/style';
import type { StyleLike } from 'ol/style/Style';

import {
  createTheme,
  EventBusSrv,
  FieldType,
  FrameGeometrySourceMode,
  getDefaultTimeRange,
  LoadingState,
  type DataFrame,
  type MapLayerOptions,
  type PanelData,
  toDataFrame,
} from '@grafana/data';
import { ComparisonOperation, ResourceDimensionMode } from '@grafana/schema';

import { type GeoJSONMapperConfig, geojsonLayer } from '../layers/data/geojsonLayer';
import { dynamicGeoJSONLayer, type DynamicGeoJSONMapperConfig } from '../layers/data/geojsonDynamic';
import { type MarkersConfig, markersLayer } from '../layers/data/markersLayer';
import { type NetworkConfig, networkLayer } from '../layers/data/networkLayer';
import { routeLayer } from '../layers/data/routeLayer';
import { ensureInstanceOf } from '../layers/test-utils';

import { defaultStyleConfig, type StyleConfig } from './types';
import { getStyleConfigState } from './utils';

jest.mock('app/features/geo/gazetteer/gazetteer', () => ({
  ...jest.requireActual('app/features/geo/gazetteer/gazetteer'),
  getGazetteer: jest.fn().mockResolvedValue(undefined),
}));

// StyleEditor's size slider stops at 100. OpenLayers 10.7 sizes a Circle or RegularShape
// bitmap to ceil(2 * radius + strokeWidth) when the stroke uses the default round line join,
// then multiplies by the map pixel ratio inside getImage. Both inputs have to stay within
// that slider max or one marker allocates a bitmap whose side grows without a limit.
const EDITOR_MAX = 100;
const MAX_BITMAP_SIDE = 300;
const OVERSIZED = 8000;

const circleSymbol = {
  mode: ResourceDimensionMode.Fixed,
  fixed: 'img/icons/marker/circle.svg',
};

const markerShapes = [
  'img/icons/marker/circle.svg',
  'img/icons/marker/square.svg',
  'img/icons/marker/triangle.svg',
  'img/icons/marker/star.svg',
  'img/icons/marker/cross.svg',
  'img/icons/marker/x-mark.svg',
];

function panelData(series: DataFrame[]): PanelData {
  return { state: LoadingState.Done, timeRange: getDefaultTimeRange(), series };
}

function stylesFor(styleLike: StyleLike | null | undefined, feature: FeatureLike): Style[] {
  const resolved = typeof styleLike === 'function' ? styleLike(feature, 1) : styleLike;
  if (!resolved || typeof resolved === 'function') {
    return [];
  }
  return Array.isArray(resolved) ? resolved : [resolved];
}

function assertMarkerImagesBounded(styles: Style[]) {
  const images = styles.map((style) => style.getImage()).filter((image) => image != null);
  expect(images.length).toBeGreaterThan(0);

  for (const image of images) {
    if (image instanceof Icon) {
      const scale = image.getScale() ?? 1;
      const uniform = Array.isArray(scale) ? Math.max(scale[0], scale[1]) : scale;
      // (DEFAULT_SIZE + editor max) / 100 === 1.05
      expect(uniform).toBeLessThanOrEqual(1.05);
      continue;
    }

    expect(image).toBeInstanceOf(RegularShape);
    const shape = image as RegularShape;
    expect(shape.getRadius()).toBeLessThanOrEqual(EDITOR_MAX);
    const strokeWidth = shape.getStroke()?.getWidth();
    if (strokeWidth != null) {
      expect(strokeWidth).toBeLessThanOrEqual(EDITOR_MAX);
    }
    const [width, height] = shape.getSize();
    expect(width).toBeLessThanOrEqual(MAX_BITMAP_SIDE);
    expect(height).toBeLessThanOrEqual(MAX_BITMAP_SIDE);
  }
}

async function markerFromSavedStyle(style: StyleConfig): Promise<Style | Style[]> {
  const state = await getStyleConfigState(style);
  return state.maker(state.base);
}

async function networkPointStyle(style: StyleConfig, metric?: number[]): Promise<Style[]> {
  const nodeFields = [
    { name: 'id', type: FieldType.string, values: ['a', 'b'] },
    { name: 'lat', type: FieldType.number, values: [46, 47] },
    { name: 'lon', type: FieldType.number, values: [6, 7] },
  ];
  if (metric) {
    nodeFields.push({ name: 'metric', type: FieldType.number, values: metric });
  }
  const options: MapLayerOptions<NetworkConfig> = {
    type: 'network',
    name: 'Network',
    location: { mode: FrameGeometrySourceMode.Coords, latitude: 'lat', longitude: 'lon' },
    config: {
      style,
      edgeStyle: defaultStyleConfig,
      arrow: 0,
      showLegend: false,
    },
  };
  const handler = await networkLayer.create({} as OpenLayersMap, options, new EventBusSrv(), createTheme());
  const layer = ensureInstanceOf<VectorImage>(handler.init(), VectorImage);
  handler.update!(
    panelData([
      toDataFrame({ name: 'nodes', fields: nodeFields }),
      toDataFrame({
        name: 'edges',
        fields: [
          { name: 'id', type: FieldType.string, values: ['e1'] },
          { name: 'source', type: FieldType.string, values: ['a'] },
          { name: 'target', type: FieldType.string, values: ['b'] },
        ],
      }),
    ])
  );
  const point = layer
    .getSource()!
    .getFeatures()
    .find((feature) => feature.getGeometry() instanceof Point && feature.get('rowIndex') === 0);
  expect(point).toBeDefined();
  return stylesFor(layer.getStyle(), point!);
}

async function geojsonStyles(config: Partial<GeoJSONMapperConfig>, feature: Feature): Promise<Style[]> {
  window.__grafana_public_path__ = 'public/';
  const options: MapLayerOptions<GeoJSONMapperConfig> = {
    type: 'geojson',
    name: 'GeoJSON',
    config: { rules: [], style: defaultStyleConfig, ...config },
  };
  const handler = await geojsonLayer.create({} as OpenLayersMap, options, new EventBusSrv(), createTheme());
  const layer = ensureInstanceOf<VectorImage>(handler.init(), VectorImage);
  return stylesFor(layer.getStyle(), feature);
}

describe('geomap marker bitmap bounds', () => {
  const originalFetch = global.fetch;

  afterEach(() => {
    global.fetch = originalFetch;
  });

  describe('sizes the style editor already allows', () => {
    it('keeps a circle inside the slider range at its saved radius and stroke', async () => {
      const styles = stylesFor(
        await markerFromSavedStyle({
          ...defaultStyleConfig,
          lineWidth: 4,
          size: { fixed: 80, min: 1, max: 15 },
          symbol: circleSymbol,
        }),
        new Feature(new Point([0, 0]))
      );
      const shape = ensureInstanceOf(styles[0].getImage(), RegularShape);
      expect(shape.getRadius()).toBe(80);
      expect(shape.getStroke()?.getWidth()).toBe(4);
      expect(shape.getSize()).toEqual([164, 164]);
    });

    it('still draws a marker at the style editor maximum of 100', async () => {
      const styles = stylesFor(
        await markerFromSavedStyle({
          ...defaultStyleConfig,
          size: { fixed: 100, min: 1, max: 15 },
          symbol: circleSymbol,
        }),
        new Feature(new Point([0, 0]))
      );
      const shape = ensureInstanceOf(styles[0].getImage(), RegularShape);
      expect(shape.getRadius()).toBe(100);
      expect(shape.getStroke()?.getWidth()).toBe(1);
      expect(shape.getSize()).toEqual([201, 201]);
    });
  });

  describe('saved style values above the style editor maximum', () => {
    it.each(markerShapes)('bounds the %s marker built from size.fixed', async (symbol) => {
      assertMarkerImagesBounded(
        stylesFor(
          await markerFromSavedStyle({
            ...defaultStyleConfig,
            size: { fixed: OVERSIZED, min: 1, max: 15 },
            symbol: { mode: ResourceDimensionMode.Fixed, fixed: symbol },
          }),
          new Feature(new Point([0, 0]))
        )
      );
    });

    it('bounds the circle used when a saved style omits the symbol', async () => {
      assertMarkerImagesBounded(
        stylesFor(
          await markerFromSavedStyle({
            ...defaultStyleConfig,
            symbol: undefined,
            size: { fixed: OVERSIZED, min: 1, max: 15 },
          }),
          new Feature(new Point([0, 0]))
        )
      );
    });

    it('bounds the fallback cross drawn for an unknown symbol', async () => {
      assertMarkerImagesBounded(
        stylesFor(
          await markerFromSavedStyle({
            ...defaultStyleConfig,
            symbol: { mode: ResourceDimensionMode.Fixed, fixed: 'not-a-marker' },
            size: { fixed: OVERSIZED, min: 1, max: 15 },
          }),
          new Feature(new Point([0, 0]))
        )
      );
    });

    it('bounds a custom svg icon and its hit-detection shape', async () => {
      global.fetch = jest.fn(() =>
        Promise.resolve({
          text: () => Promise.resolve('<svg width="100" height="100" viewBox="0 0 100 100"></svg>'),
          ok: true,
          status: 200,
          headers: new Headers(),
        } as Response)
      );
      assertMarkerImagesBounded(
        stylesFor(
          await markerFromSavedStyle({
            ...defaultStyleConfig,
            symbol: { mode: ResourceDimensionMode.Fixed, fixed: 'icons/custom-marker.svg' },
            size: { fixed: OVERSIZED, min: 1, max: 15 },
          }),
          new Feature(new Point([0, 0]))
        )
      );
    });

    it('bounds the stroke width stored on the layer style', async () => {
      assertMarkerImagesBounded(
        stylesFor(
          await markerFromSavedStyle({
            ...defaultStyleConfig,
            lineWidth: OVERSIZED,
            size: { fixed: 10, min: 1, max: 15 },
            symbol: circleSymbol,
          }),
          new Feature(new Point([0, 0]))
        )
      );
    });

    it('allocates the icon canvas from the bounded radius when the map renders it', async () => {
      const styles = stylesFor(
        await markerFromSavedStyle({
          ...defaultStyleConfig,
          size: { fixed: 180, min: 1, max: 15 },
          symbol: circleSymbol,
        }),
        new Feature(new Point([0, 0]))
      );
      const shape = ensureInstanceOf(styles[0].getImage(), RegularShape);
      const canvas = shape.getImage(1);
      const retina = shape.getImage(2);
      expect(canvas.width).toBe(shape.getSize()[0]);
      expect(canvas.height).toBe(shape.getSize()[1]);
      expect(canvas.width).toBeLessThanOrEqual(MAX_BITMAP_SIDE);
      expect(retina.width).toBe(shape.getSize()[0] * 2);
      expect(retina.width).toBeLessThanOrEqual(MAX_BITMAP_SIDE * 2);
    });
  });

  describe('network layer', () => {
    it('bounds a node marker whose saved size.fixed is above the slider maximum', async () => {
      assertMarkerImagesBounded(
        await networkPointStyle({
          ...defaultStyleConfig,
          size: { fixed: OVERSIZED, min: 1, max: 15 },
          symbol: { mode: ResourceDimensionMode.Fixed, fixed: 'img/icons/marker/square.svg' },
        })
      );
    });

    it('bounds a node marker scaled from a field whose saved size.max is above the slider maximum', async () => {
      assertMarkerImagesBounded(
        await networkPointStyle(
          {
            ...defaultStyleConfig,
            size: { field: 'metric', fixed: 5, min: 1, max: OVERSIZED },
            symbol: circleSymbol,
          },
          [OVERSIZED, 0]
        )
      );
    });
  });

  describe('geojson layers', () => {
    it('bounds a point marker whose saved size.fixed is above the slider maximum', async () => {
      assertMarkerImagesBounded(
        await geojsonStyles(
          {
            style: {
              ...defaultStyleConfig,
              size: { fixed: OVERSIZED, min: 1, max: 15 },
              symbol: circleSymbol,
            },
          },
          new Feature(new Point([0, 0]))
        )
      );
    });

    it('bounds a point marker selected by a style rule with an oversized size.fixed', async () => {
      const feature = new Feature(new Point([0, 0]));
      feature.set('kind', 'node');
      assertMarkerImagesBounded(
        await geojsonStyles(
          {
            style: defaultStyleConfig,
            rules: [
              {
                style: {
                  ...defaultStyleConfig,
                  size: { fixed: OVERSIZED, min: 1, max: 15 },
                  symbol: circleSymbol,
                },
                check: { property: 'kind', operation: ComparisonOperation.EQ, value: 'node' },
              },
            ],
          },
          feature
        )
      );
    });

    it('bounds a point whose GeoJSON marker-size is above the slider maximum', async () => {
      const feature = new Feature({ geometry: new Point([0, 0]), 'marker-size': OVERSIZED });
      assertMarkerImagesBounded(await geojsonStyles({ style: defaultStyleConfig }, feature));
    });

    it('bounds a line whose GeoJSON stroke-width is above the slider maximum', async () => {
      const feature = new Feature({
        geometry: new LineString([
          [0, 0],
          [1, 1],
        ]),
        'stroke-width': OVERSIZED,
      });
      assertMarkerImagesBounded(
        await geojsonStyles(
          {
            style: {
              ...defaultStyleConfig,
              symbol: circleSymbol,
            },
          },
          feature
        )
      );
    });

    it('bounds a dynamic geojson point whose saved size.fixed is above the slider maximum', async () => {
      const options: MapLayerOptions<DynamicGeoJSONMapperConfig> = {
        type: 'dynamic-geojson',
        name: 'Dynamic GeoJSON',
        config: {
          src: 'public/maps/countries.geojson',
          rules: [],
          dataStyle: {},
          style: {
            ...defaultStyleConfig,
            size: { fixed: OVERSIZED, min: 1, max: 15 },
            symbol: circleSymbol,
          },
        },
      };
      const handler = await dynamicGeoJSONLayer.create({} as OpenLayersMap, options, new EventBusSrv(), createTheme());
      const layer = ensureInstanceOf<VectorImage>(handler.init(), VectorImage);
      assertMarkerImagesBounded(stylesFor(layer.getStyle(), new Feature(new Point([0, 0]))));
    });
  });

  describe('markers layer line strings', () => {
    async function lineStyles(style: StyleConfig, metric: number[]) {
      const options: MapLayerOptions<MarkersConfig> = {
        type: 'markers',
        name: 'Markers',
        location: { mode: FrameGeometrySourceMode.Auto },
        config: { style, showLegend: false },
      };
      const handler = await markersLayer.create({} as OpenLayersMap, options, new EventBusSrv(), createTheme());
      const group = ensureInstanceOf(handler.init(), LayerGroup);
      handler.update!(
        panelData([
          toDataFrame({
            fields: [
              {
                name: 'geo',
                type: FieldType.geo,
                values: metric.map(
                  () =>
                    new LineString([
                      [0, 0],
                      [1, 1],
                    ])
                ),
              },
              { name: 'metric', type: FieldType.number, values: metric },
            ],
          }),
        ])
      );
      const webgl = group
        .getLayers()
        .getArray()
        .find((layer) => layer instanceof WebGLPointsLayer);
      const features = ensureInstanceOf(webgl, WebGLPointsLayer).getSource()!.getFeatures();
      return features;
    }

    it('bounds a line marker whose saved size.fixed is above the slider maximum', async () => {
      const features = await lineStyles(
        {
          ...defaultStyleConfig,
          size: { fixed: OVERSIZED, min: 1, max: 15 },
          symbol: circleSymbol,
        },
        [1]
      );
      const line = features.find((feature) => feature.getGeometry() instanceof LineString);
      expect(line).toBeDefined();
      assertMarkerImagesBounded(stylesFor(line!.getStyle(), line!));
    });

    it('bounds a line marker scaled from a field whose saved size.max is above the slider maximum', async () => {
      const features = await lineStyles(
        {
          ...defaultStyleConfig,
          size: { field: 'metric', fixed: 5, min: 1, max: OVERSIZED },
          symbol: circleSymbol,
        },
        [0, OVERSIZED]
      );
      const largest = features.find((feature) => feature.get('rowIndex') === 1);
      expect(largest).toBeDefined();
      assertMarkerImagesBounded(stylesFor(largest!.getStyle(), largest!));
    });
  });

  describe('route layer', () => {
    async function createRoute(style: StyleConfig) {
      const map = {
        getPixelFromCoordinate: () => [0, 0],
        getView: () => ({ calculateExtent: () => [0, 0, 100, 100] }),
        getSize: () => [100, 100],
      } as unknown as OpenLayersMap;
      const handler = await routeLayer.create(
        map,
        {
          type: 'route',
          name: 'Route',
          location: { mode: FrameGeometrySourceMode.Coords, latitude: 'lat', longitude: 'lon' },
          config: { style },
        },
        new EventBusSrv(),
        createTheme()
      );
      const group = ensureInstanceOf(handler.init(), LayerGroup);
      const [route, crosshair] = group.getLayers().getArray();
      return {
        handler,
        route: ensureInstanceOf<VectorImage>(route, VectorImage),
        crosshair: ensureInstanceOf<VectorImage>(crosshair, VectorImage),
      };
    }

    it('bounds the crosshair circle built from an oversized line width', async () => {
      const { crosshair } = await createRoute({
        ...defaultStyleConfig,
        lineWidth: OVERSIZED,
      });
      assertMarkerImagesBounded(stylesFor(crosshair.getStyle(), new Feature(new Point([0, 0]))));
    });

    it('bounds the circle drawn when a field-scaled route collapses to one point', async () => {
      const { handler, route } = await createRoute({
        ...defaultStyleConfig,
        size: { field: 'metric', fixed: 5, min: 1, max: OVERSIZED },
      });
      handler.update!(
        panelData([
          toDataFrame({
            fields: [
              { name: 'time', type: FieldType.time, values: [1_700_000_000_000, 1_700_000_001_000] },
              { name: 'lat', type: FieldType.number, values: [46, 47] },
              { name: 'lon', type: FieldType.number, values: [6, 7] },
              { name: 'metric', type: FieldType.number, values: [OVERSIZED, 0] },
            ],
          }),
        ])
      );
      const feature = route.getSource()!.getFeatures()[0];
      expect(feature).toBeDefined();
      assertMarkerImagesBounded(stylesFor(route.getStyle(), feature));
    });
  });
});
