import type Feature from 'ol/Feature';
import type OpenLayersMap from 'ol/Map';
import { LineString } from 'ol/geom';
import { Group as LayerGroup } from 'ol/layer';
import VectorImage from 'ol/layer/VectorImage';
import { Circle, type Style } from 'ol/style';

import {
  createTheme,
  DataHoverClearEvent,
  DataHoverEvent,
  EventBusSrv,
  FieldType,
  FrameGeometrySourceMode,
  getDefaultTimeRange,
  LoadingState,
  toDataFrame,
  type PanelData,
} from '@grafana/data';
import type { ScaleDimensionConfig } from '@grafana/schema';

import { defaultStyleConfig } from '../../style/types';
import { ensureInstanceOf } from '../test-utils';

import { routeLayer } from './routeLayer';

// Saved dashboards can store a marker size above the 100px maximum StyleEditor gives ScaleDimensionEditor.
const OVERSIZED_MARKER_SIZE = 4000;

jest.mock('app/features/geo/gazetteer/gazetteer', () => ({
  ...jest.requireActual('app/features/geo/gazetteer/gazetteer'),
  getGazetteer: jest.fn().mockResolvedValue(undefined),
}));

const t0 = 1700000000000;

const trackData = (lats: number[], lons: number[], weights?: number[]): PanelData => ({
  state: LoadingState.Done,
  timeRange: getDefaultTimeRange(),
  series: [
    toDataFrame({
      fields: [
        { name: 'time', type: FieldType.time, values: lats.map((_, i) => t0 + i * 1000) },
        { name: 'lat', type: FieldType.number, values: lats },
        { name: 'lon', type: FieldType.number, values: lons },
        ...(weights ? [{ name: 'weight', type: FieldType.number, values: weights }] : []),
      ],
    }),
  ],
});

/**
 * Two geometry points with the same coordinates make every route segment narrower than the
 * visibility tolerance, so the layer paints one circle instead of a line.
 */
async function paintCollapsedRoute(size: ScaleDimensionConfig, arrow: 1 | -1, weights?: number[]) {
  const eventBus = new EventBusSrv();
  const map = {
    getView: () => ({ calculateExtent: () => [0, 0, 100, 100] }),
    getSize: () => [100, 100],
    getPixelFromCoordinate: (coordinate: number[]) => [coordinate[0], coordinate[1]],
  } as unknown as OpenLayersMap;
  const handler = await routeLayer.create(
    map,
    {
      type: 'route',
      name: 'Route',
      location: { mode: FrameGeometrySourceMode.Coords, latitude: 'lat', longitude: 'lon' },
      config: {
        style: {
          ...defaultStyleConfig,
          size,
        },
        arrow,
      },
    },
    eventBus,
    createTheme()
  );
  const group = ensureInstanceOf(handler.init(), LayerGroup);
  const route = ensureInstanceOf<VectorImage>(group.getLayers().item(0), VectorImage);
  handler.update!(trackData([46, 46], [6, 6], weights));

  const feature = route.getSource()!.getFeatures()[0];
  const styleFn = route.getStyleFunction();
  if (!styleFn) {
    throw new Error('route layer did not install a style function');
  }
  const styled = styleFn(feature, 1);
  const styles: Style[] = Array.isArray(styled) ? styled : styled ? [styled] : [];
  const circleStyle = styles.find((style) => style.getImage() instanceof Circle);
  if (!circleStyle) {
    throw new Error('collapsed route did not paint a circle');
  }
  const image = circleStyle.getImage() as Circle;
  // Pixel ratio 1 matches ol/render/canvas/ImageBuilder.setImageStyle, which calls getImage(pixelRatio)
  // and allocates the canvas RegularShape.createRenderOptions sized from the radius.
  const canvas = image.getImage(1);
  return { radius: image.getRadius(), width: canvas.width, height: canvas.height };
}

function expectMarkerWithinEditorCap(painted: { radius: number; width: number; height: number }) {
  // OpenLayers sizes the circle canvas to twice the radius, so the editor maximum of 100
  // is also the largest canvas this marker may allocate at pixel ratio 1.
  expect(Number.isFinite(painted.width)).toBe(true);
  expect(Number.isFinite(painted.height)).toBe(true);
  expect(painted.width).toBeLessThanOrEqual(100);
  expect(painted.height).toBeLessThanOrEqual(100);
  expect(Number.isFinite(painted.radius)).toBe(true);
  expect(painted.radius).toBeLessThanOrEqual(50);
}

describe('routeLayer', () => {
  async function setup() {
    const eventBus = new EventBusSrv();
    // The map is only used to size the crosshair lines to the visible extent.
    const map = {
      getView: () => ({ calculateExtent: () => [0, 0, 100, 100] }),
      getSize: () => [100, 100],
    } as unknown as OpenLayersMap;
    const handler = await routeLayer.create(
      map,
      {
        type: 'route',
        name: 'Route',
        location: { mode: FrameGeometrySourceMode.Coords, latitude: 'lat', longitude: 'lon' },
        config: { style: defaultStyleConfig },
      },
      eventBus,
      createTheme()
    );
    const group = ensureInstanceOf(handler.init(), LayerGroup);
    const [route, crosshair, lines] = group
      .getLayers()
      .getArray()
      .map((sublayer) => ensureInstanceOf<VectorImage>(sublayer, VectorImage));
    return {
      eventBus,
      handler,
      routeSource: route.getSource()!,
      crosshairFeature: crosshair.getSource()!.getFeatures()[0],
      lineFeatures: lines.getSource()!.getFeatures(),
    };
  }

  it('renders the track as a single line feature', async () => {
    const { handler, routeSource } = await setup();
    handler.update!(trackData([46.0, 46.1, 46.2], [6.0, 6.1, 6.2]));
    expect(routeSource.getFeatures()).toHaveLength(1);
    expect(routeSource.getFeatures()[0].getGeometry()).toBeInstanceOf(LineString);
  });

  it('clears the crosshair geometry on DataHoverClearEvent', async () => {
    const { eventBus, handler, crosshairFeature, lineFeatures } = await setup();
    handler.update!(trackData([46.0, 46.1, 46.2], [6.0, 6.1, 6.2]));

    eventBus.publish(new DataHoverEvent({ point: { time: t0 } }));
    expect(crosshairFeature.getGeometry()).toBeDefined();
    lineFeatures.forEach((f: Feature) => expect(f.getGeometry()).toBeDefined());

    eventBus.publish(new DataHoverClearEvent());

    // Stale geometry would pollute the "fit to data" extent (getLayersExtent).
    expect(crosshairFeature.getGeometry()).toBeUndefined();
    lineFeatures.forEach((f: Feature) => expect(f.getGeometry()).toBeUndefined());
  });

  it('clears the crosshair geometry on a subsequent update', async () => {
    const { eventBus, handler, crosshairFeature, lineFeatures } = await setup();
    handler.update!(trackData([46.0, 46.1, 46.2], [6.0, 6.1, 6.2]));

    eventBus.publish(new DataHoverEvent({ point: { time: t0 } }));
    expect(crosshairFeature.getGeometry()).toBeDefined();

    handler.update!(trackData([47.0, 47.1], [7.0, 7.1]));

    expect(crosshairFeature.getGeometry()).toBeUndefined();
    lineFeatures.forEach((f: Feature) => expect(f.getGeometry()).toBeUndefined());
  });

  it('clears the crosshair geometry on an update with no series', async () => {
    const { eventBus, handler, crosshairFeature, lineFeatures } = await setup();
    handler.update!(trackData([46.0, 46.1, 46.2], [6.0, 6.1, 6.2]));

    eventBus.publish(new DataHoverEvent({ point: { time: t0 } }));
    expect(crosshairFeature.getGeometry()).toBeDefined();

    handler.update!({ state: LoadingState.Done, timeRange: getDefaultTimeRange(), series: [] });

    expect(crosshairFeature.getGeometry()).toBeUndefined();
    lineFeatures.forEach((f: Feature) => expect(f.getGeometry()).toBeUndefined());
  });
});

describe('routeLayer collapsed marker size', () => {
  const oversizedFixed: ScaleDimensionConfig = {
    ...defaultStyleConfig.size,
    fixed: OVERSIZED_MARKER_SIZE,
  };

  it.each([1, -1] as const)(
    'keeps the collapsed circle within the style editor cap when the arrow is %s and the saved size is above it',
    async (arrow) => {
      const painted = await paintCollapsedRoute(oversizedFixed, arrow);
      expectMarkerWithinEditorCap(painted);
    }
  );

  it.each([Number.POSITIVE_INFINITY, Number.NaN])(
    'ignores a non-finite saved size (%s) when painting the collapsed circle',
    async (fixed) => {
      const painted = await paintCollapsedRoute({ ...defaultStyleConfig.size, fixed }, 1);
      expectMarkerWithinEditorCap(painted);
    }
  );

  it('caps a collapsed circle sized from a field whose saved scale maximum exceeds the editor cap', async () => {
    // First sample is the top of the field range, so the scale dimension resolves to config.max.
    const painted = await paintCollapsedRoute(
      { fixed: 1, min: 0, max: OVERSIZED_MARKER_SIZE, field: 'weight' },
      1,
      [100, 0]
    );
    expectMarkerWithinEditorCap(painted);
  });

  it('caps a collapsed circle when a missing size field falls back to an oversized fixed value', async () => {
    const painted = await paintCollapsedRoute({ fixed: OVERSIZED_MARKER_SIZE, min: 1, max: 15, field: 'missing' }, 1);
    expectMarkerWithinEditorCap(painted);
  });
});
