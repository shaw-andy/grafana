import type Feature from 'ol/Feature';
import type OpenLayersMap from 'ol/Map';
import { LineString } from 'ol/geom';
import { Group as LayerGroup } from 'ol/layer';
import VectorImage from 'ol/layer/VectorImage';
import { Circle, Style } from 'ol/style';
import { shared as iconImageCache } from 'ol/style/IconImageCache';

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

import { defaultStyleConfig, type StyleConfig } from '../../style/types';
import { ensureInstanceOf } from '../test-utils';

import { routeLayer } from './routeLayer';

// Spec for the crosshair: a saved route line width may be used as the circle
// radius only when it is a finite pixel width in (0, 10]. Anything larger is
// capped at 10. Non-finite and negative widths are ignored and use the
// crosshair's existing missing-width radius of 9 ((falsy width || 6) + 3).
// OpenLayers sizes the circle canvas to ceil(2 * radius + strokeWidth) with a
// 1px stroke, so the capped radius of 13 paints a 27px canvas.
const MAX_ROUTE_CROSSHAIR_LINE_WIDTH = 10;
const CAPPED_CROSSHAIR_RADIUS = MAX_ROUTE_CROSSHAIR_LINE_WIDTH + 3;
const CAPPED_CROSSHAIR_CANVAS = 27;
const IGNORED_CROSSHAIR_RADIUS = 9;
const IGNORED_CROSSHAIR_CANVAS = 19;

jest.mock('app/features/geo/gazetteer/gazetteer', () => ({
  ...jest.requireActual('app/features/geo/gazetteer/gazetteer'),
  getGazetteer: jest.fn().mockResolvedValue(undefined),
}));

const t0 = 1700000000000;

const trackData = (lats: number[], lons: number[]): PanelData => ({
  state: LoadingState.Done,
  timeRange: getDefaultTimeRange(),
  series: [
    toDataFrame({
      fields: [
        { name: 'time', type: FieldType.time, values: lats.map((_, i) => t0 + i * 1000) },
        { name: 'lat', type: FieldType.number, values: lats },
        { name: 'lon', type: FieldType.number, values: lons },
      ],
    }),
  ],
});

describe('routeLayer', () => {
  async function setup(style: StyleConfig = defaultStyleConfig) {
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
        config: { style },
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

  describe('crosshair circle canvas', () => {
    async function hoverCrosshair(lineWidth: number) {
      const { eventBus, handler, crosshairFeature } = await setup({
        ...defaultStyleConfig,
        lineWidth,
      });
      handler.update!(trackData([46.0, 46.1, 46.2], [6.0, 6.1, 6.2]));
      eventBus.publish(new DataHoverEvent({ point: { time: t0 } }));
      const style = crosshairFeature.getStyle();
      if (!(style instanceof Style)) {
        throw new Error('hover did not apply a crosshair style');
      }
      const image = style.getImage();
      if (!(image instanceof Circle)) {
        throw new Error('crosshair image is not a circle');
      }
      return image;
    }

    // Records the canvas dimensions OpenLayers asks for in Circle.getImage.
    // The real size calculation still runs; only the DOM assignment is capped
    // so a failing (uncapped) case cannot allocate a canvas of tens of thousands of pixels.
    function paintCircle(circle: Circle): { width: number; height: number } {
      const widthDesc = Object.getOwnPropertyDescriptor(HTMLCanvasElement.prototype, 'width');
      const heightDesc = Object.getOwnPropertyDescriptor(HTMLCanvasElement.prototype, 'height');
      if (!widthDesc?.set || !widthDesc.get || !heightDesc?.set || !heightDesc.get) {
        throw new Error('HTMLCanvasElement size accessors are missing');
      }
      let requestedWidth = 0;
      let requestedHeight = 0;
      Object.defineProperty(HTMLCanvasElement.prototype, 'width', {
        configurable: true,
        enumerable: widthDesc.enumerable,
        get() {
          return widthDesc.get!.call(this);
        },
        set(value: number) {
          requestedWidth = value;
          widthDesc.set!.call(this, Number.isFinite(value) ? Math.min(Math.max(value, 1), 64) : 1);
        },
      });
      Object.defineProperty(HTMLCanvasElement.prototype, 'height', {
        configurable: true,
        enumerable: heightDesc.enumerable,
        get() {
          return heightDesc.get!.call(this);
        },
        set(value: number) {
          requestedHeight = value;
          heightDesc.set!.call(this, Number.isFinite(value) ? Math.min(Math.max(value, 1), 64) : 1);
        },
      });
      try {
        iconImageCache.clear();
        try {
          circle.getImage(1);
        } catch (err) {
          // Drawing may fail when the test DOM has no 2d context. The size
          // assignment in createCanvasContext2D has already run by then.
          if (requestedWidth === 0 || requestedHeight === 0) {
            throw err;
          }
        }
        return { width: requestedWidth, height: requestedHeight };
      } finally {
        Object.defineProperty(HTMLCanvasElement.prototype, 'width', widthDesc);
        Object.defineProperty(HTMLCanvasElement.prototype, 'height', heightDesc);
      }
    }

    it('paints a 2px route line as an 11px crosshair canvas', async () => {
      const circle = await hoverCrosshair(2);
      expect(circle.getRadius()).toBe(5);
      expect(circle.getSize()).toEqual([11, 11]);
      expect(paintCircle(circle)).toEqual({ width: 11, height: 11 });
    });

    it('paints the maximum 10px route line as a 27px crosshair canvas', async () => {
      const circle = await hoverCrosshair(10);
      expect(circle.getRadius()).toBe(CAPPED_CROSSHAIR_RADIUS);
      expect(circle.getSize()).toEqual([CAPPED_CROSSHAIR_CANVAS, CAPPED_CROSSHAIR_CANVAS]);
      expect(paintCircle(circle)).toEqual({ width: CAPPED_CROSSHAIR_CANVAS, height: CAPPED_CROSSHAIR_CANVAS });
    });

    it.each([11, 80, 40_000])(
      'caps a saved route line width of %s before the crosshair canvas is allocated',
      async (lineWidth) => {
        const circle = await hoverCrosshair(lineWidth);
        expect(paintCircle(circle)).toEqual({ width: CAPPED_CROSSHAIR_CANVAS, height: CAPPED_CROSSHAIR_CANVAS });
        expect(circle.getRadius()).toBe(CAPPED_CROSSHAIR_RADIUS);
        expect(circle.getSize()).toEqual([CAPPED_CROSSHAIR_CANVAS, CAPPED_CROSSHAIR_CANVAS]);
      }
    );

    it.each([0, Number.NaN])(
      'keeps a zero or NaN route line width on the 9px missing-width crosshair (%s)',
      async (lineWidth) => {
        const circle = await hoverCrosshair(lineWidth);
        expect(circle.getRadius()).toBe(IGNORED_CROSSHAIR_RADIUS);
        expect(circle.getSize()).toEqual([IGNORED_CROSSHAIR_CANVAS, IGNORED_CROSSHAIR_CANVAS]);
        expect(paintCircle(circle)).toEqual({ width: IGNORED_CROSSHAIR_CANVAS, height: IGNORED_CROSSHAIR_CANVAS });
      }
    );

    it.each([Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, -25])(
      'ignores a non-finite or negative route line width (%s)',
      async (lineWidth) => {
        const circle = await hoverCrosshair(lineWidth);
        expect(circle.getRadius()).toBe(IGNORED_CROSSHAIR_RADIUS);
        expect(circle.getSize()).toEqual([IGNORED_CROSSHAIR_CANVAS, IGNORED_CROSSHAIR_CANVAS]);
        expect(paintCircle(circle)).toEqual({ width: IGNORED_CROSSHAIR_CANVAS, height: IGNORED_CROSSHAIR_CANVAS });
      }
    );
  });
});
