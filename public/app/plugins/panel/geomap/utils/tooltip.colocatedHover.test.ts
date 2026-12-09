// ol-mapbox-style and geotiff fail to parse under jest; stub them so the real
// layer registry (and everything it transitively imports) can still load.
jest.mock('ol-mapbox-style', () => ({}));
jest.mock('geotiff', () => ({}));
jest.mock('app/features/geo/gazetteer/gazetteer', () => ({
  ...jest.requireActual('app/features/geo/gazetteer/gazetteer'),
  getGazetteer: jest.fn().mockResolvedValue(undefined),
}));

import type { FeatureLike } from 'ol/Feature';
import type MapBrowserEvent from 'ol/MapBrowserEvent';
import { Group as LayerGroup } from 'ol/layer';
import WebGLPointsLayer from 'ol/layer/WebGLPoints.js';

import {
  EventBusSrv,
  FieldType,
  FrameGeometrySourceMode,
  getDefaultTimeRange,
  LoadingState,
  type MapLayerOptions,
  type PanelData,
  toDataFrame,
} from '@grafana/data';

import { type GeomapPanel } from '../GeomapPanel';
import { type GeomapHoverPayload } from '../event';
import { defaultMarkersConfig, type MarkersConfig } from '../layers/data/markersLayer';
import { type MapLayerState } from '../types';

import { getMapLayerState, initLayer } from './layers';
import { pointerClickListener, pointerMoveListener, setTooltipListeners } from './tooltip';

// One hover must not materialize every coincident marker. A tooltip can list a
// small overlap; it cannot walk a whole series into the result list.
const MAX_HOVER_FEATURES = 100;

// Rows sharing one coordinate. At 5000 the nested scan already does
// 5000*5001/2 identity comparisons; 20000 makes that scan block the caller.
const COLOCATED_ROWS = 20000;

// A linear membership test, or a scan of a capped result list, stays under this.
// The nested scan does about rows^2 / 2 identity comparisons.
const MAX_IDENTITY_COMPARISONS = COLOCATED_ROWS * 64;

// A bounded hover returns on this budget. The nested scan does not.
const MAX_HOVER_MS = 500;

const COLOCATED_LAT = 40.7;
const COLOCATED_LON = -74;
const FAR_LAT = -33.9;
const FAR_LON = 151.2;

function frameWithCoincidentMarkers(): PanelData {
  const lats = Array.from({ length: COLOCATED_ROWS }, () => COLOCATED_LAT);
  const lons = Array.from({ length: COLOCATED_ROWS }, () => COLOCATED_LON);
  lats.push(FAR_LAT);
  lons.push(FAR_LON);
  return {
    state: LoadingState.Done,
    timeRange: getDefaultTimeRange(),
    series: [
      toDataFrame({
        fields: [
          { name: 'time', type: FieldType.time, values: lats.map((_, i) => i) },
          { name: 'lat', type: FieldType.number, values: lats },
          { name: 'lon', type: FieldType.number, values: lons },
          { name: 'event', type: FieldType.number, values: lats.map((_, i) => i) },
        ],
      }),
    ],
  };
}

function countIdentityComparisons(run: () => void): number {
  const original = Array.prototype.some;
  let comparisons = 0;
  Array.prototype.some = function someCounting<T>(
    this: T[],
    predicate: (value: T, index: number, obj: T[]) => unknown,
    thisArg?: unknown
  ): boolean {
    return original.call(this, function (value: T, index: number, obj: T[]) {
      comparisons += 1;
      return predicate.call(thisArg, value, index, obj);
    });
  } as typeof Array.prototype.some;
  try {
    run();
    return comparisons;
  } finally {
    Array.prototype.some = original;
  }
}

function hoverEvent(): MapBrowserEvent<PointerEvent> {
  const mouseEvent = new MouseEvent('pointermove', { clientX: 40, clientY: 50 });
  Object.defineProperty(mouseEvent, 'pageX', { value: 40 });
  Object.defineProperty(mouseEvent, 'pageY', { value: 50 });
  return {
    originalEvent: mouseEvent,
    preventDefault: jest.fn(),
    stopPropagation: jest.fn(),
  } as unknown as MapBrowserEvent<PointerEvent>;
}

describe('geomap hover over coincident WebGL markers', () => {
  let panel: GeomapPanel;
  let webglLayer: WebGLPointsLayer;
  let hit: FeatureLike;
  let far: FeatureLike;

  beforeAll(async () => {
    const data = frameWithCoincidentMarkers();
    panel = {
      byName: new Map<string, MapLayerState>(),
      layers: [],
      props: {
        eventBus: new EventBusSrv(),
        data,
        options: { controls: { showAttribution: false } },
      },
      state: { measureMenuActive: false, ttipOpen: false },
      hoverPayload: {} as GeomapHoverPayload,
      setState: jest.fn(),
    } as unknown as GeomapPanel;

    const options: MapLayerOptions<MarkersConfig> = {
      ...defaultMarkersConfig,
      name: 'Markers',
      location: { mode: FrameGeometrySourceMode.Coords, latitude: 'lat', longitude: 'lon' },
      config: { ...defaultMarkersConfig.config, showLegend: false },
    };
    const state = await initLayer(panel, {} as never, options, false);
    const group = state.layer;
    if (!(group instanceof LayerGroup)) {
      throw new Error('markers layer did not create a layer group');
    }
    const layer = group
      .getLayers()
      .getArray()
      .find((candidate) => candidate instanceof WebGLPointsLayer);
    if (!(layer instanceof WebGLPointsLayer)) {
      throw new Error('markers layer did not create a WebGL points layer');
    }
    webglLayer = layer;
    const source = webglLayer.getSource();
    if (!source) {
      throw new Error('WebGL markers layer has no source');
    }
    const features = source.getFeatures();
    // Every row is kept. Identical style does not remove the extra points.
    expect(features).toHaveLength(COLOCATED_ROWS + 1);
    expect(getMapLayerState(webglLayer)?.options.tooltip).toBe(true);

    hit = features.find((feature) => feature.get('rowIndex') === 0)!;
    far = features.find((feature) => feature.get('rowIndex') === COLOCATED_ROWS)!;
    expect(hit).toBeDefined();
    expect(far).toBeDefined();
    const registered = webglLayer;
    panel.map = {
      getEventPixel: () => [40, 50],
      getCoordinateFromPixel: () => [0, 0],
      getView: () => ({ getResolution: () => 100 }),
      getViewport: () => ({ addEventListener: () => undefined }),
      on: jest.fn(),
      // ol@10.7.0 Map.forEachFeatureAtPixel delegates to the layer renderer.
      // WebGLPointsLayerRenderer.forEachFeatureAtCoordinate reads one hit-buffer
      // pixel and calls back once with that feature and this layer. The map is
      // not rendered here, so this supplies that single hit and then runs the
      // real hover handler, including its layer filter.
      forEachFeatureAtPixel: (
        _pixel: number[],
        callback: (feature: FeatureLike, layer: WebGLPointsLayer, geometry: unknown) => unknown,
        options?: { layerFilter?: (layer: WebGLPointsLayer) => boolean }
      ) => {
        const layerFilter = options?.layerFilter ?? (() => true);
        if (!layerFilter(registered)) {
          return undefined;
        }
        return callback(hit, registered, hit.getGeometry());
      },
    } as unknown as GeomapPanel['map'];
    panel.mapDiv = { style: { cursor: 'auto' } } as HTMLDivElement;
    panel.hoverEvent = { payload: panel.hoverPayload } as GeomapPanel['hoverEvent'];
  }, 120000);

  beforeEach(() => {
    panel.state = { measureMenuActive: false, ttipOpen: false, ttip: undefined };
    panel.hoverPayload = {} as GeomapHoverPayload;
    panel.hoverEvent = { payload: panel.hoverPayload } as GeomapPanel['hoverEvent'];
  });

  function collectedFeatures() {
    return panel.hoverPayload.layers?.[0]?.features ?? [];
  }

  function assertHoverIsBounded(comparisons: number, elapsedMs: number) {
    const features = collectedFeatures();
    expect(features.length).toBeGreaterThan(0);
    expect(features).toContain(hit);
    expect(features).not.toContain(far);
    expect(elapsedMs).toBeLessThan(MAX_HOVER_MS);
    expect(comparisons).toBeLessThan(MAX_IDENTITY_COMPARISONS);
    expect(features.length).toBeLessThanOrEqual(MAX_HOVER_FEATURES);
  }

  it('keeps a pointer move over coincident markers within a bounded scan', () => {
    const started = performance.now();
    const comparisons = countIdentityComparisons(() => {
      pointerMoveListener(hoverEvent(), panel);
    });
    assertHoverIsBounded(comparisons, performance.now() - started);
  });

  it('keeps a marker click on the same bounded scan', () => {
    const started = performance.now();
    const comparisons = countIdentityComparisons(() => {
      pointerClickListener(hoverEvent(), panel);
    });
    assertHoverIsBounded(comparisons, performance.now() - started);
  });

  it('runs the bounded scan from the debounced map pointermove listener', () => {
    const handlers = new Map<string, (evt: MapBrowserEvent<PointerEvent>) => void>();
    (panel.map as unknown as { on: (type: string, handler: (evt: MapBrowserEvent<PointerEvent>) => void) => void }).on =
      (type, handler) => {
        handlers.set(type, handler);
      };

    jest.useFakeTimers();
    try {
      setTooltipListeners(panel);
      const move = handlers.get('pointermove');
      expect(move).toBeDefined();

      const event = hoverEvent();
      move!(event);
      jest.advanceTimersByTime(199);
      expect(panel.hoverPayload.layers).toBeUndefined();

      const comparisons = countIdentityComparisons(() => {
        jest.advanceTimersByTime(1);
      });
      // Fake timers freeze performance.now, so this case gates on the comparison count.
      assertHoverIsBounded(comparisons, 0);
    } finally {
      jest.useRealTimers();
    }
  });
});
