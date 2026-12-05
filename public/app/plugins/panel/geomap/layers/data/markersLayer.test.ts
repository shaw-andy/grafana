import type OpenLayersMap from 'ol/Map';
import { Group as LayerGroup } from 'ol/layer';
import VectorImage from 'ol/layer/VectorImage';
import WebGLPointsLayer from 'ol/layer/WebGLPoints.js';
import { createElement } from 'react';
import { render, waitFor } from 'test/test-utils';

import {
  createTheme,
  EventBusSrv,
  FieldType,
  FrameGeometrySourceMode,
  getDefaultTimeRange,
  LoadingState,
  type MapLayerOptions,
  type PanelData,
  ThresholdsMode,
  toDataFrame,
} from '@grafana/data';
import { TextDimensionMode } from '@grafana/schema';

import { defaultStyleConfig } from '../../style/types';
import { ensureInstanceOf } from '../test-utils';

import { type MarkersConfig, defaultMarkersConfig, markersLayer } from './markersLayer';

jest.mock('app/features/geo/gazetteer/gazetteer', () => ({
  ...jest.requireActual('app/features/geo/gazetteer/gazetteer'),
  getGazetteer: jest.fn().mockResolvedValue(undefined),
}));

const pointData = (lats: number[], lons: number[]): PanelData => ({
  state: LoadingState.Done,
  timeRange: getDefaultTimeRange(),
  series: [
    toDataFrame({
      fields: [
        { name: 'time', type: FieldType.time, values: lats.map((_, i) => i) },
        { name: 'lat', type: FieldType.number, values: lats },
        { name: 'lon', type: FieldType.number, values: lons },
      ],
    }),
  ],
});

async function setup(config: Partial<MarkersConfig> = {}) {
  const options: MapLayerOptions<MarkersConfig> = {
    type: 'markers',
    name: 'Markers',
    location: { mode: FrameGeometrySourceMode.Coords, latitude: 'lat', longitude: 'lon' },
    config: { style: defaultStyleConfig, showLegend: false, ...config },
  };
  const handler = await markersLayer.create({} as OpenLayersMap, options, new EventBusSrv(), createTheme());
  return { handler, group: ensureInstanceOf(handler.init(), LayerGroup) };
}

const textStyle = {
  ...defaultStyleConfig,
  text: { mode: TextDimensionMode.Fixed, fixed: 'label' },
};

describe('markersLayer', () => {
  it('renders symbols through a single WebGL layer when the style has no text', async () => {
    const { group } = await setup();
    const layers = group.getLayers().getArray();
    expect(layers).toHaveLength(1);
    expect(layers[0]).toBeInstanceOf(WebGLPointsLayer);
  });

  it('adds a vector layer alongside the symbols when the style has text', async () => {
    const { group } = await setup({ style: textStyle });
    const layers = group.getLayers().getArray();
    expect(layers).toHaveLength(2);
    expect(layers[0]).toBeInstanceOf(WebGLPointsLayer);
    expect(layers[1]).toBeInstanceOf(VectorImage);
  });

  it('update() adds one feature per row and sets its size, opacity and color from the style', async () => {
    const { handler, group } = await setup({ style: { ...defaultStyleConfig, color: { fixed: '#204060' } } });
    handler.update!(pointData([46, 47], [6, 7]));

    const source = ensureInstanceOf(group.getLayers().item(0), WebGLPointsLayer).getSource()!;
    const features = source.getFeatures();
    expect(features).toHaveLength(2);
    // WebGLPointsLayer styles from feature properties rather than a style function
    expect(features[0].get('size')).toBe(10); // DEFAULT_SIZE (5) rendered at 2x
    expect(features[0].get('opacity')).toBeCloseTo(0.4);
    expect([features[0].get('red'), features[0].get('green'), features[0].get('blue')]).toEqual([32, 64, 96]);
  });

  it('update() skips markers that would render identically on top of each other', async () => {
    const { handler, group } = await setup();
    handler.update!(pointData([46, 46], [6, 6]));

    const source = ensureInstanceOf(group.getLayers().item(0), WebGLPointsLayer).getSource()!;
    const [first, duplicate] = source.getFeatures();
    expect(first.get('size')).toBe(10);
    expect(duplicate.get('size')).toBeUndefined();
  });

  it('update() clears the features when there is no data', async () => {
    const { handler, group } = await setup();
    handler.update!(pointData([46], [6]));
    handler.update!({ state: LoadingState.Done, timeRange: getDefaultTimeRange(), series: [] });

    const source = ensureInstanceOf(group.getLayers().item(0), WebGLPointsLayer).getSource()!;
    expect(source.getFeatures()).toHaveLength(0);
  });

  it('only builds a legend when one is configured', async () => {
    const { handler: withLegend } = await setup({ showLegend: true });
    const { handler: without } = await setup({ showLegend: false });
    expect(withLegend.legend).not.toBeNull();
    expect(without.legend).toBeNull();
  });

  it('does not paint a saved css url as the legend symbol once the layer has data', async () => {
    const options: MapLayerOptions<MarkersConfig> = {
      ...defaultMarkersConfig,
      name: 'Markers',
      location: { mode: FrameGeometrySourceMode.Coords, latitude: 'lat', longitude: 'lon' },
      config: {
        ...defaultMarkersConfig.config,
        style: { ...defaultStyleConfig, color: { fixed: 'url("/logout")' } },
      },
    };
    expect(defaultMarkersConfig.config.showLegend).toBe(true);
    const handler = await markersLayer.create({} as OpenLayersMap, options, new EventBusSrv(), createTheme());
    handler.update!(pointData([46], [6]));

    const { container } = render(createElement('div', null, handler.legend));
    await waitFor(() => expect(container.querySelector('svg')).not.toBeNull());
    const svg = container.querySelector('svg')!;
    const declared = `${svg.style.cssText} ${svg.getAttribute('style') ?? ''}`;
    expect(declared).not.toMatch(/url\s*\(/i);
  });

  it('does not paint a threshold css url as a legend swatch once the layer has data', async () => {
    const { handler } = await setup({
      showLegend: true,
      style: { ...defaultStyleConfig, color: { field: 'metric', fixed: 'dark-green' } },
    });
    const data: PanelData = {
      state: LoadingState.Done,
      timeRange: getDefaultTimeRange(),
      series: [
        toDataFrame({
          fields: [
            { name: 'time', type: FieldType.time, values: [0] },
            { name: 'lat', type: FieldType.number, values: [46] },
            { name: 'lon', type: FieldType.number, values: [6] },
            {
              name: 'metric',
              type: FieldType.number,
              values: [1],
              config: {
                thresholds: {
                  mode: ThresholdsMode.Absolute,
                  steps: [
                    { color: 'url("/logout")', value: -Infinity },
                    { color: '#112233', value: 1 },
                  ],
                },
              },
            },
          ],
        }),
      ],
    };
    handler.update!(data);

    const { container } = render(createElement('div', null, handler.legend));
    await waitFor(() => expect(container.querySelector('i')).not.toBeNull());
    const swatches = Array.from(container.querySelectorAll('i'));
    for (const swatch of swatches) {
      const declared = `${swatch.style.cssText} ${swatch.getAttribute('style') ?? ''}`;
      expect(declared).not.toMatch(/url\s*\(/i);
    }
    expect(
      swatches.some((swatch) => {
        const paint = `${swatch.style.cssText} ${swatch.getAttribute('style') ?? ''}`.replace(/\s/g, '').toLowerCase();
        return paint.includes('#112233') || paint.includes('rgb(17,34,51)');
      })
    ).toBe(true);
  });
});
