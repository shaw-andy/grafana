import {
  applyFieldOverrides,
  createDataFrame,
  createTheme,
  FieldConfigOptionsRegistry,
  FieldMatcherID,
  FieldType,
  MappingType,
  SpecialValueMatch,
  ThresholdsMode,
  identityOverrideProcessor,
  valueMappingsOverrideProcessor,
  thresholdsOverrideProcessor,
  type FieldConfigPropertyItem,
  type FieldConfigSource,
  type ValueMapping,
} from '@grafana/data';
import { FieldColorModeId } from '@grafana/schema';

import { SeriesMapping, type XYSeriesConfig } from './panelcfg.gen';
import { fieldValueColors, prepConfig } from './scatter';
import { prepSeries } from './utils';

jest.mock('@grafana/ui', () => ({
  ...jest.requireActual('@grafana/ui'),
  UPlotConfigBuilder: jest.fn().mockImplementation(() => ({
    addScale: jest.fn(),
    addAxis: jest.fn(),
    addSeries: jest.fn(),
    setCursor: jest.fn(),
    addHook: jest.fn(),
    setMode: jest.fn(),
  })),
}));

jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  config: {
    ...jest.requireActual('@grafana/runtime').config,
    theme2: createTheme(),
  },
}));

const theme = createTheme();

// MySQL stores dashboard JSON in a MEDIUMTEXT column. A payload that fits there
// can be saved and is returned to every viewer.
const DASHBOARD_JSON_BYTE_LIMIT = 16 * 1024 * 1024 - 1;

// A viewer's main thread is blocked for the whole prepare step. This budget is
// the gap between a direct match (or a capped list) and compiling one comparison
// per saved key. It is not a product limit.
const PREPARE_BUDGET_MS = 1000;

const POINT_COUNT = 4000;
const LARGE_ENTRY_COUNT = 50000;

const registry = new FieldConfigOptionsRegistry();
registry.setInit(() => [mappingProperty(), thresholdProperty(), colorProperty()]);

function mappingProperty(): FieldConfigPropertyItem {
  return {
    id: 'mappings',
    path: 'mappings',
    name: 'Value mappings',
    process: valueMappingsOverrideProcessor,
    shouldApply: (field) => field.type !== FieldType.time,
    editor: () => null,
    override: () => null,
    settings: {},
  };
}

function colorProperty(): FieldConfigPropertyItem {
  return {
    id: 'color',
    path: 'color',
    name: 'Color',
    process: identityOverrideProcessor,
    shouldApply: () => true,
    editor: () => null,
    override: () => null,
    settings: {},
  };
}

function thresholdProperty(): FieldConfigPropertyItem {
  return {
    id: 'thresholds',
    path: 'thresholds',
    name: 'Thresholds',
    process: thresholdsOverrideProcessor,
    shouldApply: () => true,
    editor: () => null,
    override: () => null,
    settings: {},
  };
}

function colorByField(): XYSeriesConfig[] {
  return [
    {
      frame: { matcher: { id: 'byIndex', options: 0 } },
      x: { matcher: { id: FieldMatcherID.byName, options: 'Lat' } },
      y: { matcher: { id: FieldMatcherID.byName, options: 'Lng' } },
      color: { matcher: { id: FieldMatcherID.byName, options: 'Price' } },
    },
  ];
}

function frame() {
  const values = Array.from({ length: POINT_COUNT }, () => -1);
  return createDataFrame({
    fields: [
      { name: 'Lat', type: FieldType.number, values: values.slice(), config: pointConfig() },
      { name: 'Lng', type: FieldType.number, values: values.slice(), config: pointConfig() },
      { name: 'Price', type: FieldType.number, values: values.slice(), config: pointConfig() },
    ],
  });
}

function pointConfig() {
  return { custom: { pointSize: { fixed: 5, min: 1, max: 10 } } };
}

function fieldConfigWith(partial: FieldConfigSource['defaults']): FieldConfigSource {
  return {
    defaults: {},
    overrides: [{ matcher: { id: FieldMatcherID.byName, options: 'Price' }, properties: propertiesOf(partial) }],
  };
}

function propertiesOf(partial: FieldConfigSource['defaults']) {
  const properties = [];
  if (partial.mappings) {
    properties.push({ id: 'mappings', value: partial.mappings });
  }
  if (partial.thresholds) {
    properties.push({ id: 'thresholds', value: partial.thresholds });
  }
  if (partial.color) {
    properties.push({ id: 'color', value: partial.color });
  }
  return properties;
}

function prepare(defaults: FieldConfigSource['defaults']) {
  const fieldConfig = fieldConfigWith(defaults);
  const [overridden] = applyFieldOverrides({
    data: [frame()],
    fieldConfig,
    replaceVariables: (value) => value,
    theme,
    fieldConfigRegistry: registry,
  });
  const series = prepSeries(SeriesMapping.Manual, colorByField(), [overridden], fieldConfig);
  const started = performance.now();
  const prepared = prepConfig(series, theme);
  prepared.prepData(series);
  return { series, elapsed: performance.now() - started, colorField: series[0]?.color.field };
}

function valueMapping(keyCount: number): ValueMapping[] {
  const options: Record<string, { color: string; index: number }> = {};
  for (let i = 0; i < keyCount; i++) {
    options[String(i)] = { color: 'red', index: i };
  }
  return [{ type: MappingType.ValueToText, options }];
}

describe('XY chart colored value mappings', () => {
  it('still colors a handful of value mappings', () => {
    const { colorField } = prepare({
      mappings: [
        {
          type: MappingType.ValueToText,
          options: {
            '1': { text: 'low', color: 'green' },
            '2': { text: 'high', color: 'red' },
          },
        },
      ],
    });

    expect(colorField?.config.mappings).toHaveLength(1);

    const { index, getAll } = fieldValueColors(colorField!, theme);
    const [low, high, other] = getAll([1, 2, 50]);
    expect(low).toBeGreaterThanOrEqual(0);
    expect(high).toBeGreaterThanOrEqual(0);
    expect(low).not.toBe(high);
    expect(index[low]).not.toBe(index[high]);
    expect(other).toBe(-1);
  });

  it('does not block panel prepare on a dashboard-sized value-to-text color map', () => {
    const mappings = valueMapping(LARGE_ENTRY_COUNT);
    expect(Buffer.byteLength(JSON.stringify(mappings))).toBeLessThan(DASHBOARD_JSON_BYTE_LIMIT);

    const { elapsed, colorField } = prepare({ mappings });
    expect(colorField?.name).toBe('Price');
    expect(elapsed).toBeLessThan(PREPARE_BUDGET_MS);
  });

  it('does not block panel prepare on a dashboard-sized list of range color mappings', () => {
    const mappings: ValueMapping[] = Array.from({ length: LARGE_ENTRY_COUNT }, (_, i) => ({
      type: MappingType.RangeToText,
      options: { from: i, to: i, result: { color: 'red' } },
    }));
    expect(Buffer.byteLength(JSON.stringify(mappings))).toBeLessThan(DASHBOARD_JSON_BYTE_LIMIT);

    const { elapsed, colorField } = prepare({ mappings });
    expect(colorField?.name).toBe('Price');
    expect(elapsed).toBeLessThan(PREPARE_BUDGET_MS);
  });

  it('does not block panel prepare on a dashboard-sized list of special-value color mappings', () => {
    const mappings: ValueMapping[] = Array.from({ length: LARGE_ENTRY_COUNT }, () => ({
      type: MappingType.SpecialValue,
      options: { match: SpecialValueMatch.Null, result: { color: 'red' } },
    }));
    expect(Buffer.byteLength(JSON.stringify(mappings))).toBeLessThan(DASHBOARD_JSON_BYTE_LIMIT);

    const { elapsed, colorField } = prepare({ mappings });
    expect(colorField?.name).toBe('Price');
    expect(elapsed).toBeLessThan(PREPARE_BUDGET_MS);
  });

  it('does not block panel prepare on a dashboard-sized absolute threshold list', () => {
    const thresholds = {
      mode: ThresholdsMode.Absolute,
      steps: Array.from({ length: LARGE_ENTRY_COUNT }, (_, i) => ({ value: i, color: 'red' })),
    };
    expect(Buffer.byteLength(JSON.stringify(thresholds))).toBeLessThan(DASHBOARD_JSON_BYTE_LIMIT);

    const { elapsed, colorField } = prepare({
      thresholds,
      color: { mode: FieldColorModeId.Thresholds },
    });
    expect(colorField?.name).toBe('Price');
    expect(elapsed).toBeLessThan(PREPARE_BUDGET_MS);
  });
});
