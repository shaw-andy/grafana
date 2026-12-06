import { toDataFrame, FieldType, type FieldDTO } from '@grafana/data';

import { extractFieldsTransformer } from '../extractFields/extractFields';
import { FieldExtractorID } from '../extractFields/types';

import { rowsToFields } from './rowsToFields';

describe('Rows to fields', () => {
  it('Will extract min & max from field', () => {
    const input = toDataFrame({
      fields: [
        { name: 'Name', type: FieldType.string, values: ['Temperature', 'Pressure'] },
        { name: 'Value', type: FieldType.number, values: [10, 200] },
        { name: 'Unit', type: FieldType.string, values: ['degree', 'pressurebar'] },
        { name: 'Miiin', type: FieldType.number, values: [3, 100] },
        { name: 'max', type: FieldType.string, values: [15, 200] },
      ],
      refId: 'A',
    });

    const result = rowsToFields(
      {
        mappings: [
          {
            fieldName: 'Miiin',
            handlerKey: 'min',
          },
        ],
      },
      input
    );

    expect(result).toMatchInlineSnapshot(`
      {
        "fields": [
          {
            "config": {
              "max": 15,
              "min": 3,
              "unit": "degree",
            },
            "labels": {},
            "name": "Temperature",
            "type": "number",
            "values": [
              10,
            ],
          },
          {
            "config": {
              "max": 200,
              "min": 100,
              "unit": "pressurebar",
            },
            "labels": {},
            "name": "Pressure",
            "type": "number",
            "values": [
              200,
            ],
          },
        ],
        "length": 1,
        "refId": "rowsToFields-A",
      }
    `);
  });

  it('Can handle custom name and value field mapping', () => {
    const input = toDataFrame({
      fields: [
        { name: 'Name', type: FieldType.string, values: ['Ignore'] },
        { name: 'SensorName', type: FieldType.string, values: ['Temperature'] },
        { name: 'Value', type: FieldType.number, values: [10] },
        { name: 'SensorReading', type: FieldType.number, values: [100] },
      ],
    });

    const result = rowsToFields(
      {
        mappings: [
          { fieldName: 'SensorName', handlerKey: 'field.name' },
          { fieldName: 'SensorReading', handlerKey: 'field.value' },
        ],
      },
      input
    );

    expect(result.fields[0].name).toBe('Temperature');
    expect(result.fields[0].config).toEqual({});
    expect(result.fields[0].values[0]).toBe(100);
  });

  it('Can handle colors', () => {
    const input = toDataFrame({
      fields: [
        { name: 'Name', type: FieldType.string, values: ['Temperature'] },
        { name: 'Value', type: FieldType.number, values: [10] },
        { name: 'Color', type: FieldType.string, values: ['blue'] },
      ],
    });

    const result = rowsToFields({}, input);

    expect(result.fields[0].config.color?.fixedColor).toBe('blue');
  });

  it('Can handle thresholds', () => {
    const input = toDataFrame({
      fields: [
        { name: 'Name', type: FieldType.string, values: ['Temperature'] },
        { name: 'Value', type: FieldType.number, values: [10] },
        { name: 'threshold1', type: FieldType.string, values: [30] },
        { name: 'threshold2', type: FieldType.string, values: [500] },
      ],
    });

    const result = rowsToFields({}, input);
    expect(result.fields[0].config.thresholds?.steps[0].value).toBe(30);
  });

  it('Will extract other string fields to labels', () => {
    const input = toDataFrame({
      fields: [
        { name: 'Name', type: FieldType.string, values: ['Temperature', 'Pressure'] },
        { name: 'Value', type: FieldType.number, values: [10, 200] },
        { name: 'City', type: FieldType.string, values: ['Stockholm', 'New York'] },
      ],
    });

    const result = rowsToFields({}, input);

    expect(result.fields[0].labels).toEqual({ City: 'Stockholm' });
    expect(result.fields[1].labels).toEqual({ City: 'New York' });
  });

  it('Can ignore field as auto picked for value or name', () => {
    const input = toDataFrame({
      fields: [
        { name: 'Name', type: FieldType.string, values: ['Temperature'] },
        { name: 'Value', type: FieldType.number, values: [10] },
        { name: 'City', type: FieldType.string, values: ['Stockholm'] },
        { name: 'Value2', type: FieldType.number, values: [20] },
      ],
    });

    const result = rowsToFields(
      {
        mappings: [
          { fieldName: 'Name', handlerKey: '__ignore' },
          { fieldName: 'Value', handlerKey: '__ignore' },
        ],
      },
      input
    );

    expect(result.fields[0].name).toEqual('Stockholm');
    expect(result.fields[0].values[0]).toEqual(20);
  });

  it('Can handle number fields as name field', () => {
    const input = toDataFrame({
      fields: [
        { name: 'SensorID', type: FieldType.number, values: [10, 20, 30] },
        { name: 'Value', type: FieldType.number, values: [1, 2, 3] },
      ],
    });

    const result = rowsToFields(
      {
        mappings: [
          { fieldName: 'SensorID', handlerKey: 'field.name' },
          { fieldName: 'Value', handlerKey: 'field.value' },
        ],
      },
      input
    );

    expect(result.fields[0].name).toEqual('10');
    expect(result.fields[0].values[0]).toEqual(1);
  });

  // Inherited Object keys are real column names a query or extract-fields step can
  // produce. The row still has to convert, including the ordinary label column.
  it.each(['__proto__', 'constructor'])(
    'converts every row when an extra column is named %s',
    (columnName) => {
      const input = toDataFrame({
        fields: [
          { name: 'Name', type: FieldType.string, values: ['Temperature', 'Pressure'] },
          { name: 'Value', type: FieldType.number, values: [10, 200] },
          { name: 'City', type: FieldType.string, values: ['Paris', 'London'] },
          { name: columnName, type: FieldType.string, values: ['injected', 'also'] },
        ],
      });

      const result = rowsToFields({}, input);

      expect(result.fields).toHaveLength(2);
      expect(result.fields[0].name).toBe('Temperature');
      expect(result.fields[0].values[0]).toBe(10);
      expect(result.fields[0].labels?.City).toBe('Paris');
      expect(result.fields[1].name).toBe('Pressure');
      expect(result.fields[1].values[0]).toBe(200);
      expect(result.fields[1].labels?.City).toBe('London');
      expect(({}).constructor).toBe(Object);
    }
  );

  it.each([
    ['display name', { displayName: '__proto__' }],
    ['data source display name', { displayNameFromDS: '__proto__' }],
  ] as const)('converts the row when the extra column %s is __proto__', (_source, config) => {
    const extra: FieldDTO = {
      name: 'extra',
      type: FieldType.string,
      values: ['injected'],
      config: { ...config },
    };
    const input = toDataFrame({
      fields: [
        { name: 'Name', type: FieldType.string, values: ['Temperature'] },
        { name: 'Value', type: FieldType.number, values: [10] },
        { name: 'City', type: FieldType.string, values: ['Paris'] },
        extra,
      ],
    });

    const result = rowsToFields({}, input);

    expect(result.fields).toHaveLength(1);
    expect(result.fields[0].name).toBe('Temperature');
    expect(result.fields[0].values[0]).toBe(10);
    expect(result.fields[0].labels?.City).toBe('Paris');
  });

  it('converts the row when the extra column is named __proto__ and the cell is a number', () => {
    const input = toDataFrame({
      fields: [
        { name: 'Name', type: FieldType.string, values: ['Temperature'] },
        { name: 'Value', type: FieldType.number, values: [10] },
        { name: 'City', type: FieldType.string, values: ['Paris'] },
        { name: '__proto__', type: FieldType.number, values: [7] },
      ],
    });

    const result = rowsToFields({}, input);

    expect(result.fields).toHaveLength(1);
    expect(result.fields[0].name).toBe('Temperature');
    expect(result.fields[0].values[0]).toBe(10);
    expect(result.fields[0].labels?.City).toBe('Paris');
  });

  it('converts rows when a JSON cell key becomes a __proto__ column', () => {
    const raw = toDataFrame({
      fields: [
        {
          name: 'line',
          type: FieldType.string,
          values: ['{"__proto__":"injected","Name":"Temperature","Value":10,"City":"Paris"}'],
        },
      ],
    });

    const [extracted] = extractFieldsTransformer.transformer(
      { source: 'line', format: FieldExtractorID.JSON, replace: true },
      { interpolate: (value) => value }
    )([raw]);
    const result = rowsToFields({}, extracted);

    expect(extracted.fields.map((field) => field.name)).toContain('__proto__');
    expect(result.fields).toHaveLength(1);
    expect(result.fields[0].name).toBe('Temperature');
    expect(result.fields[0].values[0]).toBe(10);
    expect(result.fields[0].labels?.City).toBe('Paris');
  });
});
