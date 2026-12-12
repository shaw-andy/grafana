import { FieldType, toDataFrame } from '@grafana/data';

import {
  type EvaluatedMappingResult,
  evaluateFieldMappings,
  type FieldToConfigMapHandler,
  getFieldConfigFromFrame,
  lookUpConfigHandler,
} from './fieldToConfigMapping';

// Names that exist on Object.prototype. None of them is a registered config handler.
const inheritedHandlerKeys = [
  'constructor',
  '__proto__',
  'toString',
  'toLocaleString',
  'valueOf',
  'hasOwnProperty',
  'isPrototypeOf',
  'propertyIsEnumerable',
];

const registeredHandlerKeys = [
  'field.name',
  'field.value',
  'field.label',
  '__ignore',
  'max',
  'min',
  'unit',
  'decimals',
  'displayName',
  'color',
  'threshold1',
  'mappings.value',
  'mappings.color',
  'mappings.text',
];

function handlerAt(result: EvaluatedMappingResult, fieldName: string): FieldToConfigMapHandler | null {
  return result.index[fieldName].handler;
}

describe('lookUpConfigHandler', () => {
  it.each(inheritedHandlerKeys)('returns null for inherited key %s', (key) => {
    expect(lookUpConfigHandler(key)).toBeNull();
  });

  it.each(registeredHandlerKeys)('returns the registered handler for %s', (key) => {
    expect(lookUpConfigHandler(key)?.key).toBe(key);
  });

  it('returns null for an empty key', () => {
    expect(lookUpConfigHandler(null)).toBeNull();
    expect(lookUpConfigHandler('')).toBeNull();
  });
});

describe('evaluateFieldMappings', () => {
  it.each([false, true])(
    'does not keep an inherited handler for query field names (withNameAndValue=%s)',
    (withNameAndValue) => {
      const frame = toDataFrame({
        fields: [
          { name: 'Name', type: FieldType.string, values: ['Temperature'] },
          { name: 'Value', type: FieldType.number, values: [10] },
          { name: 'Max', type: FieldType.number, values: [50] },
          { name: 'Constructor', type: FieldType.number, values: [1] },
          { name: '__PROTO__', type: FieldType.string, values: ['owned'] },
          { name: 'toString', type: FieldType.number, values: [2] },
        ],
      });

      const result = evaluateFieldMappings(frame, [], withNameAndValue);

      expect(handlerAt(result, 'Max')).toBe(lookUpConfigHandler('max'));
      expect(handlerAt(result, 'Constructor')).toBe(withNameAndValue ? lookUpConfigHandler('field.label') : null);
      expect(handlerAt(result, '__PROTO__')).toBe(withNameAndValue ? lookUpConfigHandler('field.label') : null);
      expect(handlerAt(result, 'toString')).toBe(withNameAndValue ? lookUpConfigHandler('field.label') : null);

      if (withNameAndValue) {
        expect(result.nameField?.name).toBe('Name');
        expect(result.valueField?.name).toBe('Value');
      }
    }
  );

  it('does not resolve an explicit handler key that is only inherited', () => {
    const frame = toDataFrame({
      fields: [{ name: 'Max', type: FieldType.number, values: [9] }],
    });

    const result = evaluateFieldMappings(frame, [{ fieldName: 'Max', handlerKey: 'constructor' }], false);

    expect(handlerAt(result, 'Max')).toBeNull();
  });

  it('resolves a datasource display name of constructor to no handler', () => {
    const frame = toDataFrame({
      fields: [
        {
          name: 'metric',
          type: FieldType.number,
          values: [7],
          config: { displayNameFromDS: 'constructor' },
        },
      ],
    });

    const result = evaluateFieldMappings(frame, [], false);

    expect(handlerAt(result, 'constructor')).toBeNull();
  });
});

describe('getFieldConfigFromFrame', () => {
  it('applies registered fields and skips inherited field names', () => {
    const frame = toDataFrame({
      fields: [
        { name: 'Max', type: FieldType.number, values: [50] },
        { name: 'Min', type: FieldType.number, values: [5] },
        { name: 'Constructor', type: FieldType.number, values: [1] },
        { name: '__proto__', type: FieldType.string, values: ['owned'] },
        { name: 'toString', type: FieldType.number, values: [2] },
        {
          name: 'metric',
          type: FieldType.number,
          values: [7],
          config: { displayNameFromDS: 'valueOf' },
        },
      ],
    });

    const evaluated = evaluateFieldMappings(frame, [], false);
    const config = getFieldConfigFromFrame(frame, 0, evaluated);

    expect(config).toEqual({ max: 50, min: 5 });
  });

  it('does not call a processor when the only mapped key is an inherited name', () => {
    const frame = toDataFrame({
      fields: [{ name: 'Max', type: FieldType.number, values: [9] }],
    });
    const evaluated = evaluateFieldMappings(frame, [{ fieldName: 'Max', handlerKey: '__proto__' }], false);

    expect(getFieldConfigFromFrame(frame, 0, evaluated)).toEqual({});
  });
});
