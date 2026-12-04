import { toDataFrame } from '../../dataframe/processDataFrame';
import { type DataFrame, FieldType } from '../../types/dataFrame';
import { type DataTransformerConfig } from '../../types/transformations';
import { mockTransformationsRegistry } from '../../utils/tests/mockTransformationsRegistry';
import { transformDataFrame } from '../transformDataFrame';

import { DataTransformerID } from './ids';
import { mergeTransformer, type MergeTransformerOptions } from './merge';

/**
 * Reads the global effects of merge after the operator has returned, then deletes
 * them so a failed assertion cannot leak into later tests. The assertions run on
 * the captured snapshot.
 */
type PrototypeEffects = {
  enumeratedOnFreshObject: string[];
  objectPrototypeIndex0: unknown;
  objectPrototypeIndex1: unknown;
  emptyArrayIndex0: unknown;
  objectConstructorIndex0: unknown;
  sharedToStringIndex0: unknown;
};

const cfg: DataTransformerConfig<MergeTransformerOptions> = {
  id: DataTransformerID.merge,
  options: {},
};

const readPrototypeEffects = (): PrototypeEffects => {
  const fresh: Record<string, unknown> = {};
  const enumeratedOnFreshObject: string[] = [];
  for (const key in fresh) {
    enumeratedOnFreshObject.push(key);
  }

  const objectPrototype = Object.prototype as Record<string, unknown>;
  const objectConstructor = Object as unknown as Record<string, unknown>;
  const sharedToString = Object.prototype.toString as unknown as Record<string, unknown>;

  return {
    enumeratedOnFreshObject,
    objectPrototypeIndex0: Object.prototype.hasOwnProperty('0') ? objectPrototype['0'] : undefined,
    objectPrototypeIndex1: Object.prototype.hasOwnProperty('1') ? objectPrototype['1'] : undefined,
    emptyArrayIndex0: [][0],
    objectConstructorIndex0: Object.prototype.hasOwnProperty.call(Object, '0') ? objectConstructor['0'] : undefined,
    sharedToStringIndex0: Object.prototype.hasOwnProperty.call(Object.prototype.toString, '0')
      ? sharedToString['0']
      : undefined,
  };
};

const clearPrototypeEffects = () => {
  const objectPrototype = Object.prototype as Record<string, unknown>;
  const objectConstructor = Object as unknown as Record<string, unknown>;
  const sharedToString = Object.prototype.toString as unknown as Record<string, unknown>;
  delete objectPrototype['0'];
  delete objectPrototype['1'];
  delete objectConstructor['0'];
  delete objectConstructor['1'];
  delete sharedToString['0'];
  delete sharedToString['1'];
};

const frame = (name: string, fields: Array<{ name: string; values: unknown[] }>): DataFrame => {
  return toDataFrame({
    name,
    fields: fields.map((field) => ({
      name: field.name,
      type: FieldType.string,
      values: field.values,
    })),
  });
};

const valuesOf = (frames: DataFrame[], fieldName: string): unknown[] | undefined => {
  const field = frames[0]?.fields.find((item) => item.name === fieldName);
  return field ? Array.from(field.values) : undefined;
};

const mergeAndCapture = async (frames: DataFrame[]) => {
  let effects: PrototypeEffects | undefined;
  let resultCount = 0;
  let idValues: unknown[] | undefined;
  let extraValues: unknown[] | undefined;
  let failure: string | undefined;

  try {
    await expect(transformDataFrame([cfg], frames)).toEmitValuesWith((received) => {
      // The merge loop writes the frame index before later reads throw. Capture
      // that write even when the observable emits the error.
      effects = readPrototypeEffects();
      const result = received[0];
      if (result instanceof Error) {
        failure = result.message;
        return;
      }
      resultCount = result.length;
      idValues = valuesOf(result, 'id');
      extraValues = valuesOf(result, 'extra');
    });
  } finally {
    clearPrototypeEffects();
  }

  if (!effects) {
    throw new Error('merge transformation produced no result');
  }

  return { effects, resultCount, idValues, extraValues, failure };
};

const expectNoPrototypeEffects = (effects: PrototypeEffects) => {
  expect(effects.enumeratedOnFreshObject).toEqual([]);
  expect(effects.objectPrototypeIndex0).toBeUndefined();
  expect(effects.objectPrototypeIndex1).toBeUndefined();
  expect(effects.emptyArrayIndex0).toBeUndefined();
  expect(effects.objectConstructorIndex0).toBeUndefined();
  expect(effects.sharedToStringIndex0).toBeUndefined();
};

describe('merge field names that collide with inherited object properties', () => {
  beforeAll(() => {
    mockTransformationsRegistry([mergeTransformer]);
  });

  afterEach(() => {
    clearPrototypeEffects();
  });

  it('does not publish frame indexes on Object.prototype when every merged frame has a __proto__ field', async () => {
    const { effects, resultCount, idValues, failure } = await mergeAndCapture([
      frame('A', [
        { name: 'id', values: ['k'] },
        { name: '__proto__', values: ['a'] },
      ]),
      frame('B', [
        { name: 'id', values: ['k'] },
        { name: '__proto__', values: ['b'] },
      ]),
    ]);

    expectNoPrototypeEffects(effects);
    expect(failure).toBeUndefined();
    expect(resultCount).toBe(1);
    expect(idValues?.[0]).toBe('k');
  });

  it('does not publish a frame index on Object.prototype when only one merged frame has a __proto__ field', async () => {
    const { effects, resultCount, idValues, extraValues, failure } = await mergeAndCapture([
      frame('A', [
        { name: 'id', values: ['k'] },
        { name: '__proto__', values: ['a'] },
      ]),
      frame('B', [
        { name: 'id', values: ['k'] },
        { name: 'extra', values: ['x'] },
      ]),
    ]);

    expectNoPrototypeEffects(effects);
    expect(failure).toBeUndefined();
    expect(resultCount).toBe(1);
    expect(idValues).toEqual(['k']);
    expect(extraValues).toEqual(['x']);
  });

  it('does not write frame indexes onto Object when a merged field is named constructor', async () => {
    const { effects, resultCount, idValues, failure } = await mergeAndCapture([
      frame('A', [
        { name: 'id', values: ['k'] },
        { name: 'constructor', values: ['a'] },
      ]),
      frame('B', [
        { name: 'id', values: ['k'] },
        { name: 'constructor', values: ['b'] },
      ]),
    ]);

    expectNoPrototypeEffects(effects);
    expect(failure).toBeUndefined();
    expect(resultCount).toBe(1);
    expect(idValues?.[0]).toBe('k');
  });

  it('does not write frame indexes onto the shared toString function when a merged field is named toString', async () => {
    const { effects, resultCount, idValues, failure } = await mergeAndCapture([
      frame('A', [
        { name: 'id', values: ['k'] },
        { name: 'toString', values: ['a'] },
      ]),
      frame('B', [
        { name: 'id', values: ['k'] },
        { name: 'toString', values: ['b'] },
      ]),
    ]);

    expectNoPrototypeEffects(effects);
    expect(failure).toBeUndefined();
    expect(resultCount).toBe(1);
    expect(idValues?.[0]).toBe('k');
  });
});
