import { omit } from 'lodash';
import { map } from 'rxjs/operators';

import { MutableDataFrame } from '../../dataframe/MutableDataFrame';
import { type DataFrame, type Field } from '../../types/dataFrame';
import { type DataTransformerInfo } from '../../types/transformations';

import { DataTransformerID } from './ids';

interface ValuePointer {
  key: string;
  index: number;
}

type Row = Record<string, unknown>;
type FieldIndexByName = Map<string, Map<number, number>>;

export interface MergeTransformerOptions {}

export const mergeTransformer: DataTransformerInfo<MergeTransformerOptions> = {
  id: DataTransformerID.merge,
  name: 'Merge series/tables',
  description: 'Merges multiple series/tables into a single serie/table',
  defaultOptions: {},
  // No isApplicable gate on purpose: merging a single frame is a no-op rather than an
  // error, so the transformation stays pickable for inputs that are temporarily down to
  // one frame (a failing or hidden query).
  operator: (options) => (source) =>
    source.pipe(
      map((dataFrames) => {
        if (!Array.isArray(dataFrames) || dataFrames.length <= 1) {
          return dataFrames;
        }

        const data = dataFrames.filter((frame) => frame.fields.length > 0);

        if (data.length === 0) {
          return [dataFrames[0]];
        }

        const fieldNames = new Set<string>();
        const fieldIndexByName: FieldIndexByName = new Map();
        const fieldNamesForKey: string[] = [];
        const dataFrame = new MutableDataFrame({
          refId: `${DataTransformerID.merge}-${data.map((frame) => frame.refId).join('-')}`,
          fields: [],
        });

        for (let frameIndex = 0; frameIndex < data.length; frameIndex++) {
          const frame = data[frameIndex];

          for (let fieldIndex = 0; fieldIndex < frame.fields.length; fieldIndex++) {
            const field = frame.fields[fieldIndex];

            if (!fieldNames.has(field.name)) {
              dataFrame.addField(copyFieldStructure(field));
              fieldNames.add(field.name);
            }

            let fieldIndexByFrameIndex = fieldIndexByName.get(field.name);
            if (!fieldIndexByFrameIndex) {
              fieldIndexByFrameIndex = new Map();
              fieldIndexByName.set(field.name, fieldIndexByFrameIndex);
            }
            fieldIndexByFrameIndex.set(frameIndex, fieldIndex);

            if (data.length - 1 !== frameIndex) {
              continue;
            }

            if (fieldIndexByFrameIndex.size === data.length) {
              fieldNamesForKey.push(field.name);
            }
          }
        }

        if (fieldNamesForKey.length === 0) {
          return dataFrames;
        }

        const valuesByKey = new Map<string, Row[]>();
        const valuesInOrder: ValuePointer[] = [];
        const keyFactory = createKeyFactory(data, fieldIndexByName, fieldNamesForKey);
        const valueMapper = createValueMapper(data, fieldNames, fieldIndexByName);

        for (let frameIndex = 0; frameIndex < data.length; frameIndex++) {
          const frame = data[frameIndex];

          for (let valueIndex = 0; valueIndex < frame.length; valueIndex++) {
            const key = keyFactory(frameIndex, valueIndex);
            const value = valueMapper(frameIndex, valueIndex);

            const existingValues = valuesByKey.get(key);

            if (!existingValues) {
              valuesByKey.set(key, [value]);
              valuesInOrder.push({ key, index: 0 });
              continue;
            }

            let valueWasMerged = false;

            for (let index = 0; index < existingValues.length; index++) {
              if (isMergable(existingValues[index], value)) {
                valueWasMerged = true;
                existingValues[index] = Object.assign(createRow(), existingValues[index], value);
              }
            }

            if (!valueWasMerged) {
              existingValues.push(value);
              valuesInOrder.push({ key, index: existingValues.length - 1 });
            }
          }
        }

        for (const pointer of valuesInOrder) {
          const value = valuesByKey.get(pointer.key)?.[pointer.index];

          if (value) {
            dataFrame.add(value);
          }
        }

        return [dataFrame];
      })
    ),
};

const copyFieldStructure = (field: Field): Field => {
  return {
    ...omit(field, ['values', 'state', 'labels', 'config']),
    values: [],
    config: {
      ...omit(field.config, 'displayName'),
    },
  };
};

const createKeyFactory = (data: DataFrame[], fieldIndexByName: FieldIndexByName, keyFieldNames: string[]) => {
  const factoryIndex = new Map<number, number[]>();

  for (const fieldName of keyFieldNames) {
    for (const [frameIndex, fieldIndex] of fieldIndexByName.get(fieldName) ?? []) {
      let fieldIndexes = factoryIndex.get(frameIndex);
      if (!fieldIndexes) {
        fieldIndexes = [];
        factoryIndex.set(frameIndex, fieldIndexes);
      }
      fieldIndexes.push(fieldIndex);
    }
  }

  return (frameIndex: number, valueIndex: number): string => {
    return (factoryIndex.get(frameIndex) ?? []).reduce((key: string, fieldIndex: number) => {
      return key + data[frameIndex].fields[fieldIndex].values[valueIndex];
    }, '');
  };
};

// Rows are keyed by field name, so they must not inherit from Object.prototype: a field named
// __proto__ would hit the prototype setter, and names like constructor would read inherited values.
const createRow = (): Row => Object.create(null);

const createValueMapper = (data: DataFrame[], fieldByName: Set<string>, fieldIndexByName: FieldIndexByName) => {
  return (frameIndex: number, valueIndex: number) => {
    const value = createRow();
    const fieldNames = Array.from(fieldByName);

    for (const fieldName of fieldNames) {
      const fieldIndexByFrameIndex = fieldIndexByName.get(fieldName);
      if (!fieldIndexByFrameIndex) {
        continue;
      }

      const fieldIndex = fieldIndexByFrameIndex.get(frameIndex);
      if (typeof fieldIndex !== 'number') {
        continue;
      }

      const frame = data[frameIndex];
      if (!frame || !frame.fields) {
        continue;
      }

      const field = frame.fields[fieldIndex];
      if (!field || !field.values) {
        continue;
      }

      value[fieldName] = field.values[valueIndex];
    }

    return value;
  };
};

const isMergable = (existing: Row, value: Row): boolean => {
  let mergable = true;

  for (const prop in value) {
    if (typeof existing[prop] === 'undefined') {
      continue;
    }

    if (existing[prop] === null) {
      continue;
    }

    if (existing[prop] !== value[prop]) {
      mergable = false;
      break;
    }
  }

  return mergable;
};
