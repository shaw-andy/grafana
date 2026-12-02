import { applyFieldOverrides, createTheme, FieldMatcherID, FieldType, toDataFrame } from '@grafana/data';

import { plugin } from './module';

const theme = createTheme();

function loadedInsertNulls(insertNulls: number, fromOverride: boolean) {
  const raw = toDataFrame({
    fields: [
      { name: 'time', type: FieldType.time, values: [1_700_000_000_000], config: {} },
      { name: 'value', type: FieldType.number, values: [1], config: {} },
    ],
  });
  const [frame] = applyFieldOverrides({
    data: [raw],
    fieldConfig: fromOverride
      ? {
          defaults: {},
          overrides: [
            {
              matcher: { id: FieldMatcherID.byName, options: 'value' },
              properties: [{ id: 'custom.insertNulls', value: insertNulls }],
            },
          ],
        }
      : {
          defaults: { custom: { insertNulls } },
          overrides: [],
        },
    fieldConfigRegistry: plugin.fieldConfigRegistry,
    replaceVariables: (value) => value,
    theme,
  });
  return frame.fields.find((field) => field.type === FieldType.number)!.config.custom?.insertNulls;
}

function isSafeThreshold(loaded: unknown) {
  if (typeof loaded === 'number') {
    return loaded >= 1;
  }
  return loaded == null || loaded === false;
}

describe('state timeline disconnect values', () => {
  it('rejects a sub-millisecond disconnect threshold from saved panel defaults', () => {
    expect(isSafeThreshold(loadedInsertNulls(0.0001, false))).toBe(true);
  });

  it('rejects a sub-millisecond disconnect threshold from a saved field override', () => {
    expect(isSafeThreshold(loadedInsertNulls(0.0001, true))).toBe(true);
  });

  it('keeps a 1ms disconnect threshold from saved panel defaults', () => {
    expect(loadedInsertNulls(1, false)).toBe(1);
  });
});
