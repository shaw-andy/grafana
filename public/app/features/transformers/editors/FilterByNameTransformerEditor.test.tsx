import { act, render, screen } from '@testing-library/react';
import { Suspense, type ComponentType } from 'react';

import { DataTransformerID, FieldType, type DataFrame, type TransformerUIProps, toDataFrame } from '@grafana/data';
import { type FilterFieldsByNameTransformerOptions } from '@grafana/data/internal';

jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  getTemplateSrv: () => ({
    getVariables: () => [],
    replace: (value: string) => value,
  }),
}));

import { getStandardTransformers } from '../standardTransformers';

const INHERITED_NAMES = ['__proto__', 'constructor', 'toString'] as const;

const countCarriers = [Object.prototype, Object, Object.prototype.toString];

function scrubInheritedCount() {
  for (const target of countCarriers) {
    if (Object.prototype.hasOwnProperty.call(target, 'count')) {
      delete (target as { count?: unknown }).count;
    }
  }
}

function enumeratedKeys(value: object): string[] {
  const keys: string[] = [];
  for (const key in value) {
    keys.push(key);
  }
  return keys;
}

function frame(fields: DataFrame['fields']): DataFrame {
  return toDataFrame({
    refId: 'A',
    fields,
  });
}

/** Display name stored on the field the way a dashboard override leaves it. */
function framesWithConfiguredDisplayName(displayName: string): DataFrame[] {
  return [
    frame([
      { name: 'time', type: FieldType.time, values: [1] },
      { name: 'value', type: FieldType.number, values: [1], config: { displayName } },
      { name: 'latency', type: FieldType.number, values: [2] },
    ]),
  ];
}

/** Field name returned by a query, with no display-name override. */
function framesWithQueriedFieldName(fieldName: string): DataFrame[] {
  return [
    frame([
      { name: 'time', type: FieldType.time, values: [1] },
      { name: fieldName, type: FieldType.number, values: [1] },
      { name: 'latency', type: FieldType.number, values: [2] },
    ]),
  ];
}

/** Name supplied by the data source via displayNameFromDS. */
function framesWithDataSourceDisplayName(displayNameFromDS: string): DataFrame[] {
  return [
    frame([
      { name: 'time', type: FieldType.time, values: [1] },
      { name: 'value', type: FieldType.number, values: [1], config: { displayNameFromDS } },
      { name: 'latency', type: FieldType.number, values: [2] },
    ]),
  ];
}

describe('FilterByNameTransformerEditor field name counting', () => {
  let Editor: ComponentType<TransformerUIProps<FilterFieldsByNameTransformerOptions>>;

  beforeAll(() => {
    const item = getStandardTransformers().find(
      (transformer) => transformer.id === DataTransformerID.filterFieldsByName
    );
    if (!item) {
      throw new Error('Filter fields by name is not registered');
    }
    Editor = item.editor;
  });

  beforeEach(() => {
    scrubInheritedCount();
  });

  afterEach(() => {
    scrubInheritedCount();
  });

  async function renderRegisteredEditor(input: DataFrame[]) {
    await act(async () => {
      render(
        <Suspense fallback={null}>
          <Editor input={input} options={{}} onChange={() => {}} />
        </Suspense>
      );
    });

    // The safe field is still offered, so the count ran on the real editor rather than bailing out.
    expect(await screen.findByRole('button', { name: 'latency' })).toBeInTheDocument();
  }

  function expectNoInheritedCount() {
    expect(Object.getOwnPropertyDescriptor(Object.prototype, 'count')).toBeUndefined();
    expect(Object.getOwnPropertyDescriptor(Object, 'count')).toBeUndefined();
    expect(Object.getOwnPropertyDescriptor(Object.prototype.toString, 'count')).toBeUndefined();
    expect(enumeratedKeys({})).toEqual([]);
  }

  it.each(INHERITED_NAMES)(
    'does not write count onto an inherited object when a dashboard display name is %s',
    async (displayName) => {
      await renderRegisteredEditor(framesWithConfiguredDisplayName(displayName));
      expectNoInheritedCount();
    }
  );

  it.each(INHERITED_NAMES)(
    'does not write count onto an inherited object when a query field is named %s',
    async (fieldName) => {
      await renderRegisteredEditor(framesWithQueriedFieldName(fieldName));
      expectNoInheritedCount();
    }
  );

  it.each(INHERITED_NAMES)(
    'does not write count onto an inherited object when the data source display name is %s',
    async (displayName) => {
      await renderRegisteredEditor(framesWithDataSourceDisplayName(displayName));
      expectNoInheritedCount();
    }
  );
});
