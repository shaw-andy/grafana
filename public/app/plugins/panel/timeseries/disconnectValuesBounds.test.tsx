import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import {
  applyFieldOverrides,
  createFieldConfigRegistry,
  createTheme,
  dateTime,
  FieldMatcherID,
  FieldType,
  standardEditorsRegistry,
  standardFieldConfigEditorRegistry,
  type StandardEditorContext,
  type StandardEditorsRegistryItem,
  toDataFrame,
  type TimeRange,
} from '@grafana/data';
import { getAllOptionEditors, getAllStandardFieldConfigs } from 'app/core/components/OptionsUI/registry';

import { InsertNullsEditor } from './InsertNullsEditor';
import { defaultGraphConfig, getGraphFieldConfig } from './config';
import { prepareGraphableFields } from './utils';

const MAX_INSERTED_POINTS = 10_000;
const ORIGIN = 1_700_000_000_000;
const WIDE_GAP_MS = 200_000;

const theme = createTheme();

function ensureFieldConfigEditors() {
  try {
    standardEditorsRegistry.setInit(getAllOptionEditors);
    standardFieldConfigEditorRegistry.setInit(getAllStandardFieldConfigs);
  } catch (error) {
    if (!(error instanceof Error) || !error.message.includes('already initialized')) {
      throw error;
    }
  }
}

ensureFieldConfigEditors();

const registry = createFieldConfigRegistry(getGraphFieldConfig(defaultGraphConfig), 'timeseries');

const editorContext: StandardEditorContext<unknown> = { data: [] };
const editorItem: StandardEditorsRegistryItem<boolean | number, { isTime: boolean }> = {
  id: 'insertNulls',
  name: 'Disconnect values',
  editor: InsertNullsEditor,
  settings: { isTime: true },
};

function timeRange(from: number, to: number): TimeRange {
  return {
    from: dateTime(from),
    to: dateTime(to),
    raw: { from: dateTime(from), to: dateTime(to) },
  };
}

function rawSeries() {
  return toDataFrame({
    refId: 'A',
    fields: [
      { name: 'time', type: FieldType.time, values: [ORIGIN], config: {} },
      { name: 'value', type: FieldType.number, values: [4], config: {} },
    ],
  });
}

function numberFieldConfig(insertNulls: number) {
  const [frame] = applyFieldOverrides({
    data: [rawSeries()],
    fieldConfig: {
      defaults: { custom: { insertNulls } },
      overrides: [],
    },
    fieldConfigRegistry: registry,
    replaceVariables: (value) => value,
    theme,
  });
  return frame.fields.find((field) => field.type === FieldType.number)!.config.custom.insertNulls;
}

async function commitThreshold(typed: string, commit: 'blur' | 'enter') {
  const onChange = jest.fn();
  render(<InsertNullsEditor value={3_600_000} onChange={onChange} context={editorContext} item={editorItem} />);
  const input = screen.getByRole('textbox');
  await userEvent.clear(input);
  if (commit === 'enter') {
    await userEvent.type(input, `${typed}{Enter}`);
  } else {
    await userEvent.type(input, typed);
    await userEvent.tab();
  }
  const calls = onChange.mock.calls.map((call) => call[0]);
  cleanup();
  return calls;
}

describe('disconnect values threshold', () => {
  it('keeps a 1ms threshold loaded from panel defaults and caps the filled series', () => {
    const [frame] = applyFieldOverrides({
      data: [rawSeries()],
      fieldConfig: {
        defaults: { custom: { insertNulls: 1 } },
        overrides: [],
      },
      fieldConfigRegistry: registry,
      replaceVariables: (value) => value,
      theme,
    });

    expect(frame.fields.find((field) => field.type === FieldType.number)!.config.custom.insertNulls).toBe(1);

    const { frames } = prepareGraphableFields([frame], theme, timeRange(ORIGIN, ORIGIN + WIDE_GAP_MS));

    expect(frames[0].length).toBeGreaterThan(1);
    expect(frames[0].length).toBeLessThanOrEqual(1 + MAX_INSERTED_POINTS);
  });

  it('rejects a disconnect threshold below 1ms loaded from panel defaults', () => {
    const loaded = numberFieldConfig(0.0001);
    const kept = typeof loaded === 'number' ? loaded >= 1 : loaded == null || loaded === false;
    expect(kept).toBe(true);
  });

  it('rejects a disconnect threshold below 1ms loaded from a field override', () => {
    const [frame] = applyFieldOverrides({
      data: [rawSeries()],
      fieldConfig: {
        defaults: {},
        overrides: [
          {
            matcher: { id: FieldMatcherID.byName, options: 'value' },
            properties: [{ id: 'custom.insertNulls', value: 0.0001 }],
          },
        ],
      },
      fieldConfigRegistry: registry,
      replaceVariables: (value) => value,
      theme,
    });
    const loaded = frame.fields.find((field) => field.type === FieldType.number)!.config.custom?.insertNulls;
    const kept = typeof loaded === 'number' ? loaded >= 1 : loaded == null || loaded === false;
    expect(kept).toBe(true);
  });

  it('does not accept a sub-millisecond disconnect threshold from the editor on blur', async () => {
    const calls = await commitThreshold('0.0001', 'blur');
    expect(calls.some((value) => typeof value === 'number' && value > 0 && value < 1)).toBe(false);
  });

  it('does not accept a sub-millisecond disconnect threshold from the editor on enter', async () => {
    const calls = await commitThreshold('0.0001', 'enter');
    expect(calls.some((value) => typeof value === 'number' && value > 0 && value < 1)).toBe(false);
  });

  it('accepts a 1ms disconnect threshold typed as 1', async () => {
    const calls = await commitThreshold('1', 'blur');
    expect(calls).toContain(1);
  });

  it('accepts a 1s disconnect threshold typed as a time span', async () => {
    const calls = await commitThreshold('1s', 'blur');
    expect(calls).toContain(1000);
  });
});
