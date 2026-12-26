import { render, within } from '@testing-library/react';
import { lastValueFrom } from 'rxjs';

import { selectors } from '@grafana/e2e-selectors';
import { CustomVariable, type VariableValueOption } from '@grafana/scenes';

import { VariableEditorForm } from '../VariableEditorForm';

import {
  VariableValuesPreview,
  getPropertiesFromOptions,
  type VariableValuesPreviewProps,
} from './VariableValuesPreview';

// Deep enough to overflow the call stack if walked recursively, while JSON.parse still accepts it.
const DEEP_NESTING = 20000;

function nestedLevel(depth: number, leaf: string): string {
  let nested = `{"end":${JSON.stringify(leaf)}}`;
  for (let i = 0; i < depth; i++) {
    nested = `{"level":${nested}}`;
  }
  return nested;
}

async function getCustomVariableOptions(variable: CustomVariable): Promise<VariableValueOption[]> {
  await lastValueFrom(variable.validateAndUpdate());
  return variable.getOptionsForSelect(false);
}

function renderPreview(props: VariableValuesPreviewProps) {
  const renderResult = render(<VariableValuesPreview options={props.options} staticOptions={props.staticOptions} />);

  return {
    ...renderResult,
    elements: {
      multiPropsPreviewTable: () =>
        // the <InteractiveTable /> is wrapped in a div because it does not allow a data-testid attribute
        within(
          renderResult.getByTestId(selectors.pages.Dashboard.Settings.Variables.Edit.CustomVariable.previewTable)
        ).findByRole<HTMLTableElement>('table'),
    },
  };
}

describe('VariableValuesPreview', () => {
  describe('multiple properties preview', () => {
    test('renders the options in a table', async () => {
      const options: VariableValueOption[] = [
        { label: 'Development', value: 'dev', properties: { region: 'eu' } },
        { label: 'Production', value: 'prod', properties: { region: 'us' } },
        { label: 'Staging', value: 'stag', properties: { region: 'apac' } },
      ];
      const { elements } = renderPreview({ options, staticOptions: [] });

      const table = await elements.multiPropsPreviewTable();

      const expectedHeaders = ['value', 'text', 'region'];
      const headerCells = within(table).getAllByRole('columnheader');
      expect(headerCells).toHaveLength(expectedHeaders.length);
      expect(headerCells.map((cell) => cell.textContent)).toEqual(expectedHeaders);

      const expectedRows = [
        ['dev', 'Development', 'eu'],
        ['prod', 'Production', 'us'],
        ['stag', 'Staging', 'apac'],
      ];

      const rows = Array.from(table.tBodies[0].rows);
      expect(rows).toHaveLength(expectedRows.length);
      expectedRows.forEach((expectedCells, index) => {
        expect(
          within(rows[index])
            .getAllByRole('cell')
            .map((cell) => cell.textContent)
        ).toEqual(expectedCells);
      });
    });

    describe('if several options have the same value', () => {
      test('renders properly all the options in a table', async () => {
        const options: VariableValueOption[] = [
          { label: 'Development', value: 'env', properties: { region: 'eu' } },
          { label: 'Production', value: 'env', properties: { region: 'us' } },
          { label: 'Staging', value: 'env', properties: { region: 'apac' } },
        ];
        const { elements } = renderPreview({ options, staticOptions: [] });

        const table = await elements.multiPropsPreviewTable();

        const expectedHeaders = ['value', 'text', 'region'];
        const headerCells = within(table).getAllByRole('columnheader');
        expect(headerCells).toHaveLength(expectedHeaders.length);
        expect(headerCells.map((cell) => cell.textContent)).toEqual(expectedHeaders);

        const expectedRows = [
          ['env', 'Development', 'eu'],
          ['env', 'Production', 'us'],
          ['env', 'Staging', 'apac'],
        ];

        const rows = Array.from(table.tBodies[0].rows);
        expect(rows).toHaveLength(expectedRows.length);
        expectedRows.forEach((expectedCells, index) => {
          expect(
            within(rows[index])
              .getAllByRole('cell')
              .map((cell) => cell.textContent)
          ).toEqual(expectedCells);
        });
      });
    });
  });

  describe('nested option properties', () => {
    test('flattens nested properties into dotted columns', () => {
      const options: VariableValueOption[] = [
        { label: 'Development', value: 'dev', properties: { region: { name: 'eu', zone: { id: 'eu-1' } } } },
      ];

      expect(getPropertiesFromOptions(options)).toEqual([
        'value',
        'text',
        'region__dot__name',
        'region__dot__zone__dot__id',
      ]);
    });

    test('ignores properties nested deeper than the supported depth', async () => {
      const options = await getCustomVariableOptions(
        new CustomVariable({
          name: 'env',
          valuesFormat: 'json',
          query: `[{"value":"dev","text":"Development","level":${nestedLevel(DEEP_NESTING, 'deep')}}]`,
        })
      );

      expect(getPropertiesFromOptions(options)).toEqual(['value', 'text']);

      const { getByText } = renderPreview({ options, staticOptions: [] });

      expect(getByText('Development')).toBeInTheDocument();
    });

    test('renders every option when a later option has deeply nested properties', async () => {
      const options = await getCustomVariableOptions(
        new CustomVariable({
          name: 'env',
          valuesFormat: 'json',
          query:
            `[{"value":"dev","text":"Development","level":"eu"},` +
            `{"value":"prod","text":"Production","level":${nestedLevel(DEEP_NESTING, 'deep')}}]`,
        })
      );
      const { elements } = renderPreview({ options, staticOptions: [] });

      const table = await elements.multiPropsPreviewTable();

      const rows = Array.from(table.tBodies[0].rows).map((row) =>
        within(row)
          .getAllByRole('cell')
          .map((cell) => cell.textContent)
      );
      expect(rows).toEqual([
        ['dev', 'Development', 'eu'],
        ['prod', 'Production', ''],
      ]);
    });

    test('renders the variable editor for a saved custom variable with deeply nested properties', async () => {
      const variable = new CustomVariable({
        name: 'env',
        valuesFormat: 'json',
        query: `[{"value":"dev","text":"Development","level":${nestedLevel(DEEP_NESTING, 'deep')}}]`,
      });
      await lastValueFrom(variable.validateAndUpdate());

      const { getByTestId, getByText } = render(
        <VariableEditorForm variable={variable} onTypeChange={() => {}} onGoBack={() => {}} onDelete={() => {}} />
      );

      expect(getByTestId(selectors.pages.Dashboard.Settings.Variables.Edit.General.generalNameInputV2)).toHaveValue(
        'env'
      );
      expect(getByText('Development')).toBeInTheDocument();
    });
  });
});
