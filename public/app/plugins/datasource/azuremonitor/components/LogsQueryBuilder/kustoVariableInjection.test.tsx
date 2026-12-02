import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { firstValueFrom } from 'rxjs';

import type { ScopedVars } from '@grafana/data';
import {
  CustomVariable,
  EmbeddedScene,
  SceneFlexLayout,
  SceneVariableSet,
  TextBoxVariable,
  sceneGraph,
  type SceneObject,
} from '@grafana/scenes';
import type { TemplateSrv } from '@grafana/runtime';

import {
  AzureQueryType,
  BuilderQueryEditorExpressionType,
  BuilderQueryEditorPropertyType,
  type BuilderQueryEditorGroupByExpression,
  type BuilderQueryExpression,
} from '../../dataquery.gen';
import { createMockInstanceSetttings } from '../../mocks/instanceSettings';
import type { AzureMonitorQuery } from '../../types/query';
import { interpolateVariable } from '../../utils/common';
import AzureLogAnalyticsDatasource from '../../azure_log_analytics/azure_log_analytics_datasource';
import { formatVariableValue } from '../../../../../features/templating/formatVariableValue';

import { AzureMonitorKustoQueryBuilder } from './AzureMonitorKustoQueryBuilder';
import { FuzzySearch } from './FuzzySearch';
import { GroupByItem } from './GroupByItem';

/**
 * A viewer-controlled dashboard variable is substituted with the same raw single-value
 * formatter the datasource passes to TemplateSrv.replace. The marker must not appear as
 * Kusto outside a string literal or a bracketed identifier.
 */
const INJECTED_TABLE = 'OtherTable';
const IDENTIFIER_PAYLOAD = `Level | union ${INJECTED_TABLE} //`;
const BRACKET_PAYLOAD = `Level'] | union ${INJECTED_TABLE} //`;
const STRING_PAYLOAD = `x' | union ${INJECTED_TABLE} //`;
const WORKSPACE = '/subscriptions/sub/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/ws';

// Same expression as TemplateSrv (public/app/features/variables/utils.ts).
const variableRegex = /\$(\w+)|\[\[(\w+?)(?::(\w+))?\]\]|\${(\w+)(?:\.([^:^\}]+))?(?::([^\}]+))?}/g;

function kustoOutsideLiterals(input: string): string {
  let code = '';
  const consumeQuoted = (start: number, from: number): { next: number; closed: boolean } => {
    let i = from;
    while (i < input.length) {
      if (input[i] === "'" && input[i + 1] === "'") {
        i += 2;
        continue;
      }
      if (input[i] === "'") {
        return { next: i, closed: true };
      }
      i++;
    }
    return { next: start, closed: false };
  };

  for (let i = 0; i < input.length; i++) {
    const verbatim = input[i] === '@' && input[i + 1] === "'";
    if (verbatim || input[i] === "'") {
      const quoted = consumeQuoted(i, i + (verbatim ? 2 : 1));
      if (!quoted.closed) {
        code += input.slice(i);
        break;
      }
      i = quoted.next;
      continue;
    }
    if (input[i] === '[' && (input[i + 1] === "'" || input[i + 1] === '"')) {
      const quote = input[i + 1];
      const start = i;
      i += 2;
      let closed = false;
      while (i < input.length) {
        if (quote === "'" && input[i] === "'" && input[i + 1] === "'") {
          i += 2;
          continue;
        }
        if (input[i] === ']' && input[i + 1] === ']') {
          i += 2;
          continue;
        }
        if (input[i] === quote && input[i + 1] === ']') {
          closed = true;
          i += 1;
          break;
        }
        i++;
      }
      if (!closed) {
        code += input.slice(start);
        break;
      }
      continue;
    }
    if (input[i] === '"') {
      const start = i;
      i++;
      let closed = false;
      while (i < input.length) {
        if (input[i] === '"' && input[i + 1] === '"') {
          i += 2;
          continue;
        }
        if (input[i] === '"') {
          closed = true;
          break;
        }
        i++;
      }
      if (!closed) {
        code += input.slice(start);
        break;
      }
      continue;
    }
    code += input[i];
  }
  return code;
}

function expectInjectedTableStaysData(query: string) {
  expect(query).toContain('Logs');
  expect(kustoOutsideLiterals(query)).not.toContain(INJECTED_TABLE);
}

function logsBuilder(partial: Partial<BuilderQueryExpression>): BuilderQueryExpression {
  const timeFilter: BuilderQueryExpression['timeFilter'] = {
    type: BuilderQueryEditorExpressionType.And,
    expressions: [
      {
        type: BuilderQueryEditorExpressionType.Or,
        expressions: [
          {
            type: BuilderQueryEditorExpressionType.Operator,
            operator: { name: '$__timeFilter', value: 'TimeGenerated' },
            property: { name: 'TimeGenerated', type: BuilderQueryEditorPropertyType.Datetime },
          },
        ],
      },
    ],
  };
  return {
    from: {
      type: BuilderQueryEditorExpressionType.Property,
      property: { type: BuilderQueryEditorPropertyType.String, name: 'Logs' },
    },
    timeFilter,
    ...partial,
  } as BuilderQueryExpression;
}

function datasourceWith(replace: TemplateSrv['replace']) {
  const templateSrv: TemplateSrv = {
    replace,
    getVariables: () => [],
    containsTemplate: () => false,
    updateTimeRange: () => undefined,
  };
  return new AzureLogAnalyticsDatasource(createMockInstanceSetttings(), templateSrv);
}

function runQuery(kusto: string, replace: TemplateSrv['replace'], scopedVars: ScopedVars): string {
  const executed = datasourceWith(replace).applyTemplateVariables(
    {
      refId: 'A',
      queryType: AzureQueryType.LogAnalytics,
      azureLogAnalytics: { query: kusto, resources: [WORKSPACE] },
    },
    scopedVars
  );
  return executed.azureLogAnalytics?.query ?? '';
}

/**
 * Dashboard scenes path. TemplateSrv.replace delegates to sceneGraph.interpolate when
 * scopedVars carries __sceneObject, and applyTemplateVariables passes interpolateVariable
 * as the formatter.
 */
function sceneTemplateReplace(target: string | undefined, scopedVars?: ScopedVars, format?: string | Function): string {
  const sceneObject = scopedVars?.__sceneObject?.value?.valueOf() as SceneObject;
  return sceneGraph.interpolate(sceneObject, target, scopedVars, format as never);
}

function textBoxScene(name: string, payload: string): EmbeddedScene {
  const variable = new TextBoxVariable({ name, value: 'Level' });
  const scene = new EmbeddedScene({
    $variables: new SceneVariableSet({ variables: [variable] }),
    body: new SceneFlexLayout({ children: [] }),
  });
  variable.updateFromUrl({ [`var-${name}`]: payload });
  return scene;
}

function executedFromTextBox(kusto: string, name: string, payload: string): string {
  const scene = textBoxScene(name, payload);
  return runQuery(kusto, sceneTemplateReplace, { __sceneObject: { value: scene } });
}

/**
 * Legacy TemplateSrv.replace path used when no scene is active: the variable's current
 * value is passed through formatVariableValue, which calls the datasource formatter.
 */
function executedFromLegacyVariable(
  kusto: string,
  name: string,
  payload: string,
  variable: { multi?: boolean; includeAll?: boolean; allValue?: string | null; value?: string | string[] }
): string {
  const currentValue = variable.value ?? payload;
  const model = {
    name,
    type: 'custom',
    multi: variable.multi ?? false,
    includeAll: variable.includeAll ?? false,
    allValue: variable.allValue,
    current: { value: currentValue, text: currentValue },
  };
  const replace: TemplateSrv['replace'] = (target, _scopedVars, format) => {
    variableRegex.lastIndex = 0;
    return (target ?? '').replace(variableRegex, (match, var1, var2, fmt2, var3, _fieldPath, fmt3) => {
      const variableName = var1 || var2 || var3;
      const fmt = fmt2 || fmt3 || format;
      if (variableName !== name) {
        return match;
      }
      return formatVariableValue(model.current.value, fmt, model, model.current.text);
    });
  };
  return runQuery(kusto, replace, {});
}

async function executedFromCustomVariableUrl(
  kusto: string,
  name: string,
  payload: string,
  isMulti = false
): Promise<string> {
  const variable = new CustomVariable({
    name,
    query: 'Level',
    value: 'Level',
    text: 'Level',
    isMulti,
    options: [{ label: 'Level', value: 'Level' }],
  });
  // URL sync runs before the variable is activated, which is what keeps a value that is not one of the options.
  const urlSync = (variable as unknown as { _urlSync: { updateFromUrl: (values: Record<string, string>) => void } })
    ._urlSync;
  urlSync.updateFromUrl({ [`var-${name}`]: payload });
  const scene = new EmbeddedScene({
    $variables: new SceneVariableSet({ variables: [variable] }),
    body: new SceneFlexLayout({ children: [] }),
  });
  if (!variable.isActive) {
    await firstValueFrom(variable.validateAndUpdate());
  }
  expect(variable.state.value).toBe(payload);
  return runQuery(kusto, sceneTemplateReplace, { __sceneObject: { value: scene } });
}

describe('Azure Monitor logs builder variable substitution', () => {
  describe('group by identifier', () => {
    function groupByQuery(name: string) {
      return AzureMonitorKustoQueryBuilder.toQuery(
        logsBuilder({
          groupBy: {
            type: BuilderQueryEditorExpressionType.Group_by,
            expressions: [
              {
                type: BuilderQueryEditorExpressionType.Group_by,
                property: { name, type: BuilderQueryEditorPropertyType.String },
              },
            ],
          },
          reduce: {
            type: BuilderQueryEditorExpressionType.Reduce,
            expressions: [
              { reduce: { name: 'count' }, property: { name: '', type: BuilderQueryEditorPropertyType.String } },
            ],
          },
        })
      );
    }

    it('keeps a single-value text box variable inside the group-by identifier on the scenes path', () => {
      for (const payload of [IDENTIFIER_PAYLOAD, BRACKET_PAYLOAD]) {
        expectInjectedTableStaysData(executedFromTextBox(groupByQuery('$groupby'), 'groupby', payload));
      }
    });

    it('keeps a single-value variable inside the group-by identifier on the legacy formatter path', () => {
      for (const payload of [IDENTIFIER_PAYLOAD, BRACKET_PAYLOAD]) {
        expectInjectedTableStaysData(executedFromLegacyVariable(groupByQuery('$groupby'), 'groupby', payload, {}));
      }
    });

    it('keeps a custom variable set from the dashboard URL inside the group-by identifier', async () => {
      for (const payload of [IDENTIFIER_PAYLOAD, BRACKET_PAYLOAD]) {
        expectInjectedTableStaysData(await executedFromCustomVariableUrl(groupByQuery('$groupby'), 'groupby', payload));
      }
    });

    it('keeps a multi-value variable from breaking out of the group-by identifier', () => {
      for (const payload of [IDENTIFIER_PAYLOAD, BRACKET_PAYLOAD]) {
        expectInjectedTableStaysData(
          executedFromLegacyVariable(groupByQuery('$groupby'), 'groupby', payload, {
            multi: true,
            value: [payload],
          })
        );
      }
    });

    it('stores a custom group-by value and does not let that variable change the statement', async () => {
      const onChange = jest.fn();
      render(
        <GroupByItem
          groupBy={
            {
              type: BuilderQueryEditorExpressionType.Group_by,
              property: { name: '', type: BuilderQueryEditorPropertyType.String },
            } as BuilderQueryEditorGroupByExpression
          }
          columns={[{ label: 'Level', value: 'Level' }]}
          templateVariableOptions={{ label: '$groupby', value: '$groupby' }}
          onChange={onChange}
          onDelete={jest.fn()}
        />
      );

      await userEvent.click(screen.getByLabelText('Column'));
      await userEvent.click(await screen.findByText('$groupby'));

      const stored = onChange.mock.calls[0][0] as BuilderQueryEditorGroupByExpression;
      expect(stored.property?.name).toBe('$groupby');
      for (const payload of [IDENTIFIER_PAYLOAD, BRACKET_PAYLOAD]) {
        expectInjectedTableStaysData(
          executedFromTextBox(groupByQuery(stored.property?.name ?? ''), 'groupby', payload)
        );
      }
    });
  });

  describe('filter and fuzzy values', () => {
    function whereValueQuery(value: string) {
      return AzureMonitorKustoQueryBuilder.toQuery(
        logsBuilder({
          where: {
            type: BuilderQueryEditorExpressionType.And,
            expressions: [
              {
                type: BuilderQueryEditorExpressionType.Or,
                expressions: [
                  {
                    type: BuilderQueryEditorExpressionType.Operator,
                    property: { name: 'Level', type: BuilderQueryEditorPropertyType.String },
                    operator: { name: '==', value },
                  },
                ],
              },
            ],
          },
        })
      );
    }

    it('escapes a single-value variable inside a filter string after substitution on the scenes path', () => {
      expectInjectedTableStaysData(executedFromTextBox(whereValueQuery('$level'), 'level', STRING_PAYLOAD));
    });

    it('escapes a single-value variable inside a filter string after substitution on the legacy formatter path', () => {
      expectInjectedTableStaysData(executedFromLegacyVariable(whereValueQuery('$level'), 'level', STRING_PAYLOAD, {}));
    });

    it('escapes a fuzzy-search term typed as a variable', async () => {
      const buildAndUpdateQuery = jest.fn();
      const query = {
        refId: 'A',
        azureLogAnalytics: { builderQuery: logsBuilder({}) },
      } as AzureMonitorQuery;
      render(
        <FuzzySearch
          query={query}
          allColumns={[{ name: 'Message', type: 'string' }]}
          buildAndUpdateQuery={buildAndUpdateQuery}
          templateVariableOptions={{ label: '$term', value: '$term' }}
        />
      );

      await userEvent.click(screen.getByRole('button', { name: 'Add fuzzy search' }));
      await userEvent.type(screen.getByPlaceholderText('Enter search term'), '$term');

      const fuzzySearch = buildAndUpdateQuery.mock.calls.at(-1)?.[0].fuzzySearch;
      const kusto = AzureMonitorKustoQueryBuilder.toQuery(
        logsBuilder({ fuzzySearch: { expressions: fuzzySearch, type: BuilderQueryEditorExpressionType.And } })
      );
      expectInjectedTableStaysData(executedFromTextBox(kusto, 'term', STRING_PAYLOAD));
    });
  });

  describe('other builder identifiers substituted as raw single values', () => {
    const cases: Array<{ name: string; build: (placeholder: string) => string }> = [
      {
        name: 'project column',
        build: (placeholder) =>
          AzureMonitorKustoQueryBuilder.toQuery(
            logsBuilder({ columns: { columns: [placeholder], type: BuilderQueryEditorExpressionType.Property } })
          ),
      },
      {
        name: 'order by column',
        build: (placeholder) =>
          AzureMonitorKustoQueryBuilder.toQuery(
            logsBuilder({
              orderBy: {
                type: BuilderQueryEditorExpressionType.Order_by,
                expressions: [
                  {
                    type: BuilderQueryEditorExpressionType.Order_by,
                    property: { name: placeholder, type: BuilderQueryEditorPropertyType.String },
                    order: 'desc',
                  },
                ],
              },
            })
          ),
      },
      {
        name: 'filter column',
        build: (placeholder) =>
          AzureMonitorKustoQueryBuilder.toQuery(
            logsBuilder({
              where: {
                type: BuilderQueryEditorExpressionType.And,
                expressions: [
                  {
                    type: BuilderQueryEditorExpressionType.Or,
                    expressions: [
                      {
                        type: BuilderQueryEditorExpressionType.Operator,
                        property: { name: placeholder, type: BuilderQueryEditorPropertyType.String },
                        operator: { name: '==', value: 'Error' },
                      },
                    ],
                  },
                ],
              },
            })
          ),
      },
      {
        name: 'aggregation column',
        build: (placeholder) =>
          AzureMonitorKustoQueryBuilder.toQuery(
            logsBuilder({
              reduce: {
                type: BuilderQueryEditorExpressionType.Reduce,
                expressions: [
                  {
                    reduce: { name: 'avg' },
                    property: { name: placeholder, type: BuilderQueryEditorPropertyType.String },
                  },
                ],
              },
            })
          ),
      },
      {
        name: 'percentile column',
        build: (placeholder) =>
          AzureMonitorKustoQueryBuilder.toQuery(
            logsBuilder({
              reduce: {
                type: BuilderQueryEditorExpressionType.Reduce,
                expressions: [
                  {
                    reduce: { name: 'percentile' },
                    parameters: [{ value: '95' }, { value: placeholder }],
                  },
                ],
              },
            })
          ),
      },
    ];

    it.each(cases)('keeps a variable used as a $name inside the statement', ({ build }) => {
      const kusto = build('$col');
      expectInjectedTableStaysData(executedFromTextBox(kusto, 'col', `Duration) | union ${INJECTED_TABLE} //`));
      expectInjectedTableStaysData(
        executedFromLegacyVariable(kusto, 'col', `Duration) | union ${INJECTED_TABLE} //`, {})
      );
    });
  });
});
