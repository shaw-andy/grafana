import { stringToJsRegex, VariableSort } from '@grafana/data';

import TimeSeries from 'app/core/time_series2';
import { fieldExtractors } from 'app/features/transformers/extractFields/fieldExtractors';
import { FieldExtractorID } from 'app/features/transformers/extractFields/types';
import {
  createDataSourceOptions,
  dataSourceVariableReducer,
  initialDataSourceVariableModelState,
} from 'app/features/variables/datasource/reducer';
import { metricNamesToVariableValues } from 'app/features/variables/query/reducer';

export const SUBJECT_A_COUNT = 30;

export function evilSubject(): string {
  return `${'a'.repeat(SUBJECT_A_COUNT)}!`;
}

const NESTED_PLAIN = '(a+)+$';
const NESTED_SLASH = '/(a+)+$/';

export interface AppRegexCaseDetail {
  threw: boolean;
  optionText?: string;
  optionCount?: number;
  linesShown?: boolean;
  extracted?: boolean;
}

function runQueryVariable(pattern: string, value: string): AppRegexCaseDetail {
  const options = metricNamesToVariableValues(pattern, VariableSort.disabled, [{ text: value, value }]);
  return {
    threw: false,
    optionCount: options.length,
    optionText: options[0]?.text === undefined ? undefined : String(options[0].text),
  };
}

function runExtract(pattern: string, value: string): AppRegexCaseDetail {
  const parser = fieldExtractors.get(FieldExtractorID.RegExp).getParser({ regExp: pattern, source: 'line' });
  const extracted = parser(value);
  return { threw: false, extracted: extracted != null };
}

function runSeriesOverride(pattern: string, alias: string): AppRegexCaseDetail {
  const series = new TimeSeries({ alias, datapoints: [] });
  series.applySeriesOverrides([{ alias: pattern, lines: true }]);
  return { threw: false, linesShown: Boolean(series.lines?.show) };
}

function runDatasourceVariable(pattern: string, name: string): AppRegexCaseDetail {
  const id = 'ds';
  const state = {
    [id]: {
      ...initialDataSourceVariableModelState,
      id,
      name: 'datasource',
      type: 'datasource' as const,
      query: 'prometheus',
    },
  };
  const next = dataSourceVariableReducer(
    state,
    createDataSourceOptions({
      type: 'datasource',
      id,
      data: {
        regex: stringToJsRegex(pattern),
        sources: [
          {
            name,
            uid: 'prom',
            isDefault: false,
            meta: { id: 'prometheus' },
          } as never,
        ],
      },
    })
  );
  const options = next[id]?.options ?? [];
  return {
    threw: false,
    optionCount: options.length,
    optionText: options[0] ? String(options[0].text) : undefined,
  };
}

function settle(run: () => AppRegexCaseDetail): AppRegexCaseDetail {
  try {
    return run();
  } catch (error) {
    return { threw: true, optionText: error instanceof Error ? error.message : String(error) };
  }
}

export function runUnboundedRegexAppCase(id: string): AppRegexCaseDetail {
  const subject = evilSubject();
  switch (id) {
    case 'query-variable-plain-still-captures':
      return settle(() => runQueryVariable('server-(.*)', 'server-db'));
    case 'query-variable-nested-plain':
      return settle(() => runQueryVariable(NESTED_PLAIN, subject));
    case 'query-variable-nested-slash':
      return settle(() => runQueryVariable(NESTED_SLASH, subject));
    case 'extract-fields-nested-slash':
      return settle(() => runExtract(NESTED_SLASH, subject));
    case 'series-override-nested-slash':
      return settle(() => runSeriesOverride(NESTED_SLASH, subject));
    case 'series-override-plain-still-matches':
      return settle(() => runSeriesOverride('/cpu/', 'cpu'));
    case 'datasource-variable-nested-plain':
      return settle(() => runDatasourceVariable(NESTED_PLAIN, subject));
    case 'datasource-variable-nested-slash':
      return settle(() => runDatasourceVariable(NESTED_SLASH, subject));
    default:
      throw new Error(`unknown regex case ${id}`);
  }
}
