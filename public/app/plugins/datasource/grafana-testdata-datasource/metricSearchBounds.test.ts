import { lastValueFrom } from 'rxjs';

import { type DataQueryRequest, type DataSourceInstanceSettings } from '@grafana/data';
import { type TemplateSrv } from '@grafana/runtime';

import { type TestDataDataQuery, TestDataQueryType } from './dataquery';
import { TestDataDataSource } from './datasource';
import { queryMetricTree } from './metricTree';
import { TestDataVariableSupport } from './variables';

// Same expression as variable replacement in Grafana core and in @grafana/scenes 8.18.3.
// A saved TestData query with no $ / [[ ]] / ${} references is passed through unchanged.
const variableRegex =
  /\$(\w+)|\[\[(\w+?)(?::(\w+))?\]\]|\${(\w+)((?:\.[^:^{}\[\]]+|\["[^"]*"\]|\['[^']*'\]|\[[^\]"']*\])*)(?::([^}]+))?}/g;

const GROUPS = 5;
const ALTERNATIVES = 12;
// Tree build plus a non-multiplying search stays well under this. The delay on the
// datasource observable is included for the panel and variable runners.
const MAX_SEARCH_MS = 1000;

function explosiveQuery(): string {
  const group = '{' + Array.from({ length: ALTERNATIVES }, () => '*').join(',') + '}';
  return Array.from({ length: GROUPS }, () => group).join('.');
}

function interpolateSavedQuery(target?: string): string {
  if (!target) {
    return target ?? '';
  }
  variableRegex.lastIndex = 0;
  return target.replace(variableRegex, (match) => match);
}

function templateSrv(): TemplateSrv {
  return {
    getVariables: () => [],
    containsTemplate: (target?: string) => {
      variableRegex.lastIndex = 0;
      return variableRegex.test(target ?? '');
    },
    updateTimeRange: () => undefined,
    replace: (target?: string) => interpolateSavedQuery(target),
  } as TemplateSrv;
}

function assertBounded(started: number, length: number) {
  expect(performance.now() - started).toBeLessThan(MAX_SEARCH_MS);
  expect(length).toBeLessThan(ALTERNATIVES ** GROUPS);
}

describe('TestData metric search bounds', () => {
  const query = explosiveQuery();

  it('does not multiply brace-separated star lists across path segments', () => {
    const started = performance.now();
    let length = 0;
    try {
      length = queryMetricTree(query).length;
    } catch {
      expect(performance.now() - started).toBeLessThan(MAX_SEARCH_MS);
      return;
    }
    assertBounded(started, length);
  });

  it('does not hang a viewer when a panel variables-query search runs', async () => {
    const ds = new TestDataDataSource(
      { type: 'grafana-testdata-datasource', uid: 'testdata', name: 'TestData' } as DataSourceInstanceSettings,
      templateSrv()
    );
    const request = {
      targets: [
        {
          refId: 'A',
          scenarioId: TestDataQueryType.VariablesQuery,
          stringInput: query,
        },
      ],
      scopedVars: {},
    } as DataQueryRequest<TestDataDataQuery>;

    const started = performance.now();
    let length = 0;
    try {
      const response = await lastValueFrom(ds.query(request));
      length = response.data[0]?.length ?? 0;
    } catch {
      expect(performance.now() - started).toBeLessThan(MAX_SEARCH_MS);
      return;
    }
    assertBounded(started, length);
  });

  it('does not hang a viewer when a dashboard query variable runs the same search', async () => {
    const ds = new TestDataDataSource(
      { type: 'grafana-testdata-datasource', uid: 'testdata', name: 'TestData' } as DataSourceInstanceSettings,
      templateSrv()
    );
    const variableSupport = ds.variables as TestDataVariableSupport;
    const target = variableSupport.toDataQuery({ refId: 'TestDataDataSource-QueryVariable', query });
    const request = {
      targets: [target],
      scopedVars: {},
    } as DataQueryRequest<TestDataDataQuery>;

    const started = performance.now();
    let length = 0;
    try {
      const response = await lastValueFrom(ds.query(request));
      length = response.data[0]?.length ?? 0;
    } catch {
      expect(performance.now() - started).toBeLessThan(MAX_SEARCH_MS);
      return;
    }
    assertBounded(started, length);
  });
});
