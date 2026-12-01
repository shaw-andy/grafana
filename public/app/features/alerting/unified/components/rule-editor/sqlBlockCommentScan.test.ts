import { of } from 'rxjs';

import { getDefaultRelativeTimeRange } from '@grafana/data';
import { ExpressionDatasourceRef } from '@grafana/runtime/internal';
import { type BackendSrv } from 'app/core/services/backend_srv';
import { ExpressionDatasourceUID, type ExpressionQuery, ExpressionQueryType } from 'app/features/expressions/types';
import { type AlertQuery } from 'app/types/unified-alerting-dto';

import { AlertingQueryRunner } from '../../state/AlertingQueryRunner';

import { createDAGFromQueriesSafe, createDagFromQueries, parseRefsFromSqlExpression } from './dag';
import {
  type QueriesAndExpressionsState,
  queriesAndExpressionsReducer,
  updateExpression,
} from './query-and-alert-condition/reducer';
import { getThresholdsForQueries } from './util';

/**
 * Each `/*a` is an unclosed block-comment opener. The comment matcher retries from every opener
 * when no closer exists, so time grows with the square of this count. A single forward scan of the
 * same string stays under the budget below.
 */
const UNCLOSED_OPENERS = 60_000;
const PARSE_BUDGET_MS = 300;

const unclosedCommentExpression = '/*a'.repeat(UNCLOSED_OPENERS);
const closedCommentExpression = `${'/*a*/'.repeat(UNCLOSED_OPENERS)} SELECT * FROM visible_table`;

function sqlExpression(refId: string, expression: string): AlertQuery<ExpressionQuery> {
  return {
    refId,
    datasourceUid: ExpressionDatasourceUID,
    queryType: '',
    relativeTimeRange: getDefaultRelativeTimeRange(),
    model: {
      refId,
      type: ExpressionQueryType.sql,
      datasource: ExpressionDatasourceRef,
      expression,
    },
  };
}

function dataQuery(refId: string): AlertQuery {
  return {
    refId,
    datasourceUid: 'ds-uid',
    queryType: '',
    relativeTimeRange: { from: 900, to: 1000 },
    model: { refId },
  };
}

function classicCondition(refId: string, inputRefId: string): AlertQuery<ExpressionQuery> {
  return {
    refId,
    datasourceUid: ExpressionDatasourceUID,
    queryType: '',
    relativeTimeRange: getDefaultRelativeTimeRange(),
    model: {
      refId,
      type: ExpressionQueryType.classic,
      datasource: ExpressionDatasourceRef,
      expression: '',
      conditions: [
        {
          type: 'query',
          evaluator: { params: [0], type: 'gt' },
          operator: { type: 'and' },
          query: { params: [inputRefId] },
          reducer: { params: [], type: 'last' },
        },
      ],
    },
  };
}

describe('SQL block comment scan', () => {
  jest.setTimeout(20_000);

  it('strips closed block comments and still returns the table the query reads', () => {
    const started = performance.now();
    const refs = parseRefsFromSqlExpression(closedCommentExpression);

    expect(refs).toEqual(['visible_table']);
    expect(performance.now() - started).toBeLessThan(PARSE_BUDGET_MS);
  });

  it('finishes an expression of repeated unclosed comment openers within the budget', () => {
    const started = performance.now();
    const refs = parseRefsFromSqlExpression(unclosedCommentExpression);

    expect(refs).toEqual([]);
    expect(performance.now() - started).toBeLessThan(PARSE_BUDGET_MS);
  });

  it('builds the query graph for an unclosed SQL comment within the budget', () => {
    const queries = [dataQuery('A'), sqlExpression('B', unclosedCommentExpression)];
    const started = performance.now();
    const graph = createDagFromQueries(queries);

    expect(Object.keys(graph.nodes).sort()).toEqual(['A', 'B']);
    expect(graph.getNode('B')?.inputEdges).toEqual([]);
    expect(performance.now() - started).toBeLessThan(PARSE_BUDGET_MS);
  });

  it('builds the safe query graph for an unclosed SQL comment within the budget', () => {
    const queries = [sqlExpression('B', unclosedCommentExpression)];
    const started = performance.now();
    const [graph, errors] = createDAGFromQueriesSafe(queries);

    expect(errors).toEqual([]);
    expect(Object.keys(graph.nodes)).toEqual(['B']);
    expect(performance.now() - started).toBeLessThan(PARSE_BUDGET_MS);
  });

  it('derives threshold steps while an unclosed SQL comment is in the same rule', () => {
    const queries = [dataQuery('A'), sqlExpression('B', unclosedCommentExpression), classicCondition('C', 'A')];
    const started = performance.now();
    const thresholds = getThresholdsForQueries(queries, 'C');

    expect(thresholds.A?.config.steps.map((step) => step.value)).toEqual([Number.NEGATIVE_INFINITY, 0]);
    expect(performance.now() - started).toBeLessThan(PARSE_BUDGET_MS);
  });

  it('updates a resample expression while an unclosed SQL comment is stored on the rule', () => {
    const resample: AlertQuery<ExpressionQuery> = {
      refId: 'C',
      datasourceUid: ExpressionDatasourceUID,
      queryType: '',
      relativeTimeRange: { from: 1, to: 2 },
      model: {
        refId: 'C',
        type: ExpressionQueryType.resample,
        datasource: ExpressionDatasourceRef,
        expression: 'A',
        window: '10s',
      },
    };
    const state: QueriesAndExpressionsState = {
      queries: [dataQuery('A'), sqlExpression('B', unclosedCommentExpression), resample],
    };

    const started = performance.now();
    const next = queriesAndExpressionsReducer(state, updateExpression(resample.model));
    const updated = next.queries.find((query) => query.refId === 'C');

    expect(updated?.relativeTimeRange).toEqual({ from: 900, to: 1000 });
    expect(performance.now() - started).toBeLessThan(PARSE_BUDGET_MS);
  });

  it('prepares an alert query whose SQL expression is repeated unclosed comment openers', async () => {
    const runner = new AlertingQueryRunner({ fetch: () => of() } as unknown as BackendSrv);
    const queries = [sqlExpression('B', unclosedCommentExpression)];

    const started = performance.now();
    const prepared = await runner.prepareQueries(queries);

    expect(prepared.map((query) => query.refId)).toEqual(['B']);
    expect(prepared[0]?.model).toMatchObject({ expression: unclosedCommentExpression });
    expect(performance.now() - started).toBeLessThan(PARSE_BUDGET_MS);
  });
});
