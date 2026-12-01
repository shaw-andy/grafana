import { ExpressionDatasourceRef } from '@grafana/runtime/internal';
import { ExpressionQueryType } from 'app/features/expressions/types';
import { type AlertQuery } from 'app/types/unified-alerting-dto';

import { createDAGFromQueriesSafe, parseRefsFromSqlExpression } from './dag';
import { getThresholdsForQueries } from './util';

// Whitespace is collapsed before the matchers run, so a stored run of spaces never
// reaches them. Empty block comments are stripped afterwards and leave one space each,
// which is the run the FROM and WITH matchers rescan.
const emptyBlockComment = ' /**/';

function fromExpression(comments: number): string {
  return `from A${emptyBlockComment.repeat(comments)}`;
}

function withExpression(comments: number): string {
  return `with A${emptyBlockComment.repeat(comments)}`;
}

function elapsed(run: () => void): number {
  const start = performance.now();
  run();
  return performance.now() - start;
}

// Four times the input must stay well under sixteen times the time. The additive
// slack covers timer noise once a linear scan makes both sides cheap.
function expectLinear(smallMs: number, largeMs: number) {
  expect(largeMs).toBeLessThan(smallMs * 8 + 50);
}

const smallComments = 12_000;
const largeComments = 48_000;

function ruleQueries(expression: string): AlertQuery[] {
  return [
    {
      refId: 'A',
      datasourceUid: 'prom',
      queryType: '',
      relativeTimeRange: { from: 600, to: 0 },
      model: {
        refId: 'A',
        datasource: { type: 'prometheus', uid: 'prom' },
      },
    },
    {
      refId: 'B',
      datasourceUid: ExpressionDatasourceRef.uid,
      queryType: '',
      model: {
        refId: 'B',
        type: ExpressionQueryType.sql,
        datasource: ExpressionDatasourceRef,
        expression,
      },
    },
    {
      refId: 'C',
      datasourceUid: ExpressionDatasourceRef.uid,
      queryType: '',
      model: {
        refId: 'C',
        type: ExpressionQueryType.threshold,
        datasource: ExpressionDatasourceRef,
        expression: 'A',
        conditions: [
          {
            type: 'query',
            evaluator: { params: [0], type: 'gt' },
            operator: { type: 'and' },
            query: { params: ['A'] },
            reducer: { params: [], type: 'last' },
          },
        ],
      },
    },
  ];
}

describe('SQL expression ref parsing', () => {
  beforeAll(() => {
    parseRefsFromSqlExpression(fromExpression(200));
    parseRefsFromSqlExpression(withExpression(200));
  });

  it('reads a short FROM clause that contains empty block comments', () => {
    expect(parseRefsFromSqlExpression(fromExpression(4))).toEqual(['A']);
  });

  it('finishes a FROM clause followed by thousands of empty block comments in linear time', () => {
    const smallMs = elapsed(() => {
      parseRefsFromSqlExpression(fromExpression(smallComments));
    });
    const largeMs = elapsed(() => {
      parseRefsFromSqlExpression(fromExpression(largeComments));
    });

    expectLinear(smallMs, largeMs);
  }, 20_000);

  it('finishes a WITH clause followed by thousands of empty block comments in linear time', () => {
    const smallMs = elapsed(() => {
      parseRefsFromSqlExpression(withExpression(smallComments));
    });
    const largeMs = elapsed(() => {
      parseRefsFromSqlExpression(withExpression(largeComments));
    });

    expectLinear(smallMs, largeMs);
  }, 20_000);

  it('builds threshold metadata for a rule whose SQL expression is a long FROM comment run in linear time', () => {
    const smallMs = elapsed(() => {
      getThresholdsForQueries(ruleQueries(fromExpression(smallComments)), 'C');
    });
    const largeMs = elapsed(() => {
      getThresholdsForQueries(ruleQueries(fromExpression(largeComments)), 'C');
    });

    expectLinear(smallMs, largeMs);
  }, 20_000);

  it('builds the query graph for that rule in linear time', () => {
    const smallMs = elapsed(() => {
      createDAGFromQueriesSafe(ruleQueries(fromExpression(smallComments)));
    });
    const largeMs = elapsed(() => {
      createDAGFromQueriesSafe(ruleQueries(fromExpression(largeComments)));
    });

    expectLinear(smallMs, largeMs);
  }, 20_000);
});
