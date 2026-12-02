import {
  type BuilderQueryEditorWhereExpression,
  type BuilderQueryEditorWhereExpressionArray,
  type BuilderQueryEditorWhereExpressionItems,
  type BuilderQueryExpression,
} from '../../dataquery.gen';
import { isKustoEntityName, kustoIdentifier, kustoString } from '../../utils/kusto';

const COMPARISON_OPERATORS = new Set([
  '==',
  '!=',
  '>',
  '<',
  '>=',
  '<=',
  'contains',
  '!contains',
  'startswith',
  'endswith',
  'has',
  'between',
]);

const FUNCTION_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

const columnRef = (name: string) => (name === '*' ? name : kustoIdentifier(name));

const isNestedExpression = (
  exp: BuilderQueryEditorWhereExpression | BuilderQueryEditorWhereExpressionItems
): exp is BuilderQueryEditorWhereExpressionItems =>
  'operator' in exp &&
  'property' in exp &&
  typeof exp.operator?.name === 'string' &&
  typeof exp.property?.name === 'string';

const buildCondition = (
  exp: BuilderQueryEditorWhereExpression | BuilderQueryEditorWhereExpressionItems
): string | undefined => {
  if ('expressions' in exp && Array.isArray(exp.expressions)) {
    const isGroupOfFilters = exp.expressions.every((e) => 'operator' in e && 'property' in e);

    const nested = exp.expressions.map(buildCondition).filter((c): c is string => Boolean(c));

    if (nested.length === 0) {
      return;
    }

    const joiner = isGroupOfFilters ? ' or ' : ' and ';
    const joined = nested.join(joiner);

    return nested.length > 1 ? `(${joined})` : joined;
  }

  if (isNestedExpression(exp)) {
    const { name: op, value } = exp.operator;
    const { name: prop } = exp.property;
    if (op === '$__timeFilter') {
      return isKustoEntityName(prop) ? `$__timeFilter(${prop})` : '$__timeFilter()';
    }
    if (!COMPARISON_OPERATORS.has(op)) {
      return;
    }
    return `${columnRef(prop)} ${op} ${kustoString(String(value))}`;
  }

  return;
};

const appendWhere = (
  phrases: string[],
  timeFilter?: BuilderQueryEditorWhereExpressionArray,
  fuzzySearch?: BuilderQueryEditorWhereExpressionArray,
  where?: BuilderQueryEditorWhereExpressionArray
): void => {
  const groups = [timeFilter, fuzzySearch, where];

  groups.forEach((group) => {
    group?.expressions.forEach((exp) => {
      const condition = buildCondition(exp);
      if (condition) {
        phrases.push(`where ${condition}`);
      }
    });
  });
};

const appendProject = (builderQuery: BuilderQueryExpression, phrases: string[]) => {
  const selectedColumns = builderQuery.columns?.columns || [];
  if (selectedColumns.length > 0 && selectedColumns[0] !== '__all_columns__') {
    phrases.push(`project ${selectedColumns.map(kustoIdentifier).join(', ')}`);
  }
};

const appendSummarize = (builderQuery: BuilderQueryExpression, phrases: string[]) => {
  const summarizeAlreadyAdded = phrases.some((phrase) => phrase.startsWith('summarize'));
  if (summarizeAlreadyAdded) {
    return;
  }

  const reduceExprs = builderQuery.reduce?.expressions ?? [];
  const groupBy =
    builderQuery.groupBy?.expressions
      ?.map((exp) => exp.property?.name)
      .filter((name): name is string => Boolean(name))
      .map(kustoIdentifier) ?? [];

  const summarizeParts = reduceExprs
    .map((expr) => {
      if (!expr.reduce?.name || !FUNCTION_NAME.test(expr.reduce.name)) {
        return;
      }

      const func = expr.reduce.name;

      if (func === 'percentile') {
        const percentileValue = Number(expr.parameters?.[0]?.value);
        const column = expr.parameters?.[1]?.value ?? expr.property?.name ?? '';
        return column && Number.isFinite(percentileValue)
          ? `percentile(${kustoIdentifier(column)},${percentileValue})`
          : null;
      }

      const column = expr.property?.name ?? '';
      return func === 'count' ? 'count()' : column ? `${func}(${kustoIdentifier(column)})` : func;
    })
    .filter(Boolean);

  if (summarizeParts.length === 0 && groupBy.length === 0) {
    return;
  }

  const summarizeClause =
    summarizeParts.length > 0
      ? `summarize ${summarizeParts.join(', ')}${groupBy.length > 0 ? ` by ${groupBy.join(', ')}` : ''}`
      : `summarize by ${groupBy.join(', ')}`;

  phrases.push(summarizeClause);
};

const appendOrderBy = (builderQuery: BuilderQueryExpression, phrases: string[]) => {
  const orderBy = builderQuery.orderBy?.expressions || [];
  if (!orderBy.length) {
    return;
  }

  const clauses = orderBy
    .filter((order) => order.property?.name)
    .map((order) => {
      const direction = order.order === 'asc' || order.order === 'desc' ? ` ${order.order}` : '';
      return `${kustoIdentifier(order.property.name)}${direction}`;
    });
  if (clauses.length > 0) {
    phrases.push(`order by ${clauses.join(', ')}`);
  }
};

const appendLimit = (builderQuery: BuilderQueryExpression, phrases: string[]) => {
  const limit = Math.floor(Number(builderQuery.limit));
  if (Number.isFinite(limit) && limit > 0) {
    phrases.push(`limit ${limit}`);
  }
};

const toQuery = (builderQuery: BuilderQueryExpression): string => {
  const { from, timeFilter, fuzzySearch, where } = builderQuery;
  if (!from?.property?.name) {
    return '';
  }

  const phrases: string[] = [];
  phrases.push(kustoIdentifier(from.property.name));

  appendWhere(phrases, timeFilter, fuzzySearch, where);
  appendProject(builderQuery, phrases);
  appendSummarize(builderQuery, phrases);
  appendOrderBy(builderQuery, phrases);
  appendLimit(builderQuery, phrases);

  return phrases.join('\n| ');
};

export const AzureMonitorKustoQueryBuilder = {
  toQuery,
};
