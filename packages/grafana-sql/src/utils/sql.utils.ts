import { type SelectableValue, toOption } from '@grafana/data';

import {
  QueryEditorExpressionType,
  type QueryEditorFunctionExpression,
  type QueryEditorFunctionParameterExpression,
  type QueryEditorGroupByExpression,
  type QueryEditorPropertyExpression,
  QueryEditorPropertyType,
} from '../expressions';
import { type SQLExpression } from '../types';

import { isTemplateVariable } from './interpolateSql';

/**
 * Returns the alias as the user entered it. Older builder versions saved aliases already wrapped
 * in double quotes, without escaping, so that wrapper is removed.
 */
export function getRawColumnAlias(alias: string): string {
  if (alias.length >= 2 && alias.startsWith('"') && alias.endsWith('"')) {
    return alias.slice(1, -1);
  }
  return alias;
}

/**
 * A lone template placeholder is left unquoted: the datasource quotes the substituted value
 * as an identifier when the query runs.
 */
export function formatColumnAlias(alias: string): string {
  const raw = getRawColumnAlias(alias);
  if (isTemplateVariable(raw)) {
    return raw;
  }
  return `"${raw.replaceAll('"', '""')}"`;
}

export function getColumnAliasPlaceholders(columns: SQLExpression['columns']): string[] {
  return (columns ?? []).flatMap((c) => {
    const raw = c.alias ? getRawColumnAlias(c.alias) : '';
    return isTemplateVariable(raw) ? [raw] : [];
  });
}

export function createSelectClause(sqlColumns: NonNullable<SQLExpression['columns']>): string {
  const columns = sqlColumns.map((c) => {
    let rawColumn = '';
    if (c.name && c.alias) {
      rawColumn += `${c.name}(${c.parameters?.map((p) => `${p.name}`)}) AS ${formatColumnAlias(c.alias)}`;
    } else if (c.name) {
      rawColumn += `${c.name}(${c.parameters?.map((p) => `${p.name}`)})`;
    } else if (c.alias) {
      rawColumn += `${c.parameters?.map((p) => `${p.name}`)} AS ${formatColumnAlias(c.alias)}`;
    } else {
      rawColumn += `${c.parameters?.map((p) => `${p.name}`)}`;
    }
    return rawColumn;
  });
  return `SELECT ${columns.join(', ')} `;
}

export const haveColumns = (columns: SQLExpression['columns']): columns is NonNullable<SQLExpression['columns']> => {
  if (!columns) {
    return false;
  }

  const haveColumn = columns.some((c) => c.parameters?.length || c.parameters?.some((p) => p.name));
  const haveFunction = columns.some((c) => c.name);
  return haveColumn || haveFunction;
};

/**
 * Creates a GroupByExpression for a specified field
 */
export function setGroupByField(field?: string): QueryEditorGroupByExpression {
  return {
    type: QueryEditorExpressionType.GroupBy,
    property: {
      type: QueryEditorPropertyType.String,
      name: field,
    },
  };
}

/**
 * Creates a PropertyExpression for a specified field
 */
export function setPropertyField(field?: string): QueryEditorPropertyExpression {
  return {
    type: QueryEditorExpressionType.Property,
    property: {
      type: QueryEditorPropertyType.String,
      name: field,
    },
  };
}

export function createFunctionField(functionName?: string): QueryEditorFunctionExpression {
  return {
    type: QueryEditorExpressionType.Function,
    name: functionName,
    parameters: [],
  };
}

/**
 * Retrieves the column value from a QueryEditorFunctionParameterExpression object.
 *
 * @param column - The QueryEditorFunctionParameterExpression object representing the column.
 * @returns The column value as a SelectableValue<string> or null if the column is undefined or null.
 */
export function getColumnValue(
  column?: QueryEditorFunctionParameterExpression | QueryEditorFunctionExpression
): SelectableValue<string> | null {
  if (column?.name) {
    return toOption(column.name);
  }
  return null;
}
