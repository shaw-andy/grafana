import { renderHook } from '@testing-library/react';
import { type Config, type JsonTree, Utils } from '@react-awesome-query-builder/ui';

import { type DataSourceInstanceSettings, type ScopedVars, type VariableWithMultiSupport } from '@grafana/data';
import { type TemplateSrv } from '@grafana/runtime';

import { SqlDatasource } from '../../datasource/SqlDatasource';
import { QueryEditorExpressionType } from '../../expressions';
import { createSelectClause, haveColumns } from '../../utils/sql.utils';
import { makeVariable } from '../../utils/testHelpers';
import { type DB, type SQLExpression, type SQLOptions, type SQLQuery, type SqlQueryModel } from '../../types';
import { useSqlChange } from '../../utils/useSqlChange';

import { raqbConfig } from './AwesomeQueryBuilder';
import { removeQuotesForMultiVariables } from './SQLWhereRow';

// Same matcher TemplateSrv uses for $var, [[var]], and ${var}. Copied from
// public/app/features/variables/utils.ts so this test performs that substitution.
const dashboardVariableRegex = /\$(\w+)|\[\[(\w+?)(?::(\w+))?\]\]|\${(\w+)(?:\.([^:^\}]+))?(?::([^\}]+))?}/g;

const viewerPayload = "1) OR 1=1 --";

const filterConfig: Config = {
  ...raqbConfig,
  fields: {
    hostname: { label: 'hostname', type: 'text', valueSources: ['value'] },
    id: { label: 'id', type: 'text', valueSources: ['value'] },
    status: { label: 'status', type: 'text', valueSources: ['value'] },
  },
};

interface FilterRule {
  field: string;
  operator: 'select_any_in' | 'select_not_any_in';
  value: string;
}

function builderWhere(rules: FilterRule[]): string {
  const tree: JsonTree = {
    id: Utils.uuid(),
    type: 'group',
    properties: { conjunction: 'AND' },
    children1: rules.map((rule) => ({
      type: 'rule',
      properties: {
        field: rule.field,
        operator: rule.operator,
        value: [rule.value],
        valueSrc: ['value'],
        valueType: ['text'],
      },
    })),
  };
  const formatted = Utils.sqlFormat(Utils.checkTree(Utils.loadTree(tree), filterConfig), filterConfig);
  if (!formatted) {
    throw new Error('visual builder produced an empty filter');
  }
  return formatted;
}

function quoteLiteral(value: string) {
  return "'" + value.replace(/'/g, "''") + "'";
}

class TestSqlDatasource extends SqlDatasource {
  getDB(): DB {
    return {} as DB;
  }

  getQueryModel(): SqlQueryModel {
    return { quoteLiteral } as SqlQueryModel;
  }
}

interface BoundVariable {
  value: string | string[];
  variable: VariableWithMultiSupport;
}

// Applies the format function the way TemplateSrv.replace and sceneGraph.interpolate do:
// the custom formatter receives the variable's current value and a model that carries
// multi and includeAll.
class DashboardTemplateSrv implements TemplateSrv {
  constructor(private readonly variables: Record<string, BoundVariable>) {}

  getVariables() {
    return Object.values(this.variables).map((entry) => entry.variable);
  }

  replace(target?: string, _scopedVars?: ScopedVars, format?: string | Function): string {
    if (!target) {
      return target ?? '';
    }
    dashboardVariableRegex.lastIndex = 0;
    return target.replace(dashboardVariableRegex, (match, var1, var2, _fmt2, var3) => {
      const name = var1 || var2 || var3;
      const entry = this.variables[name];
      if (!entry || typeof format !== 'function') {
        return match;
      }
      return format(entry.value, entry.variable);
    });
  }

  containsTemplate() {
    return false;
  }

  updateTimeRange() {}
}

function sqlCodeOutsideLiterals(sql: string): string {
  let code = '';
  for (let i = 0; i < sql.length; i++) {
    if (sql[i] !== "'") {
      code += sql[i];
      continue;
    }
    i++;
    while (i < sql.length) {
      if (sql[i] === "'" && sql[i + 1] === "'") {
        i += 2;
        continue;
      }
      if (sql[i] === "'") {
        break;
      }
      i++;
    }
  }
  return code;
}

type Dialect = 'mysql' | 'postgres' | 'mssql';

// WHERE clauses are copied from the preinstalled plugins' toRawSql. SELECT uses the
// shared createSelectClause those plugins call. The rest of each dialect's statement
// matches grafana-mysql-datasource, grafana-postgresql-datasource, and
// grafana-mssql-datasource src/sqlUtil.ts.
function toRawSql(dialect: Dialect, query: SQLQuery): string {
  const sql = query.sql;
  if (!sql || !haveColumns(sql.columns)) {
    return '';
  }

  if (dialect === 'mssql') {
    const limit = sql.limit;
    const columns = createSelectClause(sql.columns).replace(/^SELECT /, '');
    let rawQuery = `SELECT ${limit !== undefined && limit >= 0 ? 'TOP(' + limit + ')' : ''} ${columns}`;
    if (query.dataset && query.table) {
      rawQuery += `FROM [${query.dataset}].${query.table} `;
    }
    if (sql.whereString) {
      rawQuery += `WHERE ${sql.whereString} `;
    }
    return rawQuery;
  }

  let rawQuery = createSelectClause(sql.columns);
  if (dialect === 'mysql' && query.dataset && query.table) {
    rawQuery += `FROM ${query.dataset}.${query.table} `;
  }
  if (dialect === 'postgres' && query.table) {
    rawQuery += `FROM ${query.table} `;
  }
  if (sql.whereString) {
    rawQuery += `WHERE ${sql.whereString} `;
  }
  if (sql.limit !== undefined && sql.limit >= 0) {
    rawQuery += `LIMIT ${sql.limit} `;
  }
  return rawQuery;
}

function savedQuery(dialect: Dialect, whereString: string): SQLQuery {
  const sql: SQLExpression = {
    columns: [
      {
        type: QueryEditorExpressionType.Function,
        parameters: [{ type: QueryEditorExpressionType.FunctionParameter, name: '*' }],
      },
    ],
    whereString,
    limit: dialect === 'mssql' ? undefined : 50,
  };
  const query: SQLQuery = {
    refId: 'A',
    dataset: 'grafana',
    table: 'normalTable',
    sql,
    rawSql: '',
  };
  const db = { toRawSql: (next: SQLQuery) => toRawSql(dialect, next) } as DB;
  let saved: SQLQuery = query;
  const { result } = renderHook(() =>
    useSqlChange({
      query,
      db,
      onQueryChange: (next) => {
        saved = next;
      },
    })
  );
  result.current.onSqlChange(sql);
  return saved;
}

function executedSql(saved: SQLQuery, templateSrv: TemplateSrv): string {
  const settings = { jsonData: {} } as DataSourceInstanceSettings<SQLOptions>;
  const ds = new TestSqlDatasource(settings, templateSrv);
  return ds.applyTemplateVariables(saved, {}).rawSql ?? '';
}

describe('SQL visual filter quote stripping', () => {
  const multiVar = makeVariable('multi', 'multiHost', { multi: true, includeAll: false });
  const singleVar = makeVariable('single', 'host', { multi: false, includeAll: false });

  function saveAndRun(whereString: string, singleValue: string) {
    const expression: SQLExpression = { whereString };
    removeQuotesForMultiVariables(expression, [multiVar, singleVar]);
    const templateSrv = new DashboardTemplateSrv({
      multiHost: { value: ['alpha', 'beta'], variable: multiVar },
      host: { value: singleValue, variable: singleVar },
    });
    return (['mysql', 'postgres', 'mssql'] as Dialect[]).map((dialect) => {
      const saved = savedQuery(dialect, expression.whereString ?? '');
      return { dialect, saved, executed: executedSql(saved, templateSrv) };
    });
  }

  it('keeps a single-value IN placeholder quoted when a multi-value variable is in the same filter', () => {
    const built = builderWhere([
      { field: 'hostname', operator: 'select_any_in', value: '${multiHost}' },
      { field: 'id', operator: 'select_any_in', value: '${host}' },
    ]);
    expect(built).toBe("(hostname IN ('${multiHost}') AND id IN ('${host}'))");

    const expression: SQLExpression = { whereString: built };
    removeQuotesForMultiVariables(expression, [multiVar, singleVar]);

    expect(expression.whereString).toBe("(hostname IN (${multiHost}) AND id IN ('${host}'))");
  });

  it('keeps a $var IN placeholder and a literal IN list quoted', () => {
    const built = builderWhere([
      { field: 'hostname', operator: 'select_any_in', value: '$multiHost' },
      { field: 'id', operator: 'select_not_any_in', value: '$host' },
      { field: 'status', operator: 'select_any_in', value: 'kept' },
    ]);
    expect(built).toBe("(hostname IN ('$multiHost') AND id NOT IN ('$host') AND status IN ('kept'))");

    const expression: SQLExpression = { whereString: built };
    removeQuotesForMultiVariables(expression, [multiVar, singleVar]);

    expect(expression.whereString).toBe("(hostname IN ($multiHost) AND id NOT IN ('$host') AND status IN ('kept'))");
  });

  it('runs a viewer variable as a quoted literal in the MySQL, PostgreSQL, and MSSQL statements', () => {
    const built = builderWhere([
      { field: 'hostname', operator: 'select_any_in', value: '${multiHost}' },
      { field: 'id', operator: 'select_any_in', value: '${host}' },
    ]);
    const runs = saveAndRun(built, viewerPayload);

    expect(runs.map((run) => run.executed)).toEqual([
      "SELECT * FROM grafana.normalTable WHERE (hostname IN ('alpha','beta') AND id IN ('1) OR 1=1 --')) LIMIT 50 ",
      "SELECT * FROM normalTable WHERE (hostname IN ('alpha','beta') AND id IN ('1) OR 1=1 --')) LIMIT 50 ",
      "SELECT  * FROM [grafana].normalTable WHERE (hostname IN ('alpha','beta') AND id IN ('1) OR 1=1 --')) ",
    ]);

    for (const run of runs) {
      expect(sqlCodeOutsideLiterals(run.executed)).not.toContain('OR 1=1');
      expect(run.saved.rawSql).toContain("id IN ('${host}')");
      expect(run.saved.rawSql).toContain('hostname IN (${multiHost})');
    }
  });

  it('does not let a viewer value that contains a quote close the literal', () => {
    const built = builderWhere([
      { field: 'hostname', operator: 'select_any_in', value: '${multiHost}' },
      { field: 'id', operator: 'select_any_in', value: '${host}' },
    ]);
    const payload = "1') OR 1=1 --";
    const runs = saveAndRun(built, payload);

    expect(runs.map((run) => run.executed)).toEqual([
      "SELECT * FROM grafana.normalTable WHERE (hostname IN ('alpha','beta') AND id IN ('1'') OR 1=1 --')) LIMIT 50 ",
      "SELECT * FROM normalTable WHERE (hostname IN ('alpha','beta') AND id IN ('1'') OR 1=1 --')) LIMIT 50 ",
      "SELECT  * FROM [grafana].normalTable WHERE (hostname IN ('alpha','beta') AND id IN ('1'') OR 1=1 --')) ",
    ]);

    for (const run of runs) {
      expect(sqlCodeOutsideLiterals(run.executed)).not.toContain('OR 1=1');
    }
  });
});
