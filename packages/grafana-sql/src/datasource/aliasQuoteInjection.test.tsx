import '@testing-library/jest-dom';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { initTemplateSrv } from 'test/helpers/initTemplateSrv';

import { type DataSourceInstanceSettings, type ScopedVars, type VariableWithMultiSupport } from '@grafana/data';
import { selectors } from '@grafana/e2e-selectors';

import { buildMockDB } from '../components/SqlComponents.testHelpers';
import { SelectRow } from '../components/visual-query-builder/SelectRow';
import { QueryEditorExpressionType } from '../expressions';
import { type DB, type SQLOptions, type SQLQuery, type SqlQueryModel } from '../types';
import { createSelectClause, haveColumns } from '../utils/sql.utils';
import { makeVariable } from '../utils/testHelpers';

import { SqlDatasource } from './SqlDatasource';

// Viewer-controlled variable value from the reported attack.
const ATTACK = 'x", (SELECT user FROM mysql.user LIMIT 1) AS "p';
// Standard-SQL identifier quote: each embedded double quote is doubled.
const SAFE_ATTACK_ALIAS = '"x"", (SELECT user FROM mysql.user LIMIT 1) AS ""p"';

const instanceSettings = {
  uid: 'sql-ds',
  type: 'mysql',
  jsonData: {},
} as unknown as DataSourceInstanceSettings<SQLOptions>;

// quoteLiteral matches grafana-mysql-datasource v13.1.8 src/sqlUtil.ts and
// grafana-postgresql-datasource v14.0.0 src/PostgresQueryModel.ts.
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

// grafana-postgresql-datasource v14.0.0 src/datasource.ts:37-57 overrides interpolation
// and only doubles single quotes. The override stays single-quote-only here so this
// still fails if alias quoting is left to SqlDatasource.interpolateVariable.
class PostgresStyleSqlDatasource extends TestSqlDatasource {
  interpolateVariable = (value: string | string[] | number, _variable: VariableWithMultiSupport) => {
    if (typeof value === 'string') {
      return String(value).replace(/'/g, "''");
    }

    if (typeof value === 'number') {
      return value;
    }

    if (Array.isArray(value)) {
      const quotedValues = value.map((v) => this.getQueryModel().quoteLiteral(v));
      return quotedValues.join(',');
    }

    return value;
  };
}

// MySQL v13.1.8 src/sqlUtil.ts and Postgres v14.0.0 src/sqlUtil.ts both append
// createSelectClause(sql.columns) and do not quote the alias again.
function toRawSqlLikeSqlPlugins(query: SQLQuery): string {
  if (!query.sql || !haveColumns(query.sql.columns)) {
    return '';
  }

  let rawQuery = createSelectClause(query.sql.columns);
  if (query.dataset && query.table) {
    rawQuery += `FROM ${query.dataset}.${query.table} `;
  }
  return rawQuery;
}

function column(alias: string | undefined, name?: string, parameter = 'createdAt'): SQLQuery['sql'] {
  return {
    columns: [
      {
        type: QueryEditorExpressionType.Function,
        name,
        parameters: [{ name: parameter, type: QueryEditorExpressionType.FunctionParameter }],
        ...(alias !== undefined ? { alias } : {}),
      },
    ],
  };
}

function apply(
  rawSql: string,
  values: Record<string, string | string[]>,
  options?: { multi?: boolean; includeAll?: boolean; Datasource?: typeof TestSqlDatasource; alias?: string }
) {
  const Datasource = options?.Datasource ?? TestSqlDatasource;
  const variables = Object.entries(values).map(([name, value]) =>
    makeVariable(name, name, {
      multi: options?.multi ?? false,
      includeAll: options?.includeAll ?? false,
      current: { value, text: Array.isArray(value) ? value.join(',') : value, selected: true },
    })
  );
  const templateSrv = initTemplateSrv(`alias-quote-${rawSql}`, variables);
  const scopedVars: ScopedVars = {};
  for (const [name, value] of Object.entries(values)) {
    scopedVars[name] = { text: value, value };
  }

  const query: SQLQuery = {
    refId: 'A',
    rawSql,
    sql: column(options?.alias ?? '"$series"'),
  };
  return new Datasource(instanceSettings, templateSrv).applyTemplateVariables(query, scopedVars).rawSql;
}

describe('SQL alias quote injection', () => {
  describe('createSelectClause', () => {
    it('escapes a double quote inside a literal alias as one standard identifier', () => {
      expect(createSelectClause(column('we"ird')!.columns!)).toBe('SELECT createdAt AS "we""ird" ');
    });

    it('escapes a double quote inside a function alias as one standard identifier', () => {
      expect(createSelectClause(column('we"ird', 'COUNT', 'id')!.columns!)).toBe('SELECT COUNT(id) AS "we""ird" ');
    });

    it('leaves a template placeholder unquoted so later substitution can quote the value', () => {
      expect(createSelectClause(column('$series')!.columns!)).toBe('SELECT createdAt AS $series ');
      expect(createSelectClause(column('${series}')!.columns!)).toBe('SELECT createdAt AS ${series} ');
      expect(createSelectClause(column('[[series]]')!.columns!)).toBe('SELECT createdAt AS [[series]] ');
      expect(createSelectClause(column('$series', 'COUNT', 'id')!.columns!)).toBe('SELECT COUNT(id) AS $series ');
    });
  });

  describe('SelectRow', () => {
    const query: SQLQuery = {
      refId: 'A',
      dataset: 'app',
      table: 'metrics',
      rawSql: '',
      sql: column(undefined),
    };

    async function setAlias(typed: string) {
      const onQueryChange = jest.fn();
      const db = buildMockDB();
      db.toRawSql = toRawSqlLikeSqlPlugins;
      render(<SelectRow onQueryChange={onQueryChange} query={query} columns={[]} db={db} />);
      await userEvent.click(screen.getByTestId(selectors.components.SQLQueryEditor.selectAlias));
      await userEvent.type(screen.getByTestId(selectors.components.SQLQueryEditor.selectAliasInput), `${typed}{enter}`);
      return onQueryChange;
    }

    it('stores a literal alias raw and writes it as one escaped identifier', async () => {
      const onQueryChange = await setAlias('we"ird');

      expect(onQueryChange).toHaveBeenCalledWith({
        ...query,
        rawSql: 'SELECT createdAt AS "we""ird" FROM app.metrics ',
        sql: column('we"ird'),
      });
    });

    it('stores a variable alias raw, without the double quotes that a viewer value can close', async () => {
      const onQueryChange = await setAlias('$series');

      expect(onQueryChange).toHaveBeenCalledWith({
        ...query,
        rawSql: 'SELECT createdAt AS $series FROM app.metrics ',
        sql: column('$series'),
      });
    });
  });

  describe('applyTemplateVariables', () => {
    it('quotes a viewer alias value after substituting $series in a saved double-quoted alias', () => {
      const rawSql = apply('SELECT createdAt AS "$series" FROM app.metrics WHERE name = \'$name\' ', {
        series: ATTACK,
        name: "O'Brien",
      });

      expect(rawSql).toBe(`SELECT createdAt AS ${SAFE_ATTACK_ALIAS} FROM app.metrics WHERE name = 'O''Brien' `);
    });

    it('does not double a double quote that the query author placed inside single quotes', () => {
      const rawSql = apply('SELECT createdAt AS "$series" FROM app.metrics WHERE name = \'$name\' ', {
        series: 'series name',
        name: 'O"Brien',
      });

      expect(rawSql).toBe('SELECT createdAt AS "series name" FROM app.metrics WHERE name = \'O"Brien\' ');
    });

    it('quotes a viewer alias value when the saved alias placeholder was not pre-quoted', () => {
      const rawSql = apply(
        "SELECT createdAt AS $series FROM app.metrics WHERE name = '$name' ",
        { series: ATTACK, name: "O'Brien" },
        { alias: '$series' }
      );

      expect(rawSql).toBe(`SELECT createdAt AS ${SAFE_ATTACK_ALIAS} FROM app.metrics WHERE name = 'O''Brien' `);
    });

    it.each(['${series}', '[[series]]'])(
      'quotes a viewer alias value for a %s placeholder saved inside double quotes',
      (placeholder) => {
        const rawSql = apply(`SELECT createdAt AS "${placeholder}" FROM app.metrics `, { series: ATTACK });

        expect(rawSql).toBe(`SELECT createdAt AS ${SAFE_ATTACK_ALIAS} FROM app.metrics `);
      }
    );

    it('quotes a viewer alias value on a function select list', () => {
      const rawSql = apply('SELECT COUNT(id) AS "$series" ', { series: ATTACK });

      expect(rawSql).toBe(`SELECT COUNT(id) AS ${SAFE_ATTACK_ALIAS} `);
    });

    it('quotes a viewer alias value in the MSSQL select-clause shape', () => {
      // grafana-mssql-datasource v13.1.0 src/sqlUtil.ts:115-129 writes TOP(n) and AS ${alias}.
      const rawSql = apply('SELECT TOP(10) createdAt AS "$series" ', { series: ATTACK });

      expect(rawSql).toBe(`SELECT TOP(10) createdAt AS ${SAFE_ATTACK_ALIAS} `);
    });

    it('doubles every embedded double quote, including a pair of them', () => {
      const rawSql = apply('SELECT createdAt AS "$series" ', { series: 'a""b' });

      expect(rawSql).toBe('SELECT createdAt AS "a""""b" ');
    });

    it('quotes the raw alias value when the variable is multi-valued', () => {
      const rawSql = apply('SELECT createdAt AS "$series" FROM app.metrics ', { series: ATTACK }, { multi: true });

      expect(rawSql).toBe(`SELECT createdAt AS ${SAFE_ATTACK_ALIAS} FROM app.metrics `);
    });

    it('quotes the raw alias value when the variable includes all', () => {
      const rawSql = apply('SELECT createdAt AS "$series" FROM app.metrics ', { series: ATTACK }, { includeAll: true });

      expect(rawSql).toBe(`SELECT createdAt AS ${SAFE_ATTACK_ALIAS} FROM app.metrics `);
    });

    it('quotes each entry of an array alias value instead of closing the identifier', () => {
      const rawSql = apply('SELECT createdAt AS "$series" FROM app.metrics ', { series: ['x"', 'y'] });

      expect(rawSql).toBe('SELECT createdAt AS "x"",y" FROM app.metrics ');
    });

    it('quotes a viewer alias value when interpolation only doubles single quotes', () => {
      const rawSql = apply(
        'SELECT createdAt AS "$series" FROM app.metrics WHERE name = \'$name\' ',
        { series: ATTACK, name: "O'Brien" },
        { Datasource: PostgresStyleSqlDatasource }
      );

      expect(rawSql).toBe(`SELECT createdAt AS ${SAFE_ATTACK_ALIAS} FROM app.metrics WHERE name = 'O''Brien' `);
    });
  });
});
