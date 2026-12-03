import { useAsync } from 'react-use';

import { type SelectableValue, type TypedVariableModel } from '@grafana/data';
import { getTemplateSrv } from '@grafana/runtime';

import { type QueryWithDefaults } from '../../defaults';
import { type DB, type SQLExpression, type SQLQuery, type SQLSelectableValue } from '../../types';
import { useSqlChange } from '../../utils/useSqlChange';

import { type Config } from './AwesomeQueryBuilder';
import { WhereRow } from './WhereRow';

interface WhereRowProps {
  query: QueryWithDefaults;
  fields: SelectableValue[];
  onQueryChange: (query: SQLQuery) => void;
  db: DB;
}

export function SQLWhereRow({ query, fields, onQueryChange, db }: WhereRowProps) {
  const state = useAsync(async () => {
    return mapFieldsToTypes(fields);
  }, [fields]);

  const { onSqlChange } = useSqlChange({ query, onQueryChange, db });

  return (
    <WhereRow
      // TODO: fix key that's used to force clean render or SQLWhereRow - otherwise it doesn't render operators correctly
      key={JSON.stringify(state.value)}
      config={{ fields: state.value || {} }}
      sql={query.sql!}
      onSqlChange={(val: SQLExpression) => {
        const templateVars = getTemplateSrv().getVariables();

        removeQuotesForMultiVariables(val, templateVars);

        onSqlChange(val);
      }}
    />
  );
}

// needed for awesome query builder
function mapFieldsToTypes(columns: SQLSelectableValue[]) {
  const fields: Config['fields'] = {};
  for (const col of columns) {
    fields[col.value] = {
      type: col.raqbFieldType || 'text',
      valueSources: ['value'],
      mainWidgetProps: { customProps: { icon: col.icon } },
    };
  }
  return fields;
}

// Multi-value variables are interpolated as a list of quoted literals, so the quotes the builder
// adds around them in an IN list must go. Only a literal that is exactly `$name` or `${name}` of a
// multi-value variable and is an element of a parenthesised list is unquoted; every other literal
// keeps its quotes, because single-value variables are only escaped, not quoted, on interpolation.
export function removeQuotesForMultiVariables(val: SQLExpression, templateVars: TypedVariableModel[]) {
  const whereString = val.whereString;
  if (!whereString) {
    return;
  }

  const multiPlaceholders = new Set<string>();
  for (const tv of templateVars) {
    if ('multi' in tv && tv.multi) {
      multiPlaceholders.add(`$${tv.name}`);
      multiPlaceholders.add(`\${${tv.name}}`);
    }
  }
  if (multiPlaceholders.size === 0) {
    return;
  }

  let result = '';
  let i = 0;
  while (i < whereString.length) {
    if (whereString[i] !== "'") {
      result += whereString[i];
      i++;
      continue;
    }

    const start = i;
    i++;
    let closed = false;
    while (i < whereString.length) {
      if (whereString[i] === "'") {
        if (whereString[i + 1] === "'") {
          i += 2;
          continue;
        }
        closed = true;
        break;
      }
      i++;
    }

    if (!closed) {
      result += whereString.slice(start);
      break;
    }

    const content = whereString.slice(start + 1, i);
    const literal = whereString.slice(start, i + 1);
    i++;

    const isListElement = /[(,]\s*$/.test(whereString.slice(0, start)) && /^\s*[,)]/.test(whereString.slice(i));

    result += isListElement && multiPlaceholders.has(content) ? content : literal;
  }

  val.whereString = result;
}
