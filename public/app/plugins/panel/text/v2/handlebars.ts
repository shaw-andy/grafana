import Handlebars from 'handlebars';

import {
  type DataFrame,
  type DateTimeInput,
  dateTimeFormat,
  formattedValueToString,
  getFieldDisplayName,
  type InterpolateFunction,
  isDateTime,
} from '@grafana/data';

/** One row of query data, keyed by field display name. */
export type TemplateRow = Record<string, unknown>;

interface TemplateFrame {
  name?: string;
  refId?: string;
  data: TemplateRow[];
}

export interface AllRowsContext {
  data: TemplateRow[];
  frames: TemplateFrame[];
}

export type TemplateContext = TemplateRow | AllRowsContext;

/** Throws when the template fails to render; callers surface the error. */
export type CompiledTemplate = (context: TemplateContext) => string;

// Values stay raw so the numeric helpers can compare them; `fmt` holds the
// display strings. Fields are assigned last so a field named `fmt` wins.
export function buildRows(frame: DataFrame, series: DataFrame[], maxRows = Infinity, startRow = 0): TemplateRow[] {
  const names = frame.fields.map((field) => getFieldDisplayName(field, frame, series));

  return Array.from({ length: Math.max(Math.min(frame.length - startRow, maxRows), 0) }, (_, offset) => {
    const rowIndex = startRow + offset;
    const formatted: TemplateRow = {};
    const row: TemplateRow = { fmt: formatted };

    frame.fields.forEach((field, fieldIndex) => {
      const value = field.values[rowIndex];
      formatted[names[fieldIndex]] = field.display ? formattedValueToString(field.display(value)) : toText(value);
      row[names[fieldIndex]] = value;
    });

    return row;
  });
}

// `maxRows` is a budget shared across frames, not a cap per frame.
export function buildAllRowsContext(series: DataFrame[], maxRows = Infinity): AllRowsContext {
  let remaining = maxRows;

  const frames = series.map((frame) => {
    const data = buildRows(frame, series, remaining);
    remaining -= data.length;

    return { name: frame.name, refId: frame.refId, data };
  });

  return {
    data: frames.find((frame) => frame.data.length > 0)?.data ?? [],
    frames,
  };
}

/** With `escapeValue`, every `{{...}}` and `{{{...}}}` output is passed through it instead. */
export function compileTemplate(
  content: string,
  replaceVariables: InterpolateFunction,
  escapeValue?: (value: string) => string
): CompiledTemplate {
  const env = createEnvironment(replaceVariables);

  // Parse up front so a syntax error throws here, not once per rendered row.
  const ast = env.parse(content);

  if (escapeValue) {
    env.registerHelper(ESCAPE_HELPER, (value: unknown) => escapeValue(toText(value)));
    new EscapeOutputVisitor(new Set(Object.keys(env.helpers))).accept(ast);
  }

  return env.compile(ast);
}

const ESCAPE_HELPER = '__escapeValue';

// Rewrites `{{expr}}` to `{{{__escapeValue expr}}}`. A bare name stays ambiguous between a
// helper and a field, so it becomes a sub-expression only when it names a registered helper.
class EscapeOutputVisitor extends Handlebars.Visitor {
  mutating = true;

  constructor(private helperNames: Set<string>) {
    super();
  }

  MustacheStatement(mustache: hbs.AST.MustacheStatement): hbs.AST.MustacheStatement {
    const { params, hash, strip, loc } = mustache;
    const path = toPathExpression(mustache.path);
    // The parser leaves `hash` undefined when the mustache has none.
    const callsHelper = params.length > 0 || Boolean(hash) || this.isHelperName(path);
    const call: hbs.AST.SubExpression = { type: 'SubExpression', path, params, hash, loc };
    const value: hbs.AST.Expression = callsHelper ? call : path;

    return {
      type: 'MustacheStatement',
      path: { type: 'PathExpression', data: false, depth: 0, parts: [ESCAPE_HELPER], original: ESCAPE_HELPER, loc },
      params: [value],
      hash: { type: 'Hash', pairs: [], loc },
      escaped: false,
      strip,
      loc,
    };
  }

  private isHelperName(path: hbs.AST.PathExpression): boolean {
    return !path.data && path.depth === 0 && path.parts.length === 1 && this.helperNames.has(path.original);
  }
}

function isPathExpression(node: hbs.AST.PathExpression | hbs.AST.Literal): node is hbs.AST.PathExpression {
  return node.type === 'PathExpression';
}

// What Handlebars does with `{{"name"}}` or `{{1}}`: a lookup of that key.
function toPathExpression(path: hbs.AST.PathExpression | hbs.AST.Literal): hbs.AST.PathExpression {
  if (isPathExpression(path)) {
    return path;
  }

  const original = String('original' in path ? path.original : '');
  return { type: 'PathExpression', data: false, depth: 0, parts: [original], original, loc: path.loc };
}

const toNumber = (value: unknown): number => (typeof value === 'number' ? value : Number(value));
const toText = (value: unknown): string => (typeof value === 'string' ? value : String(value ?? ''));

// A non-string separator is the options object, meaning the argument was omitted.
const toSeparator = (value: unknown): string => (typeof value === 'string' ? value : ',');

const isDateTimeInput = (value: unknown): value is DateTimeInput =>
  (typeof value === 'string' && value !== '') ||
  typeof value === 'number' ||
  value instanceof Date ||
  isDateTime(value);

// Handlebars appends its options object to every helper call.
const helperArgs = (args: unknown[]): unknown[] => args.slice(0, -1);

// `#if` counts `0` and an empty array as falsy, so the boolean helpers have to agree.
const isTruthy = (value: unknown): boolean => Boolean(value) && !Handlebars.Utils.isEmpty(value);

// Fresh per call: the variable helpers close over this panel's replaceVariables.
function createEnvironment(replaceVariables: InterpolateFunction) {
  const env = Handlebars.create();

  env.registerHelper({
    and: (...args: unknown[]) => helperArgs(args).every(isTruthy),
    or: (...args: unknown[]) => helperArgs(args).some(isTruthy),
    not: (left: unknown) => !isTruthy(left),
    eq: (left: unknown, right: unknown) => left === right,
    unlessEq: (left: unknown, right: unknown) => left !== right,
    gt: (left: unknown, right: unknown) => toNumber(left) > toNumber(right),
    gte: (left: unknown, right: unknown) => toNumber(left) >= toNumber(right),
    lt: (left: unknown, right: unknown) => toNumber(left) < toNumber(right),
    lte: (left: unknown, right: unknown) => toNumber(left) <= toNumber(right),
    contains: (haystack: unknown, value: unknown) =>
      Array.isArray(haystack) ? haystack.includes(value) : toText(haystack).includes(toText(value)),
    startsWith: (left: unknown, right: unknown) => toText(left).startsWith(toText(right)),
    endsWith: (left: unknown, right: unknown) => toText(left).endsWith(toText(right)),
    match: (left: unknown, right: unknown) => new RegExp(toText(right)).test(toText(left)),
    split: (value: unknown, separator: unknown) => toText(value).split(toSeparator(separator)),
    join: (value: unknown, separator: unknown) =>
      Array.isArray(value) ? value.join(toSeparator(separator)) : toText(value),
    toFixed: (value: unknown, digits: unknown) => {
      const num = toNumber(value);
      return Number.isFinite(num) && typeof digits === 'number' ? num.toFixed(digits) : toText(value);
    },
    json: (value: unknown) => JSON.stringify(value, null, 2),
    date: (...args: unknown[]) => {
      const [value, format] = helperArgs(args);
      // `{{date}}` with no argument means now; a missing or non-date value renders nothing.
      const input = args.length === 1 ? Date.now() : value;

      return isDateTimeInput(input)
        ? dateTimeFormat(input, { format: typeof format === 'string' ? format : undefined })
        : '';
    },
    // Collects the values instead of interpolating, so multi-value variables stay iterable.
    variable: (name: unknown) => {
      const values: string[] = [];
      replaceVariables(`$${toText(name)}`, {}, (value: string | string[]) => {
        values.push(...(Array.isArray(value) ? value : [value]));
        return '';
      });
      return values;
    },
    variableValue: (name: unknown) => replaceVariables(`$${toText(name)}`),
  });

  return env;
}
