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

/**
 * Throws when the template fails to render; callers surface the error.
 * One compiled template is one render pass: every call spends the same work budget.
 */
export type CompiledTemplate = (context: TemplateContext) => string;

/**
 * Work one render pass may do. A loop iteration or partial call costs the template nodes it
 * runs, helpers cost the characters and items they read and return, and output costs its
 * characters. Handlebars has no loop limit of its own, so nested blocks would otherwise
 * multiply until the tab hangs, long before the output caps get to run.
 */
export const MAX_TEMPLATE_WORK = 1_000_000;

interface SourcePosition {
  line: number;
  column: number;
}

interface SourceLocation {
  start: SourcePosition;
  end: SourcePosition;
}

interface TemplateCosts {
  total: number;
  /** Node count of every block and inline partial, keyed by its source location. */
  blocks: Map<string, number>;
}

interface WorkBudget {
  charge: (units: number) => void;
  /** Fails, without spending, when `units` more would not fit. */
  ensure: (units: number) => void;
}

type TemplateProgram = (context: unknown, options?: Handlebars.RuntimeOptions) => string;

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

export function compileTemplate(content: string, replaceVariables: InterpolateFunction): CompiledTemplate {
  // Parse up front so a syntax error throws here, not once per rendered row.
  const ast = Handlebars.parse(content);
  const costs = measureTemplate(ast);
  const budget = createWorkBudget(MAX_TEMPLATE_WORK);
  const template = createEnvironment(replaceVariables, budget, costs).compile(ast);

  return (context) => {
    budget.charge(costs.total);
    const rendered = template(context);
    // Static text only grows with the content; what loops, partials and data add on top is charged.
    budget.charge(Math.max(rendered.length - content.length, 0));

    return rendered;
  };
}

const locationKey = ({ start, end }: SourceLocation) => `${start.line}:${start.column}-${end.line}:${end.column}`;

const isAstNode = (value: unknown): value is { type: string; loc?: SourceLocation } =>
  typeof value === 'object' && value !== null && 'type' in value && typeof value.type === 'string';

function measureTemplate(ast: unknown): TemplateCosts {
  const blocks = new Map<string, number>();

  const measure = (value: unknown): number => {
    // Plain strings in a node, such as a path's parts, still cost a lookup each.
    if (Array.isArray(value)) {
      return value.reduce((sum: number, item) => sum + Math.max(measure(item), 1), 0);
    }
    if (!isAstNode(value)) {
      return 0;
    }

    let size = 1;
    for (const [key, child] of Object.entries(value)) {
      if (key !== 'loc') {
        size += measure(child);
      }
    }

    if (value.loc && (value.type === 'BlockStatement' || value.type === 'DecoratorBlock')) {
      blocks.set(locationKey(value.loc), size);
    }

    return size;
  };

  return { total: measure(ast), blocks };
}

function createWorkBudget(limit: number): WorkBudget {
  let spent = 0;

  const check = (total: number) => {
    if (total > limit) {
      throw new Error('the template does too much work to render. Reduce nested loops or the data they walk.');
    }
  };

  return {
    charge: (units) => {
      spent += units;
      check(spent);
    },
    ensure: (units) => check(spent + units),
  };
}

const sizeOf = (value: unknown): number => (typeof value === 'string' || Array.isArray(value) ? value.length : 0);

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

interface BlockOptions extends Handlebars.HelperOptions {
  loc?: SourceLocation;
}

interface InlineDecoratorOptions {
  args: unknown[];
  loc?: SourceLocation;
}

interface InlineDecoratorProps {
  partials: Record<string, TemplateProgram>;
}

// Fresh per call: the variable helpers close over this panel's replaceVariables, and every
// loop, partial and helper spends this render pass's budget.
function createEnvironment(replaceVariables: InterpolateFunction, budget: WorkBudget, costs: TemplateCosts) {
  const env = Handlebars.create();
  const meteredPrograms = new WeakSet<object>();

  const blockCost = (loc?: SourceLocation) => (loc && costs.blocks.get(locationKey(loc))) ?? costs.total;

  const metered = (program: TemplateProgram, cost: number): TemplateProgram => {
    const run: TemplateProgram = (context, options) => {
      budget.charge(cost);
      const output = program(context, options);
      budget.charge(output.length);

      return output;
    };
    meteredPrograms.add(run);

    return run;
  };

  // `{{#list}}` over an array also lands here, through blockHelperMissing.
  const builtInEach = env.helpers.each;
  env.registerHelper('each', function (this: unknown, context: unknown, options?: BlockOptions) {
    if (!options?.fn) {
      return builtInEach.call(this, context, options);
    }

    return builtInEach.call(this, context, { ...options, fn: metered(options.fn, blockCost(options.loc)) });
  });

  // A partial can call itself or its caller's block more than once, which nests like a loop.
  const meterPartialBlock = (options?: Handlebars.RuntimeOptions): Handlebars.RuntimeOptions | undefined => {
    const block: unknown = options?.data?.['partial-block'];
    if (!options || typeof block !== 'function' || meteredPrograms.has(block)) {
      return options;
    }

    const data = Handlebars.createFrame(options.data);
    data['partial-block'] = metered((context, blockOptions) => block(context, blockOptions), costs.total);

    return { ...options, data };
  };

  const builtInInline = env.decorators.inline;
  env.registerDecorator(
    'inline',
    function (
      this: unknown,
      fn: TemplateProgram,
      props: InlineDecoratorProps,
      container: unknown,
      options: InlineDecoratorOptions
    ) {
      const result = builtInInline.call(this, fn, props, container, options);
      const name = String(options.args[0]);
      const partial = metered(props.partials[name], blockCost(options.loc));
      props.partials[name] = (context, partialOptions) => partial(context, meterPartialBlock(partialOptions));

      return result;
    }
  );

  const meterHelpers = (helpers: Record<string, (...args: unknown[]) => unknown>) =>
    Object.fromEntries(
      Object.entries(helpers).map(([name, helper]) => [
        name,
        (...args: unknown[]) => {
          budget.charge(1 + helperArgs(args).reduce((sum: number, arg) => sum + sizeOf(arg), 0));
          const result = helper(...args);
          budget.charge(sizeOf(result));

          return result;
        },
      ])
    );

  const join = (value: unknown, separator: unknown) => {
    if (!Array.isArray(value)) {
      return toText(value);
    }

    const glue = toSeparator(separator);
    // Sized before joining, so an oversized result fails without being built.
    budget.ensure(
      value.reduce((sum: number, item) => sum + toText(item).length, 0) + Math.max(value.length - 1, 0) * glue.length
    );

    return value.join(glue);
  };

  env.registerHelper(
    meterHelpers({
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
      join,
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
    })
  );

  return env;
}
