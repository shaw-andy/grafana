/**
 * Quoting rules that decide where an interpolated value lands:
 * - mysql: backslash escapes inside '...' and "...", backtick identifiers, `#` comments
 * - mssql: [bracket] identifiers
 * - standard: "identifiers", E'...' escape strings, $$...$$ strings
 */
export type SqlInterpolationDialect = 'mysql' | 'mssql' | 'standard';

type InterpolationFormat = string | Function | undefined;

export interface InterpolateSqlOptions {
  dialect: SqlInterpolationDialect;
  replace: (text: string, format: InterpolationFormat) => string;
  interpolateVariable: Function;
  /** Template placeholders the query builder wrote unquoted as `AS <placeholder>` column aliases. */
  aliasPlaceholders?: Iterable<string>;
}

// Same token grammar as TemplateSrv: $var, [[var]], [[var:fmt]], ${var}, ${var.path}, ${var:fmt}
const TEMPLATE_VARIABLE_SOURCE = String.raw`\$(\w+)|\[\[(\w+?)(?::(\w+))?\]\]|\${(\w+)(?:\.([^:^\}]+))?(?::([^\}]+))?}`;
const TEMPLATE_VARIABLE_EXACT = new RegExp(`^(?:${TEMPLATE_VARIABLE_SOURCE})$`);
const ALIAS_KEYWORD_BEFORE = /\bAS\s+$/i;

export function isTemplateVariable(value: string): boolean {
  return TEMPLATE_VARIABLE_EXACT.test(value);
}

type SqlSegment =
  | { kind: 'code'; text: string }
  | { kind: 'literal'; text: string }
  | { kind: 'quoted'; text: string; closingQuote: string; backslashEscapes: boolean };

/**
 * Interpolates template variables into SQL according to where each placeholder sits in the
 * query text, so a variable value can never close the quotes the query author placed it in:
 * - inside an identifier or double-quoted string, the closing quote (and, for MySQL, the
 *   backslash) is doubled in the substituted value, whatever format the placeholder asks for
 * - a builder alias placeholder written unquoted after `AS` is substituted as a quoted identifier
 * - everywhere else, including '...' literals, `interpolateVariable` is used as before
 *
 * Each placeholder is substituted exactly once, so substituted values are never re-interpolated.
 */
export function interpolateSql(sql: string, options: InterpolateSqlOptions): string {
  const { dialect, replace, interpolateVariable } = options;
  const aliasPlaceholders = new Set(options.aliasPlaceholders ?? []);
  const interpolate = (text: string) => (text ? replace(text, interpolateVariable) : text);
  const rawValue = (text: string) => replace(text, formatRawValue);

  return splitSql(sql, dialect)
    .map((segment) => {
      switch (segment.kind) {
        case 'literal':
          return interpolate(segment.text);
        case 'quoted':
          return segment.text.replace(templateVariables(), (placeholder) =>
            escapeQuoted(rawValue(placeholder), segment.closingQuote, segment.backslashEscapes)
          );
        case 'code':
          if (aliasPlaceholders.size === 0) {
            return interpolate(segment.text);
          }
          return interpolateCode(segment.text, aliasPlaceholders, interpolate, (placeholder) => {
            const escaped = escapeQuoted(rawValue(placeholder), '"', dialect === 'mysql');
            return `"${escaped}"`;
          });
      }
    })
    .join('');
}

function templateVariables(flags = 'g') {
  return new RegExp(TEMPLATE_VARIABLE_SOURCE, flags);
}

function formatRawValue(value: unknown): string {
  return Array.isArray(value) ? value.join(',') : String(value);
}

function escapeQuoted(value: string, closingQuote: string, backslashEscapes: boolean): string {
  let escaped = value.replaceAll(closingQuote, closingQuote + closingQuote);
  if (backslashEscapes) {
    escaped = escaped.replace(/\\/g, '\\\\');
  }
  return escaped;
}

function interpolateCode(
  text: string,
  aliasPlaceholders: Set<string>,
  interpolate: (text: string) => string,
  quoteAlias: (placeholder: string) => string
): string {
  let result = '';
  let last = 0;
  for (const match of text.matchAll(templateVariables())) {
    const index = match.index ?? 0;
    if (aliasPlaceholders.has(match[0]) && ALIAS_KEYWORD_BEFORE.test(text.slice(0, index))) {
      result += interpolate(text.slice(last, index)) + quoteAlias(match[0]);
      last = index + match[0].length;
    }
  }
  return result + interpolate(text.slice(last));
}

function splitSql(sql: string, dialect: SqlInterpolationDialect): SqlSegment[] {
  const segments: SqlSegment[] = [];
  const placeholder = templateVariables('y');
  let codeStart = 0;
  let i = 0;

  while (i < sql.length) {
    const ch = sql[i];
    const next = sql[i + 1];

    // Placeholders are opaque, so `[[var]]` is never read as an MSSQL bracket identifier.
    placeholder.lastIndex = i;
    const match = placeholder.exec(sql);
    if (match) {
      i += match[0].length;
      continue;
    }

    if (isLineCommentStart(sql, i, dialect)) {
      const end = sql.indexOf('\n', i);
      i = end === -1 ? sql.length : end + 1;
      continue;
    }

    if (ch === '/' && next === '*') {
      const end = sql.indexOf('*/', i + 2);
      i = end === -1 ? sql.length : end + 2;
      continue;
    }

    if (dialect === 'standard' && ch === '$' && next === '$') {
      const end = sql.indexOf('$$', i + 2);
      i = end === -1 ? sql.length : end + 2;
      continue;
    }

    const closingQuote = getClosingQuote(ch, dialect);
    if (closingQuote) {
      if (i > codeStart) {
        segments.push({ kind: 'code', text: sql.slice(codeStart, i) });
      }
      const backslashEscapes =
        (dialect === 'mysql' && (ch === "'" || ch === '"')) ||
        (dialect === 'standard' && ch === "'" && isEscapeStringPrefix(sql, i));
      const end = findQuoteEnd(sql, i + 1, closingQuote, backslashEscapes);
      const text = sql.slice(i, end);
      segments.push(ch === "'" ? { kind: 'literal', text } : { kind: 'quoted', text, closingQuote, backslashEscapes });
      i = codeStart = end;
      continue;
    }

    i++;
  }

  if (codeStart < sql.length) {
    segments.push({ kind: 'code', text: sql.slice(codeStart) });
  }
  return segments;
}

function getClosingQuote(ch: string, dialect: SqlInterpolationDialect): string | undefined {
  if (ch === "'" || ch === '"') {
    return ch;
  }
  if (ch === '`' && dialect === 'mysql') {
    return '`';
  }
  if (ch === '[' && dialect === 'mssql') {
    return ']';
  }
  return undefined;
}

function isLineCommentStart(sql: string, i: number, dialect: SqlInterpolationDialect): boolean {
  if (dialect === 'mysql') {
    if (sql[i] === '#') {
      return true;
    }
    // MySQL only treats `--` as a comment when followed by whitespace or a control character.
    return sql[i] === '-' && sql[i + 1] === '-' && (i + 2 >= sql.length || sql.charCodeAt(i + 2) <= 32);
  }
  return sql[i] === '-' && sql[i + 1] === '-';
}

function isEscapeStringPrefix(sql: string, quoteIndex: number): boolean {
  const prefix = sql[quoteIndex - 1];
  return (prefix === 'E' || prefix === 'e') && !/\w/.test(sql[quoteIndex - 2] ?? '');
}

/** Returns the index just past the closing quote, or the end of the text if it is unterminated. */
function findQuoteEnd(sql: string, from: number, closingQuote: string, backslashEscapes: boolean): number {
  let i = from;
  while (i < sql.length) {
    const ch = sql[i];
    if (backslashEscapes && ch === '\\') {
      i += 2;
      continue;
    }
    if (ch === closingQuote) {
      if (sql[i + 1] === closingQuote) {
        i += 2;
        continue;
      }
      return i + 1;
    }
    i++;
  }
  return sql.length;
}
