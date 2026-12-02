import { type ScopedVars } from '@grafana/data';
import { type TemplateSrv } from '@grafana/runtime';

import { interpolateVariable } from './common';

// Same expression TemplateSrv and scenes use to find variable references.
const variableRegex = /\$(\w+)|\[\[(\w+?)(?::(\w+))?\]\]|\${(\w+)(?:\.([^:^\}]+))?(?::([^\}]+))?}/g;

const simpleIdentifier = /^[A-Za-z_][A-Za-z0-9_]*$/;
// The characters Kusto accepts in entity names.
const entityName = /^[\p{L}\p{N}_ .-]+$/u;
const identifierStart = /[\p{L}_$]/u;
const identifierPart = /[\p{L}\p{Nd}_]/u;
const digit = /[0-9]/;
const hexDigit = /[0-9A-Fa-f]/;
const rawGuid = /[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}/y;
const singleCharEscapes = new Set(['\\', "'", '"', 'a', 'b', 'f', 'n', 'r', 't', 'v']);

// Kusto lexes these as a single literal token up to the closing parenthesis, so quotes inside are not strings.
const typedLiterals = new Set([
  'datetime',
  'date',
  'time',
  'timespan',
  'guid',
  'bool',
  'int',
  'long',
  'real',
  'double',
  'decimal',
  'int64',
  'int32',
]);

type Quote = "'" | '"';

interface CodeSegment {
  kind: 'code' | 'comment' | 'typed';
  text: string;
}

interface StringSegment {
  kind: 'regular' | 'verbatim' | 'multiline';
  /** The literal's opening text exactly as written, for example `h@'` or ```. */
  open: string;
  /** `h`, `H` or empty: the prefix that marks an obfuscated literal. */
  prefix: string;
  quote: string;
  content: string;
  closed: boolean;
}

type Segment = CodeSegment | StringSegment;

const isLineBreak = (ch: string | undefined) => ch === '\n' || ch === '\r';
// Comments, directives and typed literals, unlike string literals, also end at the Unicode line and
// paragraph separators.
const lineEnds = /[\r\n\u2028\u2029]+/g;
const isLineEnd = (ch: string | undefined) => isLineBreak(ch) || ch === '\u2028' || ch === '\u2029';

const otherQuote = (quote: Quote): Quote => (quote === "'" ? '"' : "'");

/**
 * Encodes text for a position inside a regular (backslash-escaped) string literal. A quote is not
 * backslash-escaped: the literal is closed, the quote is emitted in a literal of the other quote
 * type, and the literal is reopened. Kusto joins adjacent string literals into one value.
 */
function encodeRegular(text: string, quote: Quote, prefix: string, encodeDollar: boolean): string {
  let out = '';
  for (const ch of text) {
    if (ch === '\\') {
      out += '\\\\';
    } else if (ch === '\n') {
      out += '\\n';
    } else if (ch === '\r') {
      out += '\\r';
    } else if (ch === quote) {
      const other = otherQuote(quote);
      out += `${quote}${other}${quote}${other}${prefix}${quote}`;
    } else if (ch === '$' && encodeDollar) {
      // The backend expands $__ macros anywhere in the text, and their output contains quotes.
      out += '\\u0024';
    } else {
      out += ch;
    }
  }
  return out;
}

/**
 * Encodes text for a position inside a verbatim (@'...') string literal. Verbatim literals cannot
 * hold a line break, so line breaks (and `$`, see encodeRegular) are emitted in an adjacent regular
 * literal of the other quote type.
 */
function encodeVerbatim(text: string, quote: Quote, prefix: string, encodeDollar: boolean): string {
  const other = otherQuote(quote);
  const splice = (escaped: string) => `${quote}${other}${escaped}${other}${prefix}@${quote}`;
  let out = '';
  for (const ch of text) {
    if (ch === quote) {
      out += quote + quote;
    } else if (ch === '\n') {
      out += splice('\\n');
    } else if (ch === '\r') {
      out += splice('\\r');
    } else if (ch === '$' && encodeDollar) {
      out += splice('\\u0024');
    } else {
      out += ch;
    }
  }
  return out;
}

/**
 * Returns a Kusto string literal holding `value`. Template variable references are kept so they can
 * be substituted when the query runs; interpolateKustoQuery escapes them for this literal.
 */
export function kustoString(value: string): string {
  return `'${encodeRegular(value, "'", '', false)}'`;
}

/**
 * Returns a Kusto reference to the entity `name`: bare when it is a plain identifier, otherwise a
 * bracketed verbatim name. Template variable references are kept, as in kustoString.
 */
export function kustoIdentifier(name: string): string {
  return simpleIdentifier.test(name) ? name : `[@'${encodeVerbatim(name, "'", '', false)}']`;
}

/** Whether `name` can be passed to a backend macro such as $__timeFilter, which quotes it itself. */
export function isKustoEntityName(name: string): boolean {
  return entityName.test(name);
}

/** Length of the backslash escape at `pos`, or 0 when Kusto would end the literal there instead. */
function escapeLength(text: string, pos: number): number {
  const next = text[pos + 1];
  if (next === undefined) {
    return 0;
  }
  if (singleCharEscapes.has(next)) {
    return 2;
  }
  const hex = (count: number) => {
    const digits = text.slice(pos + 2, pos + 2 + count);
    return digits.length === count && [...digits].every((d) => hexDigit.test(d)) ? count + 2 : 0;
  };
  if (next === 'u') {
    return hex(4);
  }
  if (next === 'U') {
    return hex(8);
  }
  if (next === 'x') {
    return hex(2);
  }
  if (next >= '0' && next <= '7') {
    const second = text[pos + 2];
    if (second === undefined || second < '0' || second > '7') {
      return 2;
    }
    const third = text[pos + 3];
    return third !== undefined && third >= '0' && third <= '7' && next <= '3' ? 4 : 3;
  }
  return 0;
}

const fenceAt = (query: string, pos: number) =>
  query.startsWith('```', pos) || query.startsWith('~~~', pos) ? query.slice(pos, pos + 3) : undefined;

const isQuote = (ch: string | undefined): ch is Quote => ch === "'" || ch === '"';

/** Whether a string literal (after an optional `@`) starts at `pos`. */
const startsLiteral = (query: string, pos: number) => {
  const at = query[pos] === '@' ? pos + 1 : pos;
  return isQuote(query[at]) || fenceAt(query, at) !== undefined;
};

/** Scans the literal at `start`, which points just past any obfuscation prefix. */
function scanString(query: string, start: number, prefix: string): { segment: StringSegment; end: number } {
  const verbatim = query[start] === '@';
  const quoteStart = verbatim ? start + 1 : start;
  const fence = fenceAt(query, quoteStart);

  if (fence) {
    const contentStart = quoteStart + 3;
    const close = query.indexOf(fence, contentStart);
    const contentEnd = close === -1 ? query.length : close;
    return {
      segment: {
        kind: 'multiline',
        open: query.slice(start - prefix.length, contentStart),
        prefix,
        quote: fence,
        content: query.slice(contentStart, contentEnd),
        closed: close !== -1,
      },
      end: close === -1 ? contentEnd : contentEnd + 3,
    };
  }

  const quote = query[quoteStart];
  const contentStart = quoteStart + 1;
  let i = contentStart;
  while (i < query.length) {
    const ch = query[i];
    if (verbatim && ch === quote && query[i + 1] === quote) {
      i += 2;
      continue;
    }
    if (!verbatim && ch === '\\') {
      const length = escapeLength(query, i);
      if (length === 0) {
        break;
      }
      i += length;
      continue;
    }
    if (ch === quote || isLineBreak(ch)) {
      break;
    }
    i++;
  }
  const closed = query[i] === quote;
  return {
    segment: {
      kind: verbatim ? 'verbatim' : 'regular',
      open: query.slice(start - prefix.length, contentStart),
      prefix,
      quote,
      content: query.slice(contentStart, i),
      closed,
    },
    end: closed ? i + 1 : i,
  };
}

/** Splits a query into code and string literals, following the Kusto lexer's rules for both. */
function scanKusto(query: string): Segment[] {
  const segments: Segment[] = [];
  let code = '';
  const pushSegment = (segment: Segment) => {
    if (code) {
      segments.push({ kind: 'code', text: code });
      code = '';
    }
    segments.push(segment);
  };
  const toLineEnd = (from: number) => {
    let end = from;
    while (end < query.length && !isLineEnd(query[end])) {
      end++;
    }
    return end;
  };

  let i = 0;
  while (i < query.length) {
    const ch = query[i];

    if ((ch === '/' && query[i + 1] === '/') || ch === '#') {
      // A comment, or a directive, runs to the end of the line.
      const end = toLineEnd(i);
      pushSegment({ kind: 'comment', text: query.slice(i, end) });
      i = end;
      continue;
    }

    rawGuid.lastIndex = i;
    if (rawGuid.test(query)) {
      // A raw GUID literal ends after its last hex group, so a typed literal can follow directly.
      code += query.slice(i, rawGuid.lastIndex);
      i = rawGuid.lastIndex;
      continue;
    }

    if (identifierStart.test(ch)) {
      let end = i + 1;
      while (end < query.length && identifierPart.test(query[end])) {
        end++;
      }
      const word = query.slice(i, end);
      if (typedLiterals.has(word) && query[end] === '(') {
        let close = end;
        while (close < query.length && query[close] !== ')' && !isLineEnd(query[close])) {
          close++;
        }
        close = query[close] === ')' ? close + 1 : close;
        pushSegment({ kind: 'typed', text: query.slice(i, close) });
        i = close;
        continue;
      }
      if ((word === 'h' || word === 'H') && startsLiteral(query, end)) {
        const { segment, end: stringEnd } = scanString(query, end, word);
        pushSegment(segment);
        i = stringEnd;
        continue;
      }
      code += word;
      i = end;
      continue;
    }

    if (digit.test(ch)) {
      // A number followed by identifier characters is one identifier token, as in `1int`.
      let end = i + 1;
      while (end < query.length && identifierPart.test(query[end])) {
        end++;
      }
      code += query.slice(i, end);
      i = end;
      continue;
    }

    if (startsLiteral(query, i)) {
      const { segment, end } = scanString(query, i, '');
      pushSegment(segment);
      i = end;
      continue;
    }

    code += ch;
    i++;
  }

  if (code) {
    segments.push({ kind: 'code', text: code });
  }
  return segments;
}

/** Positions in regular literal content that fall inside a backslash escape. */
function escapedPositions(segment: StringSegment): Set<number> {
  const escaped = new Set<number>();
  if (segment.kind !== 'regular') {
    return escaped;
  }
  for (let i = 0; i < segment.content.length; i++) {
    if (segment.content[i] === '\\') {
      const length = Math.max(escapeLength(segment.content, i), 1);
      for (let j = 1; j < length; j++) {
        escaped.add(i + j);
      }
      i += length - 1;
    }
  }
  return escaped;
}

interface ReplaceOptions {
  /** Treat variables outside string literals as entity names, as the logs builder writes them. */
  identifiersInCode?: boolean;
}

/**
 * Substitutes template variables in a Kusto query. A variable inside a string literal is escaped for
 * that literal after substitution, so its value stays data. Outside literals the value is inserted
 * as written, unless `identifiersInCode` is set, in which case it is quoted as an entity name.
 */
export function interpolateKustoQuery(
  templateSrv: TemplateSrv,
  query: string | undefined,
  scopedVars: ScopedVars,
  options: ReplaceOptions = {}
): string {
  if (!query) {
    return templateSrv.replace(query, scopedVars, interpolateVariable);
  }

  const substitute = (reference: string): string | undefined => {
    const value = templateSrv.replace(reference, scopedVars, interpolateVariable);
    return value === reference ? undefined : value;
  };
  const replaceEach = (text: string, format: (value: string) => string) =>
    text.replace(variableRegex, (reference) => {
      const value = substitute(reference);
      return value === undefined ? reference : format(value);
    });

  return scanKusto(query)
    .map((segment) => {
      switch (segment.kind) {
        case 'comment':
          return replaceEach(segment.text, (value) => value.replace(lineEnds, ' '));
        case 'typed':
          if (options.identifiersInCode) {
            // The literal token ends at the first closing parenthesis or line end.
            return replaceEach(segment.text, (value) => value.replace(/[)\r\n\u2028\u2029]/g, ''));
          }
          return templateSrv.replace(segment.text, scopedVars, interpolateVariable);
        case 'code':
          if (options.identifiersInCode) {
            return replaceEach(segment.text, (value) =>
              simpleIdentifier.test(value) ? value : `[@'${encodeVerbatim(value, "'", '', true)}']`
            );
          }
          return templateSrv.replace(segment.text, scopedVars, interpolateVariable);
        default:
          return interpolateLiteral(segment, substitute);
      }
    })
    .join('');
}

function interpolateLiteral(segment: StringSegment, substitute: (reference: string) => string | undefined): string {
  const escaped = escapedPositions(segment);
  const pieces: Array<{ text: string; value: boolean }> = [];
  let last = 0;
  for (const match of segment.content.matchAll(variableRegex)) {
    const index = match.index ?? 0;
    if (escaped.has(index)) {
      continue;
    }
    const value = substitute(match[0]);
    if (value === undefined) {
      continue;
    }
    pieces.push({ text: segment.content.slice(last, index), value: false });
    pieces.push({ text: value, value: true });
    last = index + match[0].length;
  }

  const close = segment.closed ? segment.quote : '';
  if (pieces.length === 0) {
    return segment.open + segment.content + close;
  }
  pieces.push({ text: segment.content.slice(last), value: false });

  if (segment.kind === 'multiline') {
    // Multi-line literals have no escapes, so the whole literal is rewritten as a regular one.
    const body = pieces.map((p) => encodeRegular(p.text, '"', segment.prefix, p.value)).join('');
    return `${segment.prefix}"${body}${segment.closed ? '"' : ''}`;
  }

  const quote: Quote = segment.quote === '"' ? '"' : "'";
  const encode = segment.kind === 'verbatim' ? encodeVerbatim : encodeRegular;
  const body = pieces.map((p) => (p.value ? encode(p.text, quote, segment.prefix, true) : p.text)).join('');
  return segment.open + body + close;
}
