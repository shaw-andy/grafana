import { camelCase } from 'lodash';

const specialChars = ['(', '[', '{', '}', ']', ')', '\\', '|', '*', '+', '-', '.', '?', '<', '>', '#', '&', '^', '$'];
const specialMatcher = '([\\' + specialChars.join('\\') + '])';
const specialCharEscape = new RegExp(specialMatcher, 'g');
const specialCharUnescape = new RegExp('(\\\\)' + specialMatcher, 'g');

export function escapeStringForRegex(value: string) {
  if (!value) {
    return value;
  }

  return value.replace(specialCharEscape, '\\$1');
}

export function unEscapeStringFromRegex(value: string) {
  if (!value) {
    return value;
  }

  return value.replace(specialCharUnescape, '$2');
}

export function stringStartsAsRegEx(str: string): boolean {
  if (!str) {
    return false;
  }

  return str[0] === '/';
}

export function stringToJsRegex(str: string): RegExp {
  if (!stringStartsAsRegEx(str)) {
    assertBoundedBacktracking(str, str);
    return new RegExp(`^${str}$`);
  }

  const match = str.match(new RegExp('^/(.*?)/(g?i?m?y?s?)$'));

  if (!match) {
    throw new Error(`'${str}' is not a valid regular expression.`);
  }

  assertBoundedBacktracking(match[1], str);
  return new RegExp(match[1], match[2]);
}

interface RegexGroupScan {
  // Upper bound on the ways the body can match the same text; 0 when it contains no quantifier.
  branching: number;
  hasAlternation: boolean;
}

const braceQuantifier = /^\{(\d+)(,(\d*))?\}/;
const maxRepeatedGroupBranching = 1000;

/**
 * Patterns such as `(a+)+`, `(a|aa)*` or `(a?){50}` backtrack exponentially against a near-match,
 * which freezes the browser tab running them. Saved patterns come from dashboards and panel options,
 * so refuse any repeated group whose body is alternated or can split the same text too many ways.
 * Small bounded repeats such as `(\d{1,3}\.){3}` stay allowed.
 */
function assertBoundedBacktracking(source: string, original: string) {
  const groups: RegexGroupScan[] = [{ branching: 0, hasAlternation: false }];
  let lastGroup: RegexGroupScan | undefined;
  let i = 0;

  while (i < source.length) {
    const char = source[i];
    const current = groups[groups.length - 1];

    if (char === '\\') {
      lastGroup = undefined;
      i += 2;
      continue;
    }

    if (char === '[') {
      i++;
      while (i < source.length && source[i] !== ']') {
        i += source[i] === '\\' ? 2 : 1;
      }
      lastGroup = undefined;
      i++;
      continue;
    }

    if (char === '(') {
      groups.push({ branching: 0, hasAlternation: false });
      lastGroup = undefined;
      i += groupPrefixLength(source, i);
      continue;
    }

    if (char === ')') {
      const closed = groups.length > 1 ? groups.pop()! : current;
      const parent = groups[groups.length - 1];
      parent.branching = Math.max(parent.branching, closed.branching);
      parent.hasAlternation ||= closed.hasAlternation;
      lastGroup = closed;
      i++;
      continue;
    }

    if (char === '|') {
      current.hasAlternation = true;
      lastGroup = undefined;
      i++;
      continue;
    }

    let maxRepeat: number | undefined;
    let quantifierLength = 1;
    if (char === '*' || char === '+') {
      maxRepeat = Infinity;
    } else if (char === '?') {
      maxRepeat = 1;
    } else if (char === '{') {
      const brace = source.slice(i).match(braceQuantifier);
      if (brace) {
        quantifierLength = brace[0].length;
        maxRepeat = brace[2] === undefined ? Number(brace[1]) : brace[3] === '' ? Infinity : Number(brace[3]);
      }
    }

    if (maxRepeat === undefined) {
      lastGroup = undefined;
      i++;
      continue;
    }

    let branching = maxRepeat + 1;
    if (lastGroup && lastGroup.branching > 0) {
      branching = Math.pow(lastGroup.branching + 1, maxRepeat);
    }

    if (
      lastGroup &&
      maxRepeat > 1 &&
      (lastGroup.hasAlternation || (lastGroup.branching > 0 && branching > maxRepeatedGroupBranching))
    ) {
      throw new Error(
        `'${original}' is not a supported regular expression: a repeated group cannot contain an alternation or an unbounded quantifier.`
      );
    }

    current.branching = Math.max(current.branching, branching);
    lastGroup = undefined;
    i += quantifierLength;
    if (source[i] === '?') {
      i++;
    }
  }
}

function groupPrefixLength(source: string, start: number): number {
  if (source[start + 1] !== '?') {
    return 1;
  }

  const kind = source[start + 2];
  if (kind === '<' && source[start + 3] !== '=' && source[start + 3] !== '!') {
    const nameEnd = source.indexOf('>', start + 3);
    return nameEnd === -1 ? 3 : nameEnd - start + 1;
  }

  return kind === '<' ? 4 : 3;
}

export function stringToMs(str: string): number {
  if (!str) {
    return 0;
  }

  const nr = parseInt(str, 10);
  const unit = str.slice(String(nr).length);
  const s = 1000;
  const m = s * 60;
  const h = m * 60;
  const d = h * 24;

  switch (unit) {
    case 's':
      return nr * s;
    case 'm':
      return nr * m;
    case 'h':
      return nr * h;
    case 'd':
      return nr * d;
    default:
      if (!unit) {
        return isNaN(nr) ? 0 : nr;
      }
      throw new Error('Not supported unit: ' + unit);
  }
}

export function toNumberString(value: number | undefined | null): string {
  if (value !== null && value !== undefined && Number.isFinite(value)) {
    return value.toString();
  }
  return '';
}

export function toIntegerOrUndefined(value: string): number | undefined {
  if (!value) {
    return undefined;
  }
  const v = parseInt(value, 10);
  return isNaN(v) ? undefined : v;
}

export function toFloatOrUndefined(value: string): number | undefined {
  if (!value) {
    return undefined;
  }
  const v = parseFloat(value);
  return isNaN(v) ? undefined : v;
}

export function toPascalCase(string: string) {
  const str = camelCase(string);
  return str.charAt(0).toUpperCase() + str.substring(1);
}

export function escapeRegex(value: string): string {
  return value.replace(/[\\^$*+?.()|[\]{}\/]/g, '\\$&');
}
