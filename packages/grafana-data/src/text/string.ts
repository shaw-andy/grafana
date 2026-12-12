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

export const MAX_REGEX_PATTERN_LENGTH = 1000;

interface RegexGroupScan {
  repeats: boolean;
  alternates: boolean;
}

const BACKREFERENCE = 'backreference';

/**
 * Saved patterns run on the browser main thread against query results, so a pattern that can
 * backtrack exponentially freezes the tab. Reject the shapes that cause it: a repeated group that
 * itself contains repetition or alternation, e.g. `(a+)+`, `(a|a)*`, `(.*x){20}`, and repeated
 * backreferences.
 */
export function assertBoundedRegexSource(source: string): void {
  if (source.length > MAX_REGEX_PATTERN_LENGTH) {
    throw new Error(`Regular expression is longer than ${MAX_REGEX_PATTERN_LENGTH} characters.`);
  }

  const stack: RegexGroupScan[] = [{ repeats: false, alternates: false }];
  let quantifiable: RegexGroupScan | typeof BACKREFERENCE | 'atom' | null = null;

  for (let i = 0; i < source.length; i++) {
    const char = source[i];
    const top = stack[stack.length - 1];

    if (char === '\\') {
      const next = source[i + 1] ?? '';
      quantifiable = /[1-9]/.test(next) || next === 'k' ? BACKREFERENCE : 'atom';
      i++;
      continue;
    }

    if (char === '[') {
      i++;
      while (i < source.length && source[i] !== ']') {
        if (source[i] === '\\') {
          i++;
        }
        i++;
      }
      quantifiable = 'atom';
      continue;
    }

    if (char === '(') {
      stack.push({ repeats: false, alternates: false });
      if (source[i + 1] === '?') {
        const prefix = source.slice(i + 1).match(/^\?(?::|=|!|<=|<!|<[^>]*>)/);
        if (prefix) {
          i += prefix[0].length;
        }
      }
      quantifiable = null;
      continue;
    }

    if (char === ')') {
      if (stack.length > 1) {
        const group = stack.pop()!;
        const parent = stack[stack.length - 1];
        parent.repeats = parent.repeats || group.repeats;
        parent.alternates = parent.alternates || group.alternates;
        quantifiable = group;
      } else {
        quantifiable = 'atom';
      }
      continue;
    }

    if (char === '|') {
      top.alternates = true;
      quantifiable = null;
      continue;
    }

    let repeats: boolean | undefined;
    if (char === '*' || char === '+') {
      repeats = true;
    } else if (char === '?') {
      repeats = false;
    } else if (char === '{') {
      const braces = source.slice(i).match(/^\{(\d+)(,(\d*))?\}/);
      if (braces) {
        const max = braces[2] === undefined ? Number(braces[1]) : braces[3] === '' ? Infinity : Number(braces[3]);
        repeats = max > 1;
        i += braces[0].length - 1;
      }
    }

    if (repeats === undefined) {
      quantifiable = 'atom';
      continue;
    }

    if (repeats) {
      if (
        quantifiable === BACKREFERENCE ||
        (quantifiable !== null && quantifiable !== 'atom' && (quantifiable.repeats || quantifiable.alternates))
      ) {
        throw new Error('Regular expression repeats a group that already repeats or alternates.');
      }
      top.repeats = true;
    }
    if (source[i + 1] === '?') {
      i++;
    }
    quantifiable = null;
  }
}

export function stringToJsRegex(str: string): RegExp {
  if (!stringStartsAsRegEx(str)) {
    assertBoundedRegexSource(str);
    return new RegExp(`^${str}$`);
  }

  const match = str.match(new RegExp('^/(.*?)/(g?i?m?y?s?)$'));

  if (!match) {
    throw new Error(`'${str}' is not a valid regular expression.`);
  }

  assertBoundedRegexSource(match[1]);
  return new RegExp(match[1], match[2]);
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
