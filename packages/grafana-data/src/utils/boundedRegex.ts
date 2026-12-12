import { stringToJsRegex } from '../text/string';

export const MAX_REGEX_VALUE_MAPPING_PATTERN_LENGTH = 256;

// Upper bound on backtracking paths the regex engine may explore for one value.
// JavaScript regexes cannot be interrupted, so patterns whose worst case exceeds
// this for the value being matched are not run at all.
const MAX_MATCH_PATHS = 1_000_000;

type Node =
  | { kind: 'atom'; literal?: string }
  | { kind: 'group'; alternatives: Node[][] }
  | { kind: 'quantifier'; node: Node; min: number; max: number }
  | { kind: 'anchor'; start?: boolean };

interface CompiledPattern {
  regex: RegExp;
  alternatives: Node[][];
  anchored: boolean;
  ignoreCase: boolean;
}

const cache = new Map<string, CompiledPattern | null>();
const MAX_CACHE_SIZE = 500;

function parse(source: string): Node[][] | null {
  let pos = 0;

  function parseAlternatives(): Node[][] | null {
    const alternatives: Node[][] = [[]];
    while (pos < source.length) {
      const ch = source[pos];
      if (ch === ')') {
        return alternatives;
      }
      if (ch === '|') {
        pos++;
        alternatives.push([]);
        continue;
      }

      const atom = parseAtom();
      if (!atom) {
        return null;
      }

      const quantified = parseQuantifier(atom);
      alternatives[alternatives.length - 1].push(quantified);
    }
    return alternatives;
  }

  function parseAtom(): Node | null {
    const ch = source[pos];
    if (ch === '^' || ch === '$') {
      pos++;
      return { kind: 'anchor', start: ch === '^' };
    }
    if (ch === '(') {
      pos++;
      if (source[pos] === '?') {
        const named = /^\?<([A-Za-z_$][\w$]*)>/.exec(source.slice(pos));
        if (named) {
          pos += named[0].length;
        } else {
          const prefix = /^\?(:|=|!|<=|<!)/.exec(source.slice(pos));
          if (!prefix) {
            return null;
          }
          pos += prefix[0].length;
        }
      }
      const alternatives = parseAlternatives();
      if (!alternatives || source[pos] !== ')') {
        return null;
      }
      pos++;
      return { kind: 'group', alternatives };
    }
    if (ch === '[') {
      pos++;
      if (source[pos] === '^') {
        pos++;
      }
      if (source[pos] === ']') {
        pos++;
      }
      while (pos < source.length && source[pos] !== ']') {
        pos += source[pos] === '\\' ? 2 : 1;
      }
      if (source[pos] !== ']') {
        return null;
      }
      pos++;
      return { kind: 'atom' };
    }
    if (ch === '\\') {
      const next = source[pos + 1];
      if (next === undefined) {
        return null;
      }
      // Backreferences can make matching exponential regardless of structure.
      if (/[1-9]/.test(next) || (next === 'k' && source[pos + 2] === '<')) {
        return null;
      }
      pos += 2;
      if (next === 'b' || next === 'B') {
        return { kind: 'anchor' };
      }
      return /[A-Za-z0-9]/.test(next) ? { kind: 'atom' } : { kind: 'atom', literal: next };
    }
    pos++;
    return ch === '.' ? { kind: 'atom' } : { kind: 'atom', literal: ch };
  }

  function parseQuantifier(node: Node): Node {
    let min: number;
    let max: number;
    const ch = source[pos];
    if (ch === '*') {
      [min, max] = [0, Infinity];
      pos++;
    } else if (ch === '+') {
      [min, max] = [1, Infinity];
      pos++;
    } else if (ch === '?') {
      [min, max] = [0, 1];
      pos++;
    } else if (ch === '{') {
      const braces = /^\{(\d+)(,(\d*))?\}/.exec(source.slice(pos));
      if (!braces) {
        return node;
      }
      min = Number(braces[1]);
      max = braces[2] === undefined ? min : braces[3] === '' ? Infinity : Number(braces[3]);
      pos += braces[0].length;
    } else {
      return node;
    }
    if (source[pos] === '?') {
      pos++;
    }
    return { kind: 'quantifier', node, min, max };
  }

  const alternatives = parseAlternatives();
  if (!alternatives || pos !== source.length) {
    return null;
  }
  return alternatives;
}

function firstLiteral(sequence: Node[], ignoreCase: boolean): string | undefined {
  const first = sequence[0];
  if (first?.kind === 'atom' && first.literal !== undefined) {
    return ignoreCase ? first.literal.toLowerCase() : first.literal;
  }
  return undefined;
}

function alternativesPaths(alternatives: Node[][], n: number, ignoreCase: boolean): number {
  const costs = alternatives.map((sequence) => sequencePaths(sequence, n, ignoreCase));
  // Branches that start with distinct literal characters cannot both match at the same position.
  const firsts = alternatives.map((sequence) => firstLiteral(sequence, ignoreCase));
  const exclusive = firsts.every((first) => first !== undefined) && new Set(firsts).size === firsts.length;
  return exclusive ? Math.max(...costs) : costs.reduce((sum, cost) => sum + cost, 0);
}

function sequencePaths(sequence: Node[], n: number, ignoreCase: boolean): number {
  let paths = 1;
  for (const node of sequence) {
    paths *= nodePaths(node, n, ignoreCase);
    if (paths > MAX_MATCH_PATHS) {
      return Infinity;
    }
  }
  return paths;
}

function nodePaths(node: Node, n: number, ignoreCase: boolean): number {
  switch (node.kind) {
    case 'atom':
    case 'anchor':
      return 1;
    case 'group':
      return alternativesPaths(node.alternatives, n, ignoreCase);
    case 'quantifier': {
      const inner = nodePaths(node.node, n, ignoreCase);
      if (!Number.isFinite(inner)) {
        return Infinity;
      }
      const repeats = Math.min(node.max, n + 1);
      if (node.min === node.max) {
        return inner ** repeats;
      }
      if (inner === 1) {
        return repeats + 1;
      }
      return (inner ** (repeats + 1) - 1) / (inner - 1);
    }
  }
}

function compile(pattern: string): CompiledPattern | null {
  if (pattern.length > MAX_REGEX_VALUE_MAPPING_PATTERN_LENGTH) {
    return null;
  }

  let regex: RegExp;
  try {
    regex = stringToJsRegex(pattern);
  } catch {
    return null;
  }

  const alternatives = parse(regex.source);
  if (!alternatives) {
    return null;
  }

  const anchored =
    !regex.multiline &&
    alternatives.every((sequence) => {
      const first = sequence[0];
      return first?.kind === 'anchor' && first.start === true;
    });

  return { regex, alternatives, anchored, ignoreCase: regex.ignoreCase };
}

function getCompiled(pattern: string): CompiledPattern | null {
  let compiled = cache.get(pattern);
  if (compiled === undefined) {
    compiled = compile(pattern);
    if (cache.size >= MAX_CACHE_SIZE) {
      cache.clear();
    }
    cache.set(pattern, compiled);
  }
  return compiled;
}

/**
 * Compiles a saved regex value mapping pattern and returns it only when it is valid,
 * within the length limit, and cannot backtrack excessively on the given value.
 */
export function getBoundedValueMappingRegex(pattern: unknown, value: string): RegExp | null {
  if (typeof pattern !== 'string') {
    return null;
  }

  const compiled = getCompiled(pattern);
  if (!compiled) {
    return null;
  }

  const n = value.length;
  const starts = compiled.anchored ? 1 : n + 1;
  const paths = starts * alternativesPaths(compiled.alternatives, n, compiled.ignoreCase);
  if (!(paths <= MAX_MATCH_PATHS)) {
    return null;
  }

  compiled.regex.lastIndex = 0;
  return compiled.regex;
}
