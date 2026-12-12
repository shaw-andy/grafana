/**
 * A regular expression matcher for patterns that come from saved dashboards or query data.
 *
 * The browser's RegExp engine backtracks, so a pattern such as `(a+)+$` can take exponential
 * time and there is no way to time it out. This matcher simulates the pattern as an NFA
 * (Thompson/Pike), which runs in O(pattern size × subject length) for every pattern. It
 * supports the RegExp syntax without flags except backreferences and lookarounds, which
 * cannot be matched in linear time and are rejected.
 */

const MAX_PATTERN_LENGTH = 1000;
const MAX_REPEAT = 100;
const MAX_PROGRAM_SIZE = 5000;

type CharTest = (char: string) => boolean;
type AssertKind = 'start' | 'end' | 'wordBoundary' | 'notWordBoundary';

type Node =
  | { type: 'char'; test: CharTest }
  | { type: 'assert'; kind: AssertKind }
  | { type: 'seq'; items: Node[] }
  | { type: 'alt'; options: Node[] }
  | { type: 'repeat'; node: Node; min: number; max: number };

type Instruction =
  | { op: 'char'; test: CharTest }
  | { op: 'assert'; kind: AssertKind }
  | { op: 'split'; x: number; y: number }
  | { op: 'jmp'; to: number }
  | { op: 'match' };

const DIGIT = /\d/;
const WORD = /\w/;
const SPACE = /\s/;
const LINE_TERMINATOR = /[\n\r\u2028\u2029]/;

const isWordChar = (char: string | undefined) => char !== undefined && WORD.test(char);

const ESCAPE_CLASSES: Record<string, CharTest> = {
  d: (c) => DIGIT.test(c),
  D: (c) => !DIGIT.test(c),
  w: (c) => WORD.test(c),
  W: (c) => !WORD.test(c),
  s: (c) => SPACE.test(c),
  S: (c) => !SPACE.test(c),
};

const CONTROL_ESCAPES: Record<string, string> = { n: '\n', r: '\r', t: '\t', f: '\f', v: '\v', '0': '\0' };

class PatternError extends Error {
  constructor(message: string) {
    super(`Invalid match pattern: ${message}`);
  }
}

class Parser {
  private pos = 0;
  private readonly source: string;

  constructor(source: string) {
    this.source = source;
  }

  parse(): Node {
    const node = this.parseAlternation();
    if (this.pos < this.source.length) {
      throw new PatternError('unmatched )');
    }
    return node;
  }

  private peek(offset = 0): string | undefined {
    return this.source[this.pos + offset];
  }

  private parseAlternation(): Node {
    const options = [this.parseSequence()];
    while (this.peek() === '|') {
      this.pos++;
      options.push(this.parseSequence());
    }
    return options.length === 1 ? options[0] : { type: 'alt', options };
  }

  private parseSequence(): Node {
    const items: Node[] = [];
    while (this.pos < this.source.length && this.peek() !== '|' && this.peek() !== ')') {
      items.push(this.parseQuantifier(this.parseAtom()));
    }
    return { type: 'seq', items };
  }

  private parseQuantifier(atom: Node): Node {
    let node = atom;
    for (;;) {
      const char = this.peek();
      let bounds: [number, number] | undefined;

      if (char === '*') {
        this.pos++;
        bounds = [0, Infinity];
      } else if (char === '+') {
        this.pos++;
        bounds = [1, Infinity];
      } else if (char === '?') {
        this.pos++;
        bounds = [0, 1];
      } else if (char === '{') {
        bounds = this.parseBraces();
      }

      if (!bounds) {
        return node;
      }
      if (node.type === 'assert') {
        throw new PatternError('nothing to repeat');
      }
      if (this.peek() === '?') {
        this.pos++;
      }
      node = { type: 'repeat', node, min: bounds[0], max: bounds[1] };
    }
  }

  // Not a valid `{n}`, `{n,}` or `{n,m}` means a literal brace, as RegExp treats it without the u flag.
  private parseBraces(): [number, number] | undefined {
    const found = /^\{(\d+)(,(\d*))?\}/.exec(this.source.slice(this.pos, this.pos + 16));
    if (!found) {
      return undefined;
    }
    const min = Number(found[1]);
    const max = found[2] === undefined ? min : found[3] === '' ? Infinity : Number(found[3]);
    if (max < min) {
      throw new PatternError('numbers out of order in {} quantifier');
    }
    if (min > MAX_REPEAT || (max !== Infinity && max > MAX_REPEAT)) {
      throw new PatternError(`repeat counts above ${MAX_REPEAT} are not supported`);
    }
    this.pos += found[0].length;
    return [min, max];
  }

  private parseAtom(): Node {
    const char = this.source[this.pos++];

    switch (char) {
      case '(':
        return this.parseGroup();
      case ')':
        throw new PatternError('unmatched )');
      case '[':
        return { type: 'char', test: this.parseClass() };
      case '.':
        return { type: 'char', test: (c) => !LINE_TERMINATOR.test(c) };
      case '^':
        return { type: 'assert', kind: 'start' };
      case '$':
        return { type: 'assert', kind: 'end' };
      case '*':
      case '+':
      case '?':
        throw new PatternError('nothing to repeat');
      case '\\':
        return this.parseEscape();
      default:
        return literal(char);
    }
  }

  private parseGroup(): Node {
    if (this.peek() === '?') {
      if (this.peek(1) === ':') {
        this.pos += 2;
      } else if (this.peek(1) === '<' && this.peek(2) !== '=' && this.peek(2) !== '!') {
        const end = this.source.indexOf('>', this.pos);
        if (end === -1) {
          throw new PatternError('unterminated group name');
        }
        this.pos = end + 1;
      } else {
        throw new PatternError('lookarounds are not supported');
      }
    }

    const node = this.parseAlternation();
    if (this.peek() !== ')') {
      throw new PatternError('unterminated group');
    }
    this.pos++;
    return node;
  }

  private parseEscape(): Node {
    const char = this.source[this.pos++];
    if (char === undefined) {
      throw new PatternError('\\ at end of pattern');
    }
    if (char === 'b') {
      return { type: 'assert', kind: 'wordBoundary' };
    }
    if (char === 'B') {
      return { type: 'assert', kind: 'notWordBoundary' };
    }
    if (/[1-9]/.test(char) || char === 'k') {
      throw new PatternError('backreferences are not supported');
    }
    if (ESCAPE_CLASSES[char]) {
      return { type: 'char', test: ESCAPE_CLASSES[char] };
    }
    return literal(this.escapedChar(char));
  }

  // Shared by atoms and classes; `char` has already been consumed.
  private escapedChar(char: string): string {
    if (CONTROL_ESCAPES[char] !== undefined) {
      return CONTROL_ESCAPES[char];
    }
    const hex = char === 'x' ? 2 : char === 'u' ? 4 : 0;
    if (hex) {
      const digits = this.source.slice(this.pos, this.pos + hex);
      if (new RegExp(`^[0-9a-fA-F]{${hex}}$`).test(digits)) {
        this.pos += hex;
        return String.fromCharCode(parseInt(digits, 16));
      }
    }
    return char;
  }

  private parseClass(): CharTest {
    const negated = this.peek() === '^';
    if (negated) {
      this.pos++;
    }

    const tests: CharTest[] = [];
    while (this.peek() !== ']') {
      if (this.pos >= this.source.length) {
        throw new PatternError('unterminated character class');
      }
      const start = this.parseClassAtom();

      if (this.peek() === '-' && this.peek(1) !== ']' && this.peek(1) !== undefined) {
        this.pos++;
        const end = this.parseClassAtom();
        if (typeof start !== 'string' || typeof end !== 'string') {
          throw new PatternError('invalid character class range');
        }
        if (start > end) {
          throw new PatternError('range out of order in character class');
        }
        tests.push((c) => c >= start && c <= end);
      } else {
        tests.push(typeof start === 'string' ? (c) => c === start : start);
      }
    }
    this.pos++;

    return (c) => tests.some((test) => test(c)) !== negated;
  }

  private parseClassAtom(): string | CharTest {
    const char = this.source[this.pos++];
    if (char !== '\\') {
      return char;
    }
    const escaped = this.source[this.pos++];
    if (escaped === undefined) {
      throw new PatternError('\\ at end of pattern');
    }
    if (escaped === 'b') {
      return '\b';
    }
    return ESCAPE_CLASSES[escaped] ?? this.escapedChar(escaped);
  }
}

function literal(char: string): Node {
  return { type: 'char', test: (c) => c === char };
}

function compile(root: Node): Instruction[] {
  const program: Instruction[] = [];

  const emit = (instruction: Instruction) => {
    if (program.length >= MAX_PROGRAM_SIZE) {
      throw new PatternError('pattern is too large');
    }
    program.push(instruction);
    return program.length - 1;
  };

  const visit = (node: Node): void => {
    switch (node.type) {
      case 'char':
        emit({ op: 'char', test: node.test });
        return;
      case 'assert':
        emit({ op: 'assert', kind: node.kind });
        return;
      case 'seq':
        node.items.forEach(visit);
        return;
      case 'alt': {
        const jumps: number[] = [];
        node.options.forEach((option, index) => {
          if (index === node.options.length - 1) {
            visit(option);
            return;
          }
          const split = emit({ op: 'split', x: program.length + 1, y: -1 });
          visit(option);
          jumps.push(emit({ op: 'jmp', to: -1 }));
          program[split] = { op: 'split', x: split + 1, y: program.length };
        });
        jumps.forEach((jump) => (program[jump] = { op: 'jmp', to: program.length }));
        return;
      }
      case 'repeat': {
        for (let i = 0; i < node.min; i++) {
          visit(node.node);
        }
        if (node.max === Infinity) {
          const split = emit({ op: 'split', x: program.length + 1, y: -1 });
          visit(node.node);
          emit({ op: 'jmp', to: split });
          program[split] = { op: 'split', x: split + 1, y: program.length };
          return;
        }
        const splits: number[] = [];
        for (let i = node.min; i < node.max; i++) {
          splits.push(emit({ op: 'split', x: program.length + 1, y: -1 }));
          visit(node.node);
        }
        splits.forEach((split) => (program[split] = { op: 'split', x: split + 1, y: program.length }));
        return;
      }
    }
  };

  visit(root);
  emit({ op: 'match' });
  return program;
}

function assertHolds(kind: AssertKind, subject: string, pos: number): boolean {
  switch (kind) {
    case 'start':
      return pos === 0;
    case 'end':
      return pos === subject.length;
    case 'wordBoundary':
      return isWordChar(subject[pos - 1]) !== isWordChar(subject[pos]);
    case 'notWordBoundary':
      return isWordChar(subject[pos - 1]) === isWordChar(subject[pos]);
  }
}

// Each program counter is visited at most once per subject position, which bounds the work.
function run(program: Instruction[], subject: string): boolean {
  const seen = new Int32Array(program.length).fill(-1);
  let current: number[] = [];

  // Returns true once the closure reaches `match`.
  const addThread = (list: number[], start: number, pos: number): boolean => {
    const stack = [start];
    while (stack.length > 0) {
      const pc = stack.pop()!;
      if (seen[pc] === pos) {
        continue;
      }
      seen[pc] = pos;

      const instruction = program[pc];
      switch (instruction.op) {
        case 'match':
          return true;
        case 'char':
          list.push(pc);
          break;
        case 'jmp':
          stack.push(instruction.to);
          break;
        case 'split':
          stack.push(instruction.y, instruction.x);
          break;
        case 'assert':
          if (assertHolds(instruction.kind, subject, pos)) {
            stack.push(pc + 1);
          }
          break;
      }
    }
    return false;
  };

  for (let pos = 0; pos <= subject.length; pos++) {
    // Seeding the start state at every position makes the search unanchored, like RegExp.test.
    if (addThread(current, 0, pos)) {
      return true;
    }
    if (pos === subject.length) {
      break;
    }

    const char = subject[pos];
    const next: number[] = [];
    for (const pc of current) {
      const instruction = program[pc];
      if (instruction.op === 'char' && instruction.test(char) && addThread(next, pc + 1, pos + 1)) {
        return true;
      }
    }
    current = next;
  }

  return false;
}

/** Same result as `new RegExp(pattern).test(subject)`, in time linear in the subject. */
export function linearRegexTest(pattern: string, subject: string): boolean {
  if (pattern.length > MAX_PATTERN_LENGTH) {
    throw new PatternError(`patterns longer than ${MAX_PATTERN_LENGTH} characters are not supported`);
  }
  return run(compile(new Parser(pattern).parse()), subject);
}
