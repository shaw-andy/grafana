import { spawn } from 'child_process';
import path from 'path';

/**
 * Duplicate span ids are renamed by appending a count, then the trace tree is
 * keyed by that id and walked with no record of nodes already queued.
 * A synchronous walk that never returns cannot be timed out on the Jest
 * thread, so each case runs in a child process.
 */
const runnerPath = path.join(__dirname, 'span-id-collision.runner.cjs');
const CASE_TIMEOUT_MS = 2000;

const TRACE_ID = 'trace-1';

type RefType = 'CHILD_OF' | 'FOLLOWS_FROM';

interface SpanSpec {
  spanID: string;
  parentSpanID?: string;
  refType?: RefType;
  operationName: string;
  startTime: number;
}

interface TraceSummary {
  spanIDs: string[];
  operationNames: string[];
  childSpanIds: string[][];
}

function span(spec: SpanSpec) {
  return {
    traceID: TRACE_ID,
    spanID: spec.spanID,
    operationName: spec.operationName,
    processID: 'p1',
    startTime: spec.startTime,
    duration: 10,
    flags: 0,
    tags: [],
    logs: [],
    references: spec.parentSpanID
      ? [{ refType: spec.refType ?? 'CHILD_OF', spanID: spec.parentSpanID, traceID: TRACE_ID }]
      : [],
  };
}

function traceResponse(specs: SpanSpec[]) {
  return {
    traceID: TRACE_ID,
    processes: { p1: { serviceName: 'checkout', tags: [] } },
    spans: specs.map(span),
  };
}

/** The reported trace: A, A child-of A_1, then A_1 with no parent. */
function collidingSpans(refType: RefType): SpanSpec[] {
  return [
    { spanID: 'span-a', operationName: 'root-op', startTime: 1000 },
    { spanID: 'span-a', parentSpanID: 'span-a_1', refType, operationName: 'dup-op', startTime: 2000 },
    { spanID: 'span-a_1', operationName: 'other-op', startTime: 3000 },
  ];
}

/**
 * The renamed id of the duplicate is itself taken, and that next suffix is
 * taken too. One extra suffix attempt still leaves two spans on one id.
 */
function nestedCollidingSpans(refType: RefType): SpanSpec[] {
  return [
    ...collidingSpans(refType),
    { spanID: 'span-a_1_1', parentSpanID: 'span-a', refType, operationName: 'fourth-op', startTime: 4000 },
  ];
}

function column(name: string, values: unknown[]) {
  return { name, values };
}

function traceFrame(specs: SpanSpec[], link: 'parent' | 'follows') {
  return {
    length: specs.length,
    fields: [
      column(
        'traceID',
        specs.map(() => TRACE_ID)
      ),
      column(
        'spanID',
        specs.map((spec) => spec.spanID)
      ),
      column(
        'parentSpanID',
        specs.map((spec) => (link === 'parent' ? (spec.parentSpanID ?? '') : ''))
      ),
      column(
        'operationName',
        specs.map((spec) => spec.operationName)
      ),
      column(
        'serviceName',
        specs.map(() => 'checkout')
      ),
      column(
        'serviceTags',
        specs.map(() => [])
      ),
      column(
        'startTime',
        specs.map((spec) => spec.startTime)
      ),
      column(
        'duration',
        specs.map(() => 1)
      ),
      column(
        'tags',
        specs.map(() => [])
      ),
      column(
        'references',
        specs.map((spec) =>
          link === 'follows' && spec.parentSpanID ? [{ spanID: spec.parentSpanID, traceID: TRACE_ID }] : []
        )
      ),
    ],
  };
}

function singleFieldFrame(specs: SpanSpec[]) {
  return {
    length: 1,
    fields: [{ name: 'trace', values: [traceResponse(specs)] }],
  };
}

function runCase(request: unknown): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [runnerPath], { stdio: ['pipe', 'pipe', 'pipe'] });
    let settled = false;
    let stdout = '';
    let stderr = '';
    const finish = (err: Error | undefined, value?: Record<string, unknown>) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      if (err) {
        reject(err);
      } else {
        resolve(value!);
      }
    };
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      finish(new Error(`trace transform did not finish within ${CASE_TIMEOUT_MS}ms`));
    }, CASE_TIMEOUT_MS);

    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString();
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString();
    });
    child.on('error', (err) => finish(err));
    child.on('exit', (code, signal) => {
      if (signal === 'SIGKILL') {
        return;
      }
      if (code !== 0) {
        finish(new Error(`runner exited ${code}: ${stderr || stdout}`));
        return;
      }
      try {
        finish(undefined, JSON.parse(stdout));
      } catch (err) {
        finish(new Error(`runner output was not JSON (${stdout}): ${err}`));
      }
    });
    child.stdin.write(JSON.stringify(request));
    child.stdin.end();
  });
}

function assertFiniteSpanTree(trace: TraceSummary, presentOperations: string[]) {
  expect(trace.spanIDs).toContain('span-a');
  expect(new Set(trace.spanIDs).size).toBe(trace.spanIDs.length);
  for (const operationName of presentOperations) {
    expect(trace.operationNames).toContain(operationName);
  }
  expect(trace.childSpanIds).toHaveLength(trace.spanIDs.length);

  const children = new Map<string, string[]>();
  trace.spanIDs.forEach((spanID, index) => {
    children.set(spanID, trace.childSpanIds[index]);
  });

  for (const start of trace.spanIDs) {
    const seen = new Set<string>();
    const stack = [start];
    while (stack.length) {
      const spanID = stack.pop()!;
      expect(seen.has(spanID)).toBe(false);
      seen.add(spanID);
      expect(seen.size).toBeLessThanOrEqual(trace.spanIDs.length);
      for (const childID of children.get(spanID) ?? []) {
        if (children.has(childID)) {
          stack.push(childID);
        }
      }
    }
  }
}

describe('colliding span ids', () => {
  it.each([
    ['CHILD_OF', collidingSpans('CHILD_OF'), ['root-op', 'other-op']],
    ['FOLLOWS_FROM', collidingSpans('FOLLOWS_FROM'), ['root-op', 'other-op']],
    ['nested CHILD_OF', nestedCollidingSpans('CHILD_OF'), ['root-op', 'other-op', 'fourth-op']],
    ['nested FOLLOWS_FROM', nestedCollidingSpans('FOLLOWS_FROM'), ['root-op', 'other-op', 'fourth-op']],
  ] as const)(
    'transformTraceData finishes on a %s collision and keeps distinct span ids',
    async (_label, specs, operations) => {
      const result = await runCase({ kind: 'transformTraceData', trace: traceResponse(specs) });
      expect(result.trace).not.toBeNull();
      assertFiniteSpanTree(result.trace as TraceSummary, [...operations]);
    }
  );

  it.each([
    ['parentSpanID', 'parent' as const],
    ['follows-from references', 'follows' as const],
  ])('transformDataFrames finishes on a dataframe %s collision', async (_label, link) => {
    const result = await runCase({
      kind: 'transformDataFrames',
      frame: traceFrame(collidingSpans('CHILD_OF'), link),
    });
    expect(result.trace).not.toBeNull();
    assertFiniteSpanTree(result.trace as TraceSummary, ['root-op', 'other-op']);
  });

  it('transformDataFrames finishes when the legacy single-field trace JSON collides', async () => {
    const result = await runCase({
      kind: 'transformDataFrames',
      frame: singleFieldFrame(nestedCollidingSpans('CHILD_OF')),
    });
    expect(result.trace).not.toBeNull();
    assertFiniteSpanTree(result.trace as TraceSummary, ['root-op', 'other-op', 'fourth-op']);
  });

  it('getTraceSpanIdsAsTree walks a renamed duplicate id once', async () => {
    // Span list after the transform renames the second span onto an id the third span already uses.
    const trace = traceResponse([
      { spanID: 'span-a', operationName: 'root-op', startTime: 1000 },
      { spanID: 'span-a_1', parentSpanID: 'span-a_1', operationName: 'dup-op', startTime: 2000 },
      { spanID: 'span-a_1', operationName: 'other-op', startTime: 3000 },
    ]);
    const result = await runCase({ kind: 'treeWalk', trace });
    expect(result.values).toEqual(['__root__', 'span-a', 'span-a_1']);
  });

  it.each([
    ['self', ['__root__', 'span-a']],
    ['pair', ['__root__', 'span-a', 'span-b']],
  ] as const)('TreeNode.walk visits each node once when children %s-cycle', async (shape, values) => {
    const result = await runCase({ kind: 'walk', shape });
    expect(result.values).toEqual(values);
  });
});
