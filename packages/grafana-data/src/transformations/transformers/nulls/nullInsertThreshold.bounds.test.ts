import { spawnSync } from 'child_process';
import path from 'path';

import { FieldType } from '../../../types/dataFrame';

import { applyNullInsertThreshold } from './nullInsertThreshold';

// A viewer-sized series must not grow without a fixed ceiling. 10000 inserted
// points is enough to draw a gap and far below a 1ms step across a dashboard range.
const MAX_INSERTED_POINTS = 10_000;

// 2023-11-14T22:13:20.000Z. Adding 0.0001 to this value does not change it.
const ORIGIN = 1_700_000_000_000;
const WIDE_GAP_MS = 200_000;

const ENTRY = path.join(__dirname, 'nullInsertThreshold.ts');

function frame(
  times: number[],
  threshold: { insertNulls?: number | boolean; interval?: number }
): {
  length: number;
  fields: Array<{ name: string; type: FieldType; config: Record<string, unknown>; values: number[] }>;
} {
  return {
    length: times.length,
    fields: [
      {
        name: 'time',
        type: FieldType.time,
        config: threshold.interval == null ? {} : { interval: threshold.interval },
        values: times.slice(),
      },
      {
        name: 'value',
        type: FieldType.number,
        config:
          threshold.insertNulls == null
            ? {}
            : {
                custom: { insertNulls: threshold.insertNulls },
              },
        values: times.map(() => 1),
      },
    ],
  };
}

function expectCapped(length: number, originalLength: number) {
  expect(length).toBeGreaterThan(originalLength);
  expect(length).toBeLessThanOrEqual(originalLength + MAX_INSERTED_POINTS);
}

// The non-advancing step never returns on the thread that calls it. Run the
// real module in a process that can be killed, then assert on that result.
function runApply(
  opts: object,
  conditions: string[] = []
): { timedOut: boolean; length?: number; first?: number; error?: string } {
  const runner = `
    const esbuild = require('esbuild');
    const fs = require('fs');
    const opts = JSON.parse(fs.readFileSync(0, 'utf8'));
    const built = esbuild.buildSync({
      entryPoints: [process.env.ENTRY],
      bundle: true,
      format: 'cjs',
      platform: 'node',
      write: false,
      logLevel: 'silent',
      conditions: JSON.parse(process.env.CONDITIONS || '[]'),
    });
    const loaded = { exports: {} };
    const factory = new Function('exports', 'require', 'module', built.outputFiles[0].text);
    factory(loaded.exports, require, loaded);
    const result = loaded.exports.applyNullInsertThreshold(opts);
    const values = result.fields[0].values;
    process.stdout.write(JSON.stringify({ length: values.length, first: values[0] }));
  `;
  const child = spawnSync(process.execPath, ['-e', runner], {
    cwd: process.cwd(),
    encoding: 'utf8',
    timeout: 2000,
    killSignal: 'SIGKILL',
    input: JSON.stringify(opts),
    env: { ...process.env, ENTRY, CONDITIONS: JSON.stringify(conditions) },
  });

  if (child.error) {
    const timedOut = (child.error as NodeJS.ErrnoException).code === 'ETIMEDOUT';
    return { timedOut, error: timedOut ? undefined : child.error.message };
  }
  if (child.status !== 0) {
    return { timedOut: false, error: child.stderr || `status ${child.status}` };
  }
  return { timedOut: false, ...JSON.parse(child.stdout) };
}

describe('applyNullInsertThreshold bounds', () => {
  it('caps points inserted across a gap larger than the disconnect step', () => {
    const result = applyNullInsertThreshold({
      frame: frame([ORIGIN, ORIGIN + WIDE_GAP_MS], { insertNulls: 1 }),
    });

    expectCapped(result.fields[0].values.length, 2);
  });

  it('caps points inserted from the start of the visible range', () => {
    const result = applyNullInsertThreshold({
      frame: frame([ORIGIN], { insertNulls: 1 }),
      refFieldPseudoMin: ORIGIN - WIDE_GAP_MS,
    });

    expectCapped(result.fields[0].values.length, 1);
  });

  it('caps points inserted through the end of the visible range', () => {
    const shorter = applyNullInsertThreshold({
      frame: frame([ORIGIN], { insertNulls: 1 }),
      refFieldPseudoMax: ORIGIN + WIDE_GAP_MS,
    });
    const longer = applyNullInsertThreshold({
      frame: frame([ORIGIN], { insertNulls: 1 }),
      refFieldPseudoMax: ORIGIN + WIDE_GAP_MS * 2,
    });

    expectCapped(shorter.fields[0].values.length, 1);
    expect(longer.fields[0].values.length).toBe(shorter.fields[0].values.length);
  });

  it('caps a sub-millisecond step that still advances the timestamp', () => {
    const result = applyNullInsertThreshold({
      frame: frame([ORIGIN], { insertNulls: 0.001 }),
      refFieldPseudoMax: ORIGIN + 500,
    });

    expect(result.fields[0].values.length).toBeLessThanOrEqual(1 + MAX_INSERTED_POINTS);
  });

  it('caps a boolean disconnect flag, which the fill treats as a 1ms step', () => {
    const result = applyNullInsertThreshold({
      frame: frame([ORIGIN], { insertNulls: true }),
      refFieldPseudoMax: ORIGIN + WIDE_GAP_MS,
    });

    expect(result.fields[0].values.length).toBeLessThanOrEqual(1 + MAX_INSERTED_POINTS);
  });

  it('caps the time-field interval when that is the only step', () => {
    const result = applyNullInsertThreshold({
      frame: frame([ORIGIN], { interval: 1 }),
      refFieldPseudoMax: ORIGIN + WIDE_GAP_MS,
    });

    expectCapped(result.fields[0].values.length, 1);
  });

  it('does not insert points when the disconnect step cannot advance the timestamp', () => {
    const result = runApply({
      frame: frame([ORIGIN, ORIGIN + 1000], { insertNulls: 0.0001 }),
      refFieldPseudoMin: ORIGIN - 60_000,
      refFieldPseudoMax: ORIGIN + 61_000,
    });

    expect(result.error).toBeUndefined();
    expect(result.timedOut).toBe(false);
    expect(result.length).toBe(2);
    expect(result.first).toBe(ORIGIN);
  });

  it('does not insert points when the time-field interval cannot advance the timestamp', () => {
    const result = runApply({
      frame: frame([ORIGIN, ORIGIN + 1000], { interval: 0.0001 }),
      refFieldPseudoMin: ORIGIN - 60_000,
      refFieldPseudoMax: ORIGIN + 61_000,
    });

    expect(result.error).toBeUndefined();
    expect(result.timedOut).toBe(false);
    expect(result.length).toBe(2);
    expect(result.first).toBe(ORIGIN);
  });
});
