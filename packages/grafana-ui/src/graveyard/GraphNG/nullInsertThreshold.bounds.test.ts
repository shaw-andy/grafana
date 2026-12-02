import { spawnSync } from 'child_process';
import path from 'path';

import { dateTime, FieldType, toDataFrame, type TimeRange } from '@grafana/data';

import { preparePlotFrame } from './utils';

const MAX_INSERTED_POINTS = 10_000;
const ORIGIN = 1_700_000_000_000;
const WIDE_GAP_MS = 200_000;

const ENTRY = path.join(__dirname, 'nullInsertThreshold.ts');

function timeRange(from: number, to: number): TimeRange {
  return {
    from: dateTime(from),
    to: dateTime(to),
    raw: { from: dateTime(from), to: dateTime(to) },
  };
}

function runApply(opts: object): { timedOut: boolean; length?: number; first?: number; error?: string } {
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
    env: {
      ...process.env,
      ENTRY,
      CONDITIONS: JSON.stringify(['@grafana-app/source', 'require', 'default']),
    },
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

describe('graveyard gap filling bounds', () => {
  it('caps nulls inserted for a 1ms disconnect threshold across the visible range', () => {
    const frame = toDataFrame({
      fields: [
        { name: 'time', type: FieldType.time, values: [ORIGIN], config: {} },
        {
          name: 'value',
          type: FieldType.number,
          values: [1],
          config: { custom: { insertNulls: 1 } },
        },
      ],
    });

    const aligned = preparePlotFrame(
      [frame],
      {
        x: (field) => field.type === FieldType.time,
        y: (field) => field.type === FieldType.number,
      },
      timeRange(ORIGIN, ORIGIN + WIDE_GAP_MS)
    );

    expect(aligned?.length).toBeGreaterThan(1);
    expect(aligned?.length).toBeLessThanOrEqual(1 + MAX_INSERTED_POINTS);
  });

  it('does not insert points when the disconnect step cannot advance the timestamp', () => {
    const result = runApply({
      frame: {
        length: 2,
        fields: [
          { name: 'time', type: 'time', config: {}, values: [ORIGIN, ORIGIN + 1000] },
          {
            name: 'value',
            type: 'number',
            config: { custom: { insertNulls: 0.0001 } },
            values: [1, 2],
          },
        ],
      },
      refFieldPseudoMin: ORIGIN - 60_000,
      refFieldPseudoMax: ORIGIN + 61_000,
    });

    expect(result.error).toBeUndefined();
    expect(result.timedOut).toBe(false);
    expect(result.length).toBe(2);
    expect(result.first).toBe(ORIGIN);
  });
});
