import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

/** A fixed matcher returns in well under this. The nested pattern does not. */
export const MATCH_BUDGET_MS = 750;

const cli = path.join(__dirname, 'boundedRegexCli.mjs');

export function bundleRegexHarness(entry: string): string {
  const outfile = path.join(os.tmpdir(), `unbounded-regex-${process.pid}-${Date.now()}.cjs`);
  const bundled = spawnSync(process.execPath, [cli, 'bundle', entry, outfile], {
    encoding: 'utf8',
    timeout: 60_000,
  });
  if (bundled.status !== 0) {
    throw new Error(bundled.stderr || bundled.stdout || 'failed to bundle regex harness');
  }
  return outfile;
}

export function runBundledRegexCase(bundlePath: string, id: string): { threw?: boolean; [key: string]: unknown } {
  const ran = spawnSync(process.execPath, [cli, 'run', bundlePath, id], {
    encoding: 'utf8',
    timeout: MATCH_BUDGET_MS + 2_000,
  });

  if (ran.error) {
    throw new Error(ran.error.message);
  }

  if (ran.status === 2) {
    throw new Error(ran.stderr || `${id} was still matching after ${MATCH_BUDGET_MS}ms`);
  }

  if (ran.status !== 0) {
    throw new Error(ran.stderr || ran.stdout || `${id} exited ${ran.status}`);
  }

  const line = ran.stdout
    .split('\n')
    .filter((entry) => entry.startsWith('RESULT:'))
    .pop();
  if (!line) {
    throw new Error(ran.stderr || `no result from ${id}`);
  }
  return JSON.parse(line.slice('RESULT:'.length));
}

export function removeBundle(bundlePath: string | undefined) {
  if (bundlePath && fs.existsSync(bundlePath)) {
    fs.unlinkSync(bundlePath);
  }
}
