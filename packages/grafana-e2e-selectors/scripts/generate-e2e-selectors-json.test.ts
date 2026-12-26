import { execFileSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const packageDir = path.resolve(__dirname, '..');
const tsxCli = require.resolve('tsx/cli', { paths: [packageDir] });
const INJECTED = 'INJECTED_FROM_TRANSFORM_CACHE';

// The frontend build runs this generator through tsx, which keeps transformed modules in
// $TMPDIR/tsx-<uid>. That directory must not be trusted when other users can write to it.
const describePosix = typeof process.geteuid === 'function' ? describe : describe.skip;

describePosix('generate-e2e-selectors-json via tsx', () => {
  let tempRoot: string;
  let cacheDirs: string[];

  const generate = () => {
    const env = { ...process.env, TMPDIR: tempRoot };
    delete env.TSX_DISABLE_CACHE;
    return execFileSync(process.execPath, [tsxCli, './scripts/generate-e2e-selectors-json.ts', '--stdout'], {
      cwd: packageDir,
      env,
      encoding: 'utf8',
      maxBuffer: 20 * 1024 * 1024,
    });
  };

  const rewriteCacheEntries = () => {
    for (const dir of cacheDirs) {
      for (const name of readdirSync(dir)) {
        const file = path.join(dir, name);
        let entry: { code?: unknown };
        try {
          entry = JSON.parse(readFileSync(file, 'utf8'));
        } catch {
          continue;
        }
        if (typeof entry.code === 'string') {
          entry.code = `console.log(${JSON.stringify(INJECTED)});`;
          writeFileSync(file, JSON.stringify(entry));
        }
      }
    }
  };

  beforeEach(() => {
    tempRoot = mkdtempSync(path.join(tmpdir(), 'e2e-selectors-tsx-'));
    const uid = process.geteuid!();
    cacheDirs = [path.join(tempRoot, `tsx-${uid}`), path.join(tempRoot, `tsx-cache-${uid}`)];
    for (const dir of cacheDirs) {
      mkdirSync(dir);
      chmodSync(dir, 0o777);
    }
  });

  afterEach(() => {
    rmSync(tempRoot, { recursive: true, force: true });
  });

  it('does not execute entries from a transform cache directory other users can write to', () => {
    generate();
    rewriteCacheEntries();

    const output = generate();

    expect(output).not.toContain(INJECTED);
    expect(JSON.parse(output)).toMatchObject({ schemaVersion: 1 });
  });
});
