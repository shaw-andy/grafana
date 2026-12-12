import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Worker } from 'node:worker_threads';

import { RenderMode, TextMode } from '../panelcfg.gen';

import { MAX_RENDERED_CHARS } from './renderContent';

/**
 * A failing subject is required. `(a+)+$` matches a string of only "a" immediately;
 * the same pattern against that string plus one non-matching character backtracks
 * without a bound. 30 is enough that the engine cannot finish inside the deadline.
 */
const NESTED_PATTERN = '(a+)+$';
const FAILING_SUBJECT = `${'a'.repeat(30)}!`;
const DEADLINE_MS = 1000;

const ONCE_TEMPLATE = `{{#if (match "${FAILING_SUBJECT}" "${NESTED_PATTERN}")}}yes{{else}}no{{/if}}`;
const ROW_TEMPLATE = '{{#if (match value pattern)}}yes{{else}}no{{/if}}';
const BOUNDED_TEMPLATE = '{{#if (match "web-1" "^web-")}}ok{{else}}no{{/if}}';

interface RunRequest {
  api: 'interpolateTemplate' | 'renderContent';
  content: string;
  mode: TextMode;
  renderMode?: RenderMode;
  flagsOn: boolean;
  row?: { value: string; pattern: string };
}

interface RunResult {
  started: boolean;
  finished: boolean;
  elapsedMs: number;
  output?: string;
  error?: string;
}

let bundlePath: string;

beforeAll(() => {
  bundlePath = path.join(os.tmpdir(), `text-panel-match-helper-${process.pid}.cjs`);
  const repoRoot = path.join(__dirname, '../../../../../../');
  const entry = path.join(__dirname, 'matchHelperLimits.worker.ts');
  // Spawn the CLI. Importing the esbuild library inside Jest's jsdom environment
  // breaks its TextEncoder check, and the bundle has to run on a real Node thread
  // so a stuck regular expression can be killed.
  const result = spawnSync(
    process.execPath,
    [
      require.resolve('esbuild/bin/esbuild'),
      entry,
      '--bundle',
      '--platform=node',
      '--format=cjs',
      '--target=node22',
      `--outfile=${bundlePath}`,
      '--conditions=@grafana-app/source',
      '--loader:.css=empty',
      '--loader:.scss=empty',
      '--loader:.sass=empty',
      '--loader:.svg=empty',
      '--loader:.png=empty',
      '--loader:.jpg=empty',
      '--loader:.gif=empty',
      '--loader:.woff=empty',
      '--loader:.woff2=empty',
      '--log-level=warning',
    ],
    { cwd: repoRoot, encoding: 'utf8' }
  );

  if (result.status !== 0) {
    throw new Error(result.stderr || result.stdout || `esbuild exited ${result.status}`);
  }
}, 120_000);

afterAll(() => {
  fs.rmSync(bundlePath, { force: true });
});

function run(request: RunRequest): Promise<RunResult> {
  return new Promise((resolve, reject) => {
    const startedAt = Date.now();
    const worker = new Worker(bundlePath, { workerData: request });
    let started = false;
    let settled = false;

    const finish = (result: RunResult) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      resolve(result);
    };

    const timer = setTimeout(() => {
      void worker.terminate().finally(() => {
        finish({ started, finished: false, elapsedMs: Date.now() - startedAt });
      });
    }, DEADLINE_MS);

    worker.on('message', (message: { phase: 'start' } | { phase: 'done'; output?: string; error?: string }) => {
      if (message.phase === 'start') {
        started = true;
        return;
      }

      void worker.terminate().finally(() => {
        finish({
          started,
          finished: true,
          elapsedMs: Date.now() - startedAt,
          output: message.output,
          error: message.error,
        });
      });
    });

    worker.on('error', (error) => {
      void worker.terminate().finally(() => {
        if (!started) {
          reject(error);
          return;
        }
        finish({ started, finished: true, elapsedMs: Date.now() - startedAt, error: error.message });
      });
    });
  });
}

function expectBounded(result: RunResult) {
  expect(result.started).toBe(true);
  expect(result.finished).toBe(true);
  expect(result.elapsedMs).toBeLessThan(DEADLINE_MS);
  if (result.output !== undefined) {
    expect(result.output.length).toBeLessThanOrEqual(MAX_RENDERED_CHARS);
  }
}

describe('text panel match helper', () => {
  it('returns from a once-mode nested match before the output cap could apply', async () => {
    expect(ONCE_TEMPLATE.length).toBeLessThan(MAX_RENDERED_CHARS);

    const result = await run({
      api: 'interpolateTemplate',
      content: ONCE_TEMPLATE,
      mode: TextMode.Markdown,
      renderMode: RenderMode.Once,
      flagsOn: true,
    });

    expectBounded(result);
  });

  it('returns from a per-row match whose pattern is a field value, not template text', async () => {
    expect(ROW_TEMPLATE.includes(NESTED_PATTERN)).toBe(false);

    const result = await run({
      api: 'interpolateTemplate',
      content: ROW_TEMPLATE,
      mode: TextMode.Markdown,
      renderMode: RenderMode.PerRow,
      flagsOn: true,
      row: { value: FAILING_SUBJECT, pattern: NESTED_PATTERN },
    });

    expectBounded(result);
  });

  it('returns from renderContent, the call the panel makes for saved content', async () => {
    const result = await run({
      api: 'renderContent',
      content: ONCE_TEMPLATE,
      mode: TextMode.HTML,
      renderMode: RenderMode.Once,
      flagsOn: true,
    });

    expectBounded(result);
  });

  it('still renders a bounded pattern, or refuses the helper, without hanging', async () => {
    const result = await run({
      api: 'interpolateTemplate',
      content: BOUNDED_TEMPLATE,
      mode: TextMode.Markdown,
      renderMode: RenderMode.Once,
      flagsOn: true,
    });

    expectBounded(result);
    expect(result.output === 'ok' || result.error !== undefined).toBe(true);
  });

  it('does not compile templates when the new-features flag is off', async () => {
    const result = await run({
      api: 'interpolateTemplate',
      content: ONCE_TEMPLATE,
      mode: TextMode.Markdown,
      renderMode: RenderMode.Once,
      flagsOn: false,
    });

    expectBounded(result);
    expect(result.output).toBe(ONCE_TEMPLATE);
  });

  it('does not compile templates in code mode', async () => {
    const result = await run({
      api: 'interpolateTemplate',
      content: ONCE_TEMPLATE,
      mode: TextMode.Code,
      renderMode: RenderMode.Once,
      flagsOn: true,
    });

    expectBounded(result);
    expect(result.output).toBe(ONCE_TEMPLATE);
  });
});
