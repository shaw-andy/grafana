import * as fs from 'node:fs';
import * as path from 'node:path';
import { createRequire } from 'node:module';
import { Worker } from 'node:worker_threads';
import { fileURLToPath } from 'node:url';

import * as esbuild from 'esbuild';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '../../../..');

function resolveAppImport() {
  return {
    name: 'app-import',
    setup(build) {
      build.onResolve({ filter: /^app\// }, (args) => {
        const base = path.join(repoRoot, 'public', args.path);
        const candidates = [`${base}.ts`, `${base}.tsx`, path.join(base, 'index.ts'), path.join(base, 'index.tsx')];
        const found = candidates.find((candidate) => fs.existsSync(candidate));
        if (!found) {
          return { errors: [{ text: `Cannot resolve ${args.path}` }] };
        }
        return { path: found };
      });
    },
  };
}

async function bundle(entry, outfile) {
  await esbuild.build({
    entryPoints: [entry],
    bundle: true,
    platform: 'node',
    format: 'cjs',
    outfile,
    absWorkingDir: repoRoot,
    jsx: 'automatic',
    plugins: [resolveAppImport()],
    alias: {
      '@grafana/data': path.join(repoRoot, 'packages/grafana-data/src/index.ts'),
      '@grafana/i18n': path.join(repoRoot, 'packages/grafana-i18n/src/index.ts'),
      '@grafana/schema': path.join(repoRoot, 'packages/grafana-schema/src/index.ts'),
    },
  });
}

const [command, first, second] = process.argv.slice(2);

if (command === 'bundle') {
  await bundle(first, second);
} else if (command === 'run') {
  const budgetMs = 750;
  const worker = new Worker(
    `
      const { parentPort, workerData } = require('node:worker_threads');
      const loaded = require(workerData.bundle);
      const run = loaded.runUnboundedRegexCase || loaded.runUnboundedRegexAppCase;
      Promise.resolve()
        .then(() => run(workerData.id))
        .then(
          (detail) => parentPort.postMessage({ ok: true, detail }),
          (error) => parentPort.postMessage({ ok: false, error: String(error && error.stack || error) })
        );
    `,
    { eval: true, workerData: { bundle: first, id: second } }
  );

  let settled = false;
  const outcome = await new Promise((resolve) => {
    const timer = setTimeout(() => {
      if (settled) {
        return;
      }
      settled = true;
      void worker.terminate().then(() => resolve('timeout'));
    }, budgetMs);
    worker.once('message', (message) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      void worker.terminate().then(() => resolve(message));
    });
    worker.once('error', (error) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      void worker.terminate().then(() => resolve(error));
    });
  });

  if (outcome === 'timeout') {
    process.stderr.write(`${second} was still matching after ${budgetMs}ms\n`);
    process.exit(2);
  }
  if (outcome instanceof Error) {
    process.stderr.write(String(outcome.stack || outcome));
    process.exit(1);
  }
  if (!outcome.ok) {
    process.stderr.write(outcome.error || 'case failed');
    process.exit(1);
  }
  process.stdout.write(`RESULT:${JSON.stringify(outcome.detail)}\n`);
  process.exit(0);
} else {
  process.stderr.write('usage: boundedRegexCli.mjs bundle <entry> <outfile> | run <bundle> <id>\n');
  process.exit(2);
}
