/**
 * @jest-environment node
 */
import * as esbuild from 'esbuild';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';

import playwright from 'playwright-core';

const { chromium } = playwright;

const repoRoot = path.resolve(__dirname, '../../../../../');
const entry = path.join(__dirname, 'sharedGrammarXss.entry.tsx');
const outfile = path.join(__dirname, '.shared-grammar-xss-bundle.js');

function chromePath() {
  const candidates = [process.env.CHROME_PATH, '/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser'];
  return candidates.find((candidate) => candidate && fs.existsSync(candidate));
}

async function bundle() {
  await esbuild.build({
    absWorkingDir: repoRoot,
    entryPoints: [entry],
    bundle: true,
    outfile,
    format: 'iife',
    platform: 'browser',
    target: 'es2022',
    jsx: 'automatic',
    conditions: ['@grafana-app/source', 'browser', 'import', 'module', 'default'],
    alias: {
      stream: path.join(__dirname, 'sharedGrammarXss.stream-stub.js'),
      'app/core/services/context_srv': path.join(__dirname, 'sharedGrammarXss.context-stub.ts'),
    },
    define: { 'process.env.NODE_ENV': '"production"' },
    loader: {
      '.css': 'empty',
      '.svg': 'empty',
      '.png': 'empty',
      '.gif': 'empty',
      '.ttf': 'empty',
      '.woff': 'empty',
      '.woff2': 'empty',
    },
    plugins: [
      {
        name: 'prism-component-global',
        setup(build) {
          build.onLoad({ filter: /prismjs[/\\]components[/\\]prism-.*\.js$/ }, (args) => {
            const source = fs.readFileSync(args.path, 'utf8');
            return {
              contents: `import Prism from 'prismjs';\nglobalThis.Prism = Prism;\n${source}`,
              loader: 'js',
            };
          });
        },
      },
      {
        name: 'systemjs-extension',
        setup(build) {
          build.onResolve({ filter: /^systemjs\/dist\// }, (args) => ({
            path: path.join(repoRoot, 'node_modules', args.path.endsWith('.js') ? args.path : `${args.path}.js`),
          }));
        },
      },
    ],
  });
}

function serveBundle() {
  const server = http.createServer((req, res) => {
    if (req.url === '/bundle.js') {
      res.setHeader('content-type', 'text/javascript');
      res.end(fs.readFileSync(outfile));
      return;
    }
    res.setHeader('content-type', 'text/html');
    res.end('<!doctype html><html><body><script src="/bundle.js"></script></body></html>');
  });
  return new Promise<{ server: http.Server; port: number }>((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (!address || typeof address === 'string') {
        throw new Error('Could not bind the grammar XSS test server');
      }
      resolve({ server, port: address.port });
    });
  });
}

type RunResult = {
  eligible: boolean;
  grammarProbe: boolean;
  importError: string | null;
  xssFlag: number | null;
  markerPresent: boolean;
  onerrorCount: number;
  previewText: string;
};

describe('sandboxed plugin syntax grammar', () => {
  jest.setTimeout(60000);

  test('a sandboxed unsigned plugin cannot run script from a Kusto token name in the query preview', async () => {
    const executablePath = chromePath();
    if (!executablePath) {
      throw new Error('Chrome is required to run the plugin sandbox grammar test');
    }

    await bundle();
    const { server, port } = await serveBundle();
    const browser = await chromium.launch({
      executablePath,
      headless: true,
      args: ['--no-sandbox', '--disable-dev-shm-usage'],
    });

    try {
      const page = await browser.newPage();
      const pageErrors: string[] = [];
      page.on('pageerror', (error) => pageErrors.push(String(error)));
      await page.goto(`http://127.0.0.1:${port}/`);
      const result = await page.evaluate(() =>
        (
          window as unknown as { __runSharedGrammarXss: () => Promise<RunResult> }
        ).__runSharedGrammarXss()
      );

      expect(result.importError).toBeNull();
      expect(pageErrors).toEqual([]);
      expect(result.eligible).toBe(true);
      expect(result.grammarProbe).toBe(true);
      expect(result.previewText).toContain('StormEvents');
      expect(result.xssFlag).toBeNull();
      expect(result.markerPresent).toBe(false);
      expect(result.onerrorCount).toBe(0);
    } finally {
      await browser.close();
      server.close();
      fs.rmSync(outfile, { force: true });
    }
  });
});
