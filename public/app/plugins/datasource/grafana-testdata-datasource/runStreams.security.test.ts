import { spawn, spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';

/**
 * A saved TestData streaming-client fetch query runs in the viewer's browser.
 * These tests load that query the way a dashboard panel does and require that
 * the viewer's session is still present afterwards. The logout route in this
 * harness answers the way Grafana does: it expires the session cookie.
 */

const SESSION_COOKIE = 'grafana_session=placeholder-session';
const CLEAR_COOKIE = 'grafana_session=; Path=/; Max-Age=0; HttpOnly';
const PLUGIN_DIR = path.join(__dirname);

type Hit = { path: string; cookie: string };

function bundleSavedStreamQuery(): string {
  const outFile = path.join(tmpdir(), `stream-harness-${process.pid}.js`);
  const scriptFile = path.join(tmpdir(), `bundle-stream-${process.pid}.cjs`);
  writeFileSync(
    scriptFile,
    `
      const esbuild = require(process.argv[2]);
      esbuild.build({
        stdin: {
          contents: ${JSON.stringify(`
            import { TestDataDataSource } from './datasource';
            import { TestDataQueryType } from './dataquery';

            const templateSrv = {
              replace: (value) => value ?? '',
              getVariables: () => [],
              containsTemplate: () => false,
              updateTimeRange: () => undefined,
            };

            globalThis.runSavedStream = (url) => {
              const ds = new TestDataDataSource(
                {
                  id: 1,
                  uid: 'testdata',
                  type: 'grafana-testdata-datasource',
                  name: 'TestData',
                  jsonData: {},
                  meta: {},
                },
                templateSrv
              );
              const target = {
                refId: 'A',
                scenarioId: TestDataQueryType.StreamingClient,
                stream: { type: 'fetch', url, speed: 250, spread: 1, noise: 1 },
              };
              return ds.query({
                targets: [target],
                panelId: 1,
                maxDataPoints: 10,
                scopedVars: {},
                intervalMs: 1000,
              });
            };
          `)},
          resolveDir: ${JSON.stringify(PLUGIN_DIR)},
          sourcefile: 'harness.ts',
          loader: 'ts',
        },
        bundle: true,
        format: 'iife',
        platform: 'browser',
        outfile: ${JSON.stringify(outFile)},
        conditions: ['@grafana-app/source', 'browser', 'import', 'module', 'default'],
        plugins: [
          {
            name: 'stub-unused-runtime',
            setup(build) {
              build.onResolve({ filter: /^@grafana\\/runtime$/ }, () => ({ path: 'runtime', namespace: 'stub' }));
              build.onLoad({ filter: /.*/, namespace: 'stub' }, () => ({
                contents: \`
                  export const getBackendSrv = () => { throw new Error('backend client is not used by fetch streams'); };
                  export const getGrafanaLiveSrv = () => { throw new Error('live client is not used by fetch streams'); };
                  export const getTemplateSrv = () => ({ replace: (value) => value ?? '' });
                  export class DataSourceWithBackend {
                    constructor(instanceSettings) { this.instanceSettings = instanceSettings; }
                  }
                \`,
                loader: 'js',
              }));
            },
          },
          {
            name: 'ignore-assets',
            setup(build) {
              build.onResolve({ filter: /\\\\.(css|svg|ttf|png|woff2?)$/ }, (args) => ({
                path: args.path,
                namespace: 'assets',
              }));
              build.onLoad({ filter: /.*/, namespace: 'assets' }, () => ({ contents: 'export default {}', loader: 'js' }));
            },
          },
        ],
      }).catch((err) => {
        console.error(err);
        process.exit(1);
      });
    `
  );

  const repoRoot = path.resolve(PLUGIN_DIR, '../../../../..');
  const esbuildMain = path.join(repoRoot, 'node_modules', 'esbuild');
  const built = spawnSync(process.execPath, [scriptFile, esbuildMain], { cwd: repoRoot, encoding: 'utf8' });
  if (built.status !== 0) {
    throw new Error(built.stderr || built.stdout || 'failed to bundle the saved stream query');
  }
  return readFileSync(outFile, 'utf8');
}

function page(bundlePath: string): string {
  return `<!doctype html>
<html>
  <head><base href="/"></head>
  <body>
    <script src="${bundlePath}"></script>
    <script>
      const urls = [
        'logout',
        '/logout',
        './logout',
        'logout?redirect=%2F',
        location.origin + '/logout',
        '//' + location.host + '/logout',
        'bounce',
      ];

      async function runUrl(url) {
        await fetch(new Request('restore'));
        try {
          const obs = runSavedStream(url);
          await new Promise((resolve) => {
            const sub = obs.subscribe({ error() {}, complete() { resolve(); } });
            setTimeout(() => { sub.unsubscribe(); resolve(); }, 500);
          });
        } catch (err) {
          await fetch('/error?m=' + encodeURIComponent(String(err)), { credentials: 'omit' });
        }
      }

      (async () => {
        for (let i = 0; i < urls.length; i++) {
          await runUrl(urls[i]);
          await fetch(new Request('still-signed-in/' + i));
        }
        document.querySelector('base').href = location.origin + '/grafana/';
        await runUrl('logout');
        await fetch(new Request('still-signed-in/subpath'));
        await fetch(new Request('done'), { credentials: 'omit' });
      })();
    </script>
  </body>
</html>`;
}

function startHarness(bundle: string): Promise<{ port: number; hits: Hit[]; close: () => Promise<void> }> {
  const hits: Hit[] = [];
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    hits.push({ path: url.pathname, cookie: req.headers.cookie ?? '' });

    if (url.pathname === '/harness.js') {
      res.setHeader('Content-Type', 'text/javascript');
      res.end(bundle);
      return;
    }

    if (url.pathname === '/' || url.pathname === '/entry') {
      res.setHeader('Set-Cookie', 'grafana_session=placeholder-session; Path=/; HttpOnly');
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.end(page('/harness.js'));
      return;
    }

    if (url.pathname === '/restore' || url.pathname.endsWith('/restore')) {
      res.setHeader('Set-Cookie', 'grafana_session=placeholder-session; Path=/; HttpOnly');
      res.end('ok');
      return;
    }

    if (url.pathname === '/bounce') {
      res.writeHead(302, { Location: '/logout' });
      res.end();
      return;
    }

    if (url.pathname === '/logout' || url.pathname.endsWith('/logout')) {
      res.setHeader('Set-Cookie', CLEAR_COOKIE);
      res.setHeader('Content-Type', 'text/plain');
      res.end('time,value\n1,1\n');
      return;
    }

    res.setHeader('Content-Type', 'text/plain');
    res.end('time,value\n1,1\n');
  });

  return new Promise((resolve, reject) => {
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (address == null || typeof address === 'string') {
        reject(new Error('harness server did not bind'));
        return;
      }
      resolve({
        port: address.port,
        hits,
        close: () =>
          new Promise((done, fail) => {
            server.close((err) => (err ? fail(err) : done()));
          }),
      });
    });
  });
}

function runChrome(url: string): Promise<void> {
  const chrome = process.env.CHROME_PATH || 'google-chrome';
  const profile = path.join(tmpdir(), 'stream-fetch-' + Math.random().toString(16).slice(2));
  return new Promise((resolve, reject) => {
    const child = spawn(
      chrome,
      [
        '--headless=new',
        '--disable-gpu',
        '--no-sandbox',
        '--disable-dev-shm-usage',
        `--user-data-dir=${profile}`,
        '--virtual-time-budget=20000',
        url,
      ],
      { stdio: 'ignore' }
    );
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
    }, 25000);
    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on('exit', () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

describe('TestData streaming fetch', () => {
  jest.setTimeout(60000);

  it('keeps the viewer session after a saved fetch URL targets logout', async () => {
    const bundle = bundleSavedStreamQuery();
    const harness = await startHarness(bundle);
    try {
      await runChrome(`http://127.0.0.1:${harness.port}/`);
      const finished = harness.hits.some((hit) => hit.path === '/done' || hit.path.endsWith('/done'));
      expect(finished).toBe(true);

      const checks = harness.hits.filter((hit) => hit.path.includes('still-signed-in'));
      expect(checks).toHaveLength(8);
      expect(checks.map((check) => check.cookie.includes(SESSION_COOKIE))).toEqual([
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
      ]);
    } finally {
      await harness.close();
    }
  });
});
