import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Worker } from 'node:worker_threads';

const repoRoot = path.resolve(__dirname, '../../../..');
const probeEntry = path.join(__dirname, 'negativeLevelProbe.tsx');
const measureMock = path.join(__dirname, 'negativeLevelMeasureMock.ts');

type ProbeMessage =
  | {
      ok: true;
      rejected: boolean;
      levelType?: string;
      levelValues: number[];
      fieldCheckPassed: boolean;
      bodyText: string;
    }
  | { ok: false; error: string };

function rawFrame(levels: number[]): string {
  return JSON.stringify([
    {
      fields: [
        { name: 'label', type: 'string', values: ['root', 'child'] },
        { name: 'level', type: 'number', values: levels },
        { name: 'value', type: 'number', values: [10, 4] },
        { name: 'self', type: 'number', values: [6, 4] },
      ],
    },
  ]);
}

function bundleProbe(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'flamegraph-level-'));
  const outfile = path.join(dir, 'probe.cjs');
  // Jest's jsdom environment breaks esbuild's Uint8Array check, so bundle in a plain Node process.
  const scriptPath = path.join(dir, 'build.cjs');
  fs.writeFileSync(
    scriptPath,
    `
    const esbuild = require(${JSON.stringify(path.join(repoRoot, 'node_modules/esbuild'))});
    const [entry, outfile, publicDir, measureMock, sep] = process.argv.slice(2);
    esbuild.build({
      entryPoints: [entry],
      outfile,
      bundle: true,
      platform: 'node',
      format: 'cjs',
      target: 'node22',
      conditions: ['@grafana-app/source', 'browser', 'module', 'import', 'require', 'default'],
      nodePaths: [publicDir],
      loader: {
        '.css': 'empty', '.scss': 'empty', '.svg': 'empty', '.png': 'empty', '.jpg': 'empty',
        '.gif': 'empty', '.woff': 'empty', '.woff2': 'empty', '.ttf': 'empty',
      },
      define: { 'process.env.NODE_ENV': '"test"' },
      plugins: [{
        name: 'split-view-width',
        setup(build) {
          build.onResolve({ filter: /^react-use$/ }, (args) => {
            if (args.importer.endsWith(sep + 'FlameGraphContainer.tsx')) {
              return { path: measureMock };
            }
            return null;
          });
        },
      }],
      logLevel: 'silent',
    }).catch((error) => {
      console.error(error);
      process.exit(1);
    });
  `
  );
  const result = spawnSync(
    process.execPath,
    [scriptPath, probeEntry, outfile, path.join(repoRoot, 'public'), measureMock, path.sep],
    { encoding: 'utf8', cwd: repoRoot }
  );
  if (result.status !== 0) {
    throw new Error(result.stderr || result.stdout || `esbuild exited ${result.status}`);
  }
  return outfile;
}

function workerBootstrap(outfile: string, rawFrameContent: string): Promise<ProbeMessage> {
  const source = `
    (function () {
    const { parentPort, workerData } = require('node:worker_threads');
    const { JSDOM } = require('jsdom');
    const dom = new JSDOM('<!doctype html><html><body></body></html>', {
      url: 'http://localhost/',
      pretendToBeVisual: true,
    });
    const window = dom.window;
    global.window = window;
    global.document = window.document;
    global.devicePixelRatio = window.devicePixelRatio || 1;
    window.devicePixelRatio = global.devicePixelRatio;
    const matchMedia = (query) => ({
      matches: false,
      media: query,
      addListener() {},
      removeListener() {},
      addEventListener() {},
      removeEventListener() {},
      dispatchEvent() {
        return false;
      },
    });
    global.matchMedia = matchMedia;
    window.matchMedia = matchMedia;
    global.CustomEvent = window.CustomEvent;
    class Path2D {
      addPath() {}
      closePath() {}
      moveTo() {}
      lineTo() {}
      bezierCurveTo() {}
      quadraticCurveTo() {}
      arc() {}
      arcTo() {}
      ellipse() {}
      rect() {}
    }
    global.Path2D = Path2D;
    window.Path2D = Path2D;
    global.navigator = window.navigator;
    global.self = window;
    global.IS_REACT_ACT_ENVIRONMENT = true;
    global.localStorage = window.localStorage;
    global.sessionStorage = window.sessionStorage;
    for (const key of [
      'HTMLElement', 'SVGElement', 'Element', 'Node', 'DocumentFragment', 'Text', 'Comment',
      'HTMLDivElement', 'HTMLCanvasElement', 'HTMLButtonElement', 'Image', 'Range',
      'MutationObserver', 'getComputedStyle', 'requestAnimationFrame', 'cancelAnimationFrame',
      'matchMedia',
    ]) {
      if (key in window) {
        global[key] = window[key];
      }
    }
    window.grafanaBootData = {
      settings: { featureToggles: {} },
      user: { id: 1, uid: 'viewer', theme: 'dark', isSignedIn: true, locale: 'en-US', lightTheme: false },
      navTree: [],
    };
    global.grafanaBootData = window.grafanaBootData;
    const canvasContext = new Proxy(
      {},
      {
        get(_target, prop) {
          if (prop === 'canvas') {
            return { width: 800, height: 600 };
          }
          if (prop === 'measureText') {
            return () => ({ width: 10 });
          }
          return () => canvasContext;
        },
      }
    );
    window.HTMLCanvasElement.prototype.getContext = function () {
      return canvasContext;
    };
    let probe;
    try {
      probe = require(workerData.outfile).probe;
    } catch (error) {
      parentPort.postMessage({ ok: false, error: 'load: ' + (error && error.stack ? error.stack : error) });
      return;
    }
    Promise.resolve()
      .then(() => probe(workerData.rawFrameContent))
      .then((result) => parentPort.postMessage(result))
      .catch((error) => {
        parentPort.postMessage({ ok: false, error: error && error.stack ? error.stack : String(error) });
      });
    })();
  `;

  return new Promise((resolve) => {
    const worker = new Worker(source, {
      eval: true,
      workerData: { outfile, rawFrameContent },
    });
    const timer = setTimeout(() => {
      void worker.terminate();
      resolve({ ok: false, error: 'timed out while rendering the flame graph panel' });
    }, 8000);
    worker.on('message', (message: ProbeMessage) => {
      clearTimeout(timer);
      void worker.terminate();
      resolve(message);
    });
    worker.on('error', (error) => {
      clearTimeout(timer);
      void worker.terminate();
      resolve({ ok: false, error: error.stack ?? error.message });
    });
  });
}

describe('flame graph negative level', () => {
  let outfile = '';

  beforeAll(() => {
    outfile = bundleProbe();
  }, 120000);

  it('renders a non-negative raw frame in the top table', async () => {
    const result = await workerBootstrap(outfile, rawFrame([0, 1]));
    if (!result.ok) {
      throw new Error(result.error);
    }
    expect(result.levelType).toBe('number');
    expect(result.levelValues).toEqual([0, 1]);
    expect(result.rejected).toBe(false);
    expect(result.fieldCheckPassed).toBe(true);
    // Split layout is the default once the panel is at least as wide as the split threshold,
    // and the top table is mounted on that path. Symbols are virtualized, so the stable
    // evidence is the split chrome plus the root sample count from this frame.
    expect(result.bodyText).toContain('Split');
    expect(result.bodyText).toContain('Top Table');
    expect(result.bodyText).toContain('10');
  }, 20000);

  it('does not hang the panel when a later level is negative', async () => {
    const result = await workerBootstrap(outfile, rawFrame([0, -1]));
    if (!result.ok) {
      throw new Error(result.error);
    }
    expect(result.levelType).toBe('number');
    expect(result.levelValues).toContain(-1);
  }, 20000);

  it('does not hang the panel when the first level is negative', async () => {
    const result = await workerBootstrap(outfile, rawFrame([-1, 0]));
    if (!result.ok) {
      throw new Error(result.error);
    }
    expect(result.levelValues[0]).toBeLessThan(0);
  }, 20000);
});
