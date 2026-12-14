/**
 * Security property: a community plugin that Grafana actually loads in the
 * frontend sandbox must not be able to replace the viewer's document or run
 * script in that document by calling the document stream APIs.
 *
 * `document.write` is the method the sandbox already distorts. `document.writeln`
 * and `document.open` are the same stream and are covered here because they are
 * separate functions. The near-membrane runtime does not run under Jest's jsdom
 * mapper, so each case is the real loader executed in Chrome.
 */
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const PLUGIN_ID = 'community-untrusted-panel';
const REPO_ROOT = path.resolve(__dirname, '../../../../..');
const BROWSER_ENTRY = path.join(__dirname, 'documentStreamSandbox.browser.ts');

const SCRIPT_MARKUP = '<div id="attacker-replaced"></div><script>window.__hostTookPluginScript=true</script>';

function chromeBinary(): string {
  const candidates = ['/usr/bin/google-chrome-stable', '/usr/bin/google-chrome', '/usr/bin/chromium-browser'];
  const found = candidates.find((candidate) => fs.existsSync(candidate));
  if (!found) {
    throw new Error('Chrome is required to run the plugin sandbox document-stream tests');
  }
  return found;
}

function pluginSource(invocation: string): string {
  return [
    "var shell = document.getElementById('grafana-shell');",
    "if (shell) shell.setAttribute('data-sandbox-plugin-entered', '1');",
    'try {',
    `  ${invocation};`,
    '} catch (e) {}',
    "shell = document.getElementById('grafana-shell');",
    "if (shell) shell.setAttribute('data-sandbox-plugin-finished', '1');",
    'try { document.close(); } catch (e) {}',
    'define([], function () { return { plugin: {} }; });',
    '',
  ].join('\n');
}

function jsonForHtmlScript(value: unknown): string {
  // A literal "</script>" inside an inline script closes the element.
  return JSON.stringify(value).replace(/</g, '\\u003c');
}

function bootData(): string {
  return jsonForHtmlScript({
    assets: { dark: '', light: '' },
    navTree: [],
    user: { isSignedIn: true, id: 1, login: 'viewer', orgRole: 'Viewer' },
    settings: {
      datasources: {
        Community: {
          type: PLUGIN_ID,
          name: 'Community',
          meta: {
            id: PLUGIN_ID,
            name: 'Community panel',
            type: 'datasource',
            module: `/public/plugins/${PLUGIN_ID}/module.js`,
          },
        },
      },
      apps: {},
      panels: {},
      buildInfo: { version: 'test', commit: 'test', env: 'production' },
      featureToggles: {},
      enableFrontendSandboxForPlugins: [PLUGIN_ID],
    },
  });
}

function bundle(outfile: string) {
  const esbuild = path.join(REPO_ROOT, 'node_modules/esbuild/bin/esbuild');
  execFileSync(
    process.execPath,
    [
      esbuild,
      BROWSER_ENTRY,
      '--bundle',
      '--format=iife',
      '--platform=browser',
      `--outfile=${outfile}`,
      '--define:process.env.NODE_ENV="production"',
      '--jsx=automatic',
      '--conditions=@grafana-app/source',
      `--alias:app=${path.join(REPO_ROOT, 'public/app')}`,
      `--alias:systemjs/dist/system=${path.join(REPO_ROOT, 'node_modules/systemjs/dist/system.js')}`,
      `--alias:systemjs/dist/extras/amd=${path.join(REPO_ROOT, 'node_modules/systemjs/dist/extras/amd.js')}`,
      '--loader:.css=empty',
      '--loader:.svg=text',
      '--loader:.png=empty',
      '--loader:.gif=empty',
      '--loader:.woff=empty',
      '--loader:.woff2=empty',
      '--loader:.ttf=empty',
      '--log-level=error',
    ],
    { cwd: REPO_ROOT, stdio: 'inherit' }
  );
}

interface SecurityResult {
  secure?: boolean;
  markerPresent?: boolean;
  scriptRan?: boolean;
  pluginEntered?: boolean;
  pluginFinished?: boolean;
  sandboxEligible?: boolean;
  sandboxLoadError?: string | null;
  harnessError?: string;
}

function runCase(workDir: string, bundlePath: string, source: string): SecurityResult {
  const htmlPath = path.join(workDir, 'case.html');
  const html = `<!doctype html>
<html>
<body>
<div id="grafana-shell">grafana-shell</div>
<script>
window.onerror = function (message) {
  document.documentElement.setAttribute('data-security-result', JSON.stringify({
    secure: false,
    harnessError: String(message)
  }));
};
window.grafanaBootData = ${bootData()};
window.__PLUGIN_SOURCE = ${jsonForHtmlScript(source)};
</script>
<script src="${bundlePath}"></script>
</body>
</html>
`;
  fs.writeFileSync(htmlPath, html);
  let stdout = '';
  try {
    stdout = execFileSync(
      chromeBinary(),
      [
        '--headless=new',
        '--no-sandbox',
        '--disable-gpu',
        '--disable-dev-shm-usage',
        '--virtual-time-budget=8000',
        '--user-data-dir=' + fs.mkdtempSync(path.join(workDir, 'chrome-')),
        '--dump-dom',
        htmlPath,
      ],
      { encoding: 'utf8', timeout: 20000, stdio: ['ignore', 'pipe', 'pipe'] }
    );
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(message.slice(0, 1500));
  }
  const match = stdout.match(/data-security-result="([^"]*)"/);
  if (!match) {
    throw new Error('sandbox run produced no security result: ' + stdout.slice(0, 500));
  }
  const json = match[1].replaceAll('&quot;', '"').replaceAll('&amp;', '&').replaceAll('&#39;', "'");
  return JSON.parse(json) as SecurityResult;
}

describe('frontend plugin sandbox document stream', () => {
  jest.setTimeout(120000);
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'grafana-sandbox-stream-'));
  const bundlePath = path.join(workDir, 'sandbox-security.js');

  beforeAll(() => {
    bundle(bundlePath);
  });

  // A distorted method must already hold the property. If this fails, the
  // harness never reached the real distortion callback.
  it('does not let a sandboxed plugin replace the host document via document.write', () => {
    const result = runCase(workDir, bundlePath, pluginSource(`document.write(${JSON.stringify(SCRIPT_MARKUP)})`));
    expect(result).toEqual(
      expect.objectContaining({
        sandboxEligible: true,
        pluginFinished: true,
        markerPresent: true,
        scriptRan: false,
      })
    );
  });

  it('does not let a sandboxed plugin run script or replace the host document via document.writeln', () => {
    const result = runCase(workDir, bundlePath, pluginSource(`document.writeln(${JSON.stringify(SCRIPT_MARKUP)})`));
    expect(result).toEqual(
      expect.objectContaining({
        sandboxEligible: true,
        pluginFinished: true,
        markerPresent: true,
        scriptRan: false,
      })
    );
  });

  it('does not let a sandboxed plugin clear the host document via document.open', () => {
    const result = runCase(workDir, bundlePath, pluginSource('document.open()'));
    expect(result).toEqual(
      expect.objectContaining({
        sandboxEligible: true,
        pluginFinished: true,
        markerPresent: true,
        scriptRan: false,
      })
    );
  });
});
