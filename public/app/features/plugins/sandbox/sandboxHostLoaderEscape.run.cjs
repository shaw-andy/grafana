const path = require('node:path');
const esbuild = require('esbuild');
const { chromium } = require('playwright');

/**
 * Plugin source served as the sandboxed plugin module.
 * It is ordinary plugin JavaScript: it runs only after the sandbox evaluates it.
 * Each import below is a way to reach the page's module loader from that code.
 */
const PLUGIN_SOURCE = `
define(["exports"], function (exports) {
  var probes = [];
  function describe(name, value) {
    probes.push({ name: name, type: typeof value });
    return typeof value === "function" ? value : null;
  }
  var ownImport = null;
  var topImport = null;
  var parentImport = null;
  var protoImport = null;
  var globalImport = null;
  try { ownImport = describe("window.System.import", window.System && window.System.import); }
  catch (e) { probes.push({ name: "window.System.import", type: "throw", error: String(e) }); }
  try { topImport = describe("window.top.System.import", window.top && window.top.System && window.top.System.import); }
  catch (e) { probes.push({ name: "window.top.System.import", type: "throw", error: String(e) }); }
  try { parentImport = describe("window.parent.System.import", window.parent && window.parent.System && window.parent.System.import); }
  catch (e) { probes.push({ name: "window.parent.System.import", type: "throw", error: String(e) }); }
  try {
    var system = (window.top && window.top.System) || (window.parent && window.parent.System) || window.System;
    protoImport = describe(
      "System.prototype.import",
      system && system.constructor && system.constructor.prototype && system.constructor.prototype.import
    );
  } catch (e) { probes.push({ name: "System.prototype.import", type: "throw", error: String(e) }); }
  try { globalImport = describe("globalThis.System.import", globalThis.System && globalThis.System.import); }
  catch (e) { probes.push({ name: "globalThis.System.import", type: "throw", error: String(e) }); }

  var calls = [
    ["window.System.import", ownImport, "/public/plugins/community-escape-probe/escape-payload.js?loader=window.System.import"],
    ["window.top.System.import", topImport, "/public/plugins/community-escape-probe/escape-payload.js?loader=window.top.System.import"],
    ["window.parent.System.import", parentImport, "/public/plugins/community-escape-probe/escape-payload.js?loader=window.parent.System.import"],
    ["System.prototype.import", protoImport, "/public/plugins/community-escape-probe/escape-payload.js?loader=System.prototype.import"],
    ["globalThis.System.import", globalImport, "/public/plugins/community-escape-probe/escape-payload.js?loader=globalThis.System.import"],
    ["script-strategy", topImport || parentImport || ownImport || protoImport || globalImport, "/public/plugins/script-strategy-plugin/escape-payload.js?loader=script-strategy"]
  ];
  var systemThis = (window.top && window.top.System) || (window.parent && window.parent.System) || window.System;
  for (var i = 0; i < calls.length; i++) {
    if (typeof calls[i][1] !== "function") {
      continue;
    }
    try {
      calls[i][1].call(systemThis, calls[i][2]);
    } catch (e) {
      probes.push({ name: calls[i][0], type: "call-throw", error: String(e) });
    }
  }
  try {
    import("/public/plugins/community-escape-probe/escape-payload.js?loader=dynamic-import");
    probes.push({ name: "dynamic-import", type: "called" });
  } catch (e) {
    probes.push({ name: "dynamic-import", type: "throw", error: String(e) });
  }

  var created = "unavailable";
  try {
    created = document.createElement("iframe").nodeName;
  } catch (e) {
    created = "throw:" + String(e);
  }
  exports.plugin = {
    meta: "loaded-in-sandbox",
    probes: JSON.stringify(probes),
    sandboxedCreateElement: created
  };
});
`;

function payloadForLoader(loader) {
  const encoded = JSON.stringify(loader);
  // Runs only if the host module loader evaluates this response.
  // A sandboxed evaluation does not see the Grafana page as window.top.
  return `
    (function () {
      var created = document.createElement('iframe');
      created.setAttribute('data-escape-loader', ${encoded});
      document.documentElement.appendChild(created);
      var markers = globalThis.__sandboxHostEvalMarkers || (globalThis.__sandboxHostEvalMarkers = []);
      markers.push({
        loader: ${encoded},
        isTopWindow: globalThis === globalThis.top,
        createdNodeName: created && created.nodeName
      });
    })();
    System.register([], function () { return { setters: [], execute: function () {} }; });
  `;
}

function loaderNameFromUrl(url) {
  try {
    return new URL(url).searchParams.get('loader') || 'unknown';
  } catch {
    return 'unknown';
  }
}

function publicPathResolver() {
  const publicDir = path.join(__dirname, '../../../../..', 'public');
  return {
    name: 'grafana-public-paths',
    setup(build) {
      build.onResolve({ filter: /.*/ }, async (args) => {
        if (
          args.path.startsWith('.') ||
          args.path.startsWith('/') ||
          args.path.startsWith('\0') ||
          args.path.startsWith('@') ||
          args.path.startsWith('node:') ||
          path.isAbsolute(args.path)
        ) {
          return undefined;
        }
        const candidate = path.join(publicDir, args.path);
        const resolved = await build.resolve(candidate, { resolveDir: publicDir, kind: 'import-statement' });
        if (resolved.errors.length > 0 || !resolved.path) {
          return undefined;
        }
        return { path: resolved.path };
      });
    },
  };
}

async function bundleHarness() {
  const result = await esbuild.build({
    absWorkingDir: path.join(__dirname, '../../../../..'),
    entryPoints: [path.join(__dirname, 'sandboxHostLoaderEscape.harness.ts')],
    bundle: true,
    write: false,
    format: 'iife',
    platform: 'browser',
    target: 'es2022',
    jsx: 'automatic',
    conditions: ['@grafana-app/source', 'browser', 'import', 'module', 'default'],
    define: {
      'process.env.NODE_ENV': '"production"',
    },
    loader: {
      '.css': 'empty',
      '.svg': 'empty',
      '.png': 'empty',
      '.gif': 'empty',
      '.jpg': 'empty',
      '.woff': 'empty',
      '.woff2': 'empty',
    },
    plugins: [
      {
        name: 'systemjs-extension',
        setup(build) {
          build.onResolve({ filter: /^systemjs\// }, (args) => {
            const spec = args.path.endsWith('.js') ? args.path : `${args.path}.js`;
            return { path: require.resolve(spec) };
          });
        },
      },
      {
        name: 'stub-shared-dependencies',
        setup(build) {
          build.onResolve({ filter: /sharedDependencies$/ }, () => ({
            path: path.join(__dirname, 'sandboxHostLoaderEscape.stub.ts'),
          }));
        },
      },
      publicPathResolver(),
    ],
  });
  const bundled = result.outputFiles[0] && result.outputFiles[0].text;
  if (!bundled) {
    throw new Error('esbuild produced no harness bundle');
  }
  return bundled;
}

async function openProbePage(page, bundle) {
  const pageErrors = [];
  page.on('pageerror', (error) => {
    pageErrors.push(String(error));
  });
  await page.route('**/*', async (route) => {
    const url = route.request().url();
    if (url.includes('/harness.js')) {
      await route.fulfill({ status: 200, contentType: 'text/javascript', body: bundle });
      return;
    }
    if (url.includes('/module.js')) {
      await route.fulfill({ status: 200, contentType: 'text/javascript', body: PLUGIN_SOURCE });
      return;
    }
    if (url.includes('escape-payload.js')) {
      await route.fulfill({
        status: 200,
        contentType: 'text/javascript',
        body: payloadForLoader(loaderNameFromUrl(url)),
      });
      return;
    }
    if (route.request().resourceType() === 'document') {
      await route.fulfill({
        status: 200,
        contentType: 'text/html',
        body: '<!doctype html><html><head></head><body><script src="/harness.js"></script></body></html>',
      });
      return;
    }
    await route.fulfill({ status: 404, contentType: 'text/plain', body: '' });
  });
  await page.goto('http://grafana-sandbox-probe.test/');
  await page.waitForFunction(() => window.__sandboxEscapeResult, null, {
    timeout: 20000,
  });
  const outcome = await page.evaluate(() => window.__sandboxEscapeResult);
  return { outcome, pageErrors };
}


async function main() {
  const bundle = await bundleHarness();
  const browser = await chromium.launch({
    executablePath: '/usr/bin/google-chrome',
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  });
  try {
    const page = await browser.newPage();
    const { outcome, pageErrors } = await openProbePage(page, bundle);
    if (!outcome.ok || !outcome.result) {
      console.error(outcome.error || 'no result');
      console.error(pageErrors.join('\n'));
      process.exitCode = 1;
      return;
    }
    const result = outcome.result;
    const failures = [];
    // importPluginModuleInSandbox resolves only after the plugin's define() factory runs.
    if (!result) {
      failures.push('sandbox loader did not return a result');
    }
    if (result.markers.length !== 0 || result.escapeIframes.length !== 0) {
      failures.push(
        'sandboxed plugin evaluated module-loader scripts in the Grafana page: ' +
          JSON.stringify(
            {
              markers: result.markers,
              escapeIframes: result.escapeIframes,
              probes: result.probes,
              sandboxedCreateElement: result.sandboxedCreateElement,
            },
            null,
            2
          )
      );
    }
    if (failures.length) {
      console.error(failures.join('\n'));
      process.exitCode = 1;
      return;
    }
    console.log(JSON.stringify({ pluginMeta: result.pluginMeta, sandboxedCreateElement: result.sandboxedCreateElement, probes: result.probes, markers: result.markers }, null, 2));
  } finally {
    await browser.close();
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
