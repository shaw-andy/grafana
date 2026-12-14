/**
 * Runs inside a real browser. Jest maps `@locker/near-membrane-dom` to a stub
 * because the membrane needs a browser document, so this entry is bundled and
 * loaded in Chrome instead of under jsdom.
 *
 * The attack path is the product path: a signed-in viewer, a community plugin
 * listed in enableFrontendSandboxForPlugins, then importPluginModuleInSandbox,
 * which evaluates the plugin in the near-membrane environment whose distortion
 * callback is the one in sandboxPluginLoader.
 */
import { setBackendSrv, type BackendSrv } from '@grafana/runtime';

import { importPluginModuleInSandbox } from './sandboxPluginLoader';
import { shouldLoadPluginInFrontendSandbox } from './sandboxPluginLoaderRegistry';

const PLUGIN_ID = 'community-untrusted-panel';
const HOST_FLAG = '__hostTookPluginScript';

declare global {
  interface Window {
    __PLUGIN_SOURCE?: string;
    __hostTookPluginScript?: boolean;
  }
}

function installFetchStub(pluginSource: string) {
  const realFetch = window.fetch.bind(window);
  window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (url.includes(`/api/plugins/${PLUGIN_ID}/settings`) || url.includes(`api/plugins/${PLUGIN_ID}/settings`)) {
      return new Response(
        JSON.stringify({
          id: PLUGIN_ID,
          name: 'Community panel',
          type: 'datasource',
          module: `/public/plugins/${PLUGIN_ID}/module.js`,
          signatureType: 'community',
          signature: 'valid',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    if (url.includes(`/public/plugins/${PLUGIN_ID}/module.js`)) {
      return new Response(pluginSource, {
        status: 200,
        headers: { 'Content-Type': 'text/javascript' },
      });
    }
    return realFetch(input, init);
  };
}

function readOutcome(sandboxLoadError: string | undefined) {
  const marker = document.getElementById('grafana-shell');
  const markerPresent = marker !== null;
  const scriptRan = window[HOST_FLAG] === true;
  const pluginEntered = marker?.getAttribute('data-sandbox-plugin-entered') === '1';
  const pluginFinished = marker?.getAttribute('data-sandbox-plugin-finished') === '1';
  // The plugin must actually have run inside the sandbox. A load that never
  // evaluates the plugin is not evidence that the document stream was blocked.
  const pluginRan = pluginEntered || pluginFinished || scriptRan || !markerPresent;
  const secure = pluginRan && markerPresent && !scriptRan;
  return {
    secure,
    markerPresent,
    scriptRan,
    pluginEntered,
    pluginFinished,
    sandboxLoadError: sandboxLoadError ?? null,
  };
}

async function main() {
  const pluginSource = window.__PLUGIN_SOURCE;
  if (!pluginSource) {
    throw new Error('missing plugin source');
  }
  installFetchStub(pluginSource);
  // Plugin signature is loaded with getBackendSrv().get. The app registers that
  // client during startup; here it performs the same GET and returns the JSON
  // body, which is what BackendSrv.request returns to the eligibility check.
  setBackendSrv({
    async get(url: string) {
      const response = await window.fetch(url);
      if (!response.ok) {
        throw new Error(`plugin settings request failed for ${url}`);
      }
      return response.json();
    },
  } as BackendSrv);

  const sandboxEligible = await shouldLoadPluginInFrontendSandbox({ pluginId: PLUGIN_ID });
  if (!sandboxEligible) {
    document.documentElement.setAttribute(
      'data-security-result',
      JSON.stringify({
        secure: false,
        sandboxEligible: false,
        markerPresent: document.getElementById('grafana-shell') !== null,
        scriptRan: false,
        pluginFinished: false,
        sandboxLoadError: 'plugin was not loaded in the frontend sandbox',
      })
    );
    return;
  }

  let sandboxLoadError: string | undefined;
  try {
    await importPluginModuleInSandbox({ pluginId: PLUGIN_ID });
  } catch (e) {
    sandboxLoadError = e instanceof Error ? e.message : String(e);
  }

  document.documentElement.setAttribute(
    'data-security-result',
    JSON.stringify({ sandboxEligible: true, ...readOutcome(sandboxLoadError) })
  );
}

void main().catch((e) => {
  document.documentElement.setAttribute(
    'data-security-result',
    JSON.stringify({
      secure: false,
      harnessError: e instanceof Error ? e.stack || e.message : String(e),
    })
  );
});
