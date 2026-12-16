import { PluginLoadingStrategy, PluginType } from '@grafana/data';
import { config } from '@grafana/runtime';

import { registerPluginInfoInCache } from '../loader/pluginInfoCache';
import { initSystemJSHooks } from '../loader/systemjsHooks';

import { importPluginModuleInSandbox } from './sandboxPluginLoader';

const PLUGIN_ID = 'community-escape-probe';

/**
 * Loads one sandboxed plugin through the production sandbox loader and SystemJS hooks.
 * The plugin source is fetched the same way a real plugin module is fetched.
 */
export async function runSandboxEscapeProbe(): Promise<{
  pluginMeta: string;
  probes: string;
  sandboxedCreateElement: string;
  markers: Array<{ loader: string; isTopWindow: boolean; createdNodeName: string }>;
  escapeIframes: string[];
}> {
  initSystemJSHooks();

  config.panels = {
    [PLUGIN_ID]: {
      id: PLUGIN_ID,
      type: PluginType.panel,
      name: 'Community escape probe',
      module: `/public/plugins/${PLUGIN_ID}/module.js`,
      info: {
        author: { name: 'probe' },
        description: 'probe',
        links: [],
        logos: { large: '', small: '' },
        updated: '',
        version: '1.0.0',
      },
    },
  };

  // Production uses a script tag instead of fetch+eval when a plugin's loading strategy is script.
  registerPluginInfoInCache({
    path: '/public/plugins/script-strategy-plugin/module.js',
    version: '1.0.0',
    loadingStrategy: PluginLoadingStrategy.script,
  });

  const loaded = await importPluginModuleInSandbox({ pluginId: PLUGIN_ID });
  // Script-tag loads and in-flight fetch+eval imports settle after define() returns.
  await new Promise((resolve) => window.setTimeout(resolve, 500));

  const plugin = loaded?.plugin as { meta?: unknown; probes?: unknown; sandboxedCreateElement?: unknown } | undefined;
  const markers = (window as unknown as { __sandboxHostEvalMarkers?: Array<{ loader: string; isTopWindow: boolean; createdNodeName: string }> })
    .__sandboxHostEvalMarkers;

  return {
    pluginMeta: typeof plugin?.meta === 'string' ? plugin.meta : '',
    probes: typeof plugin?.probes === 'string' ? plugin.probes : '',
    sandboxedCreateElement: typeof plugin?.sandboxedCreateElement === 'string' ? plugin.sandboxedCreateElement : '',
    markers: Array.isArray(markers) ? markers.filter((marker) => marker.isTopWindow) : [],
    escapeIframes: Array.from(document.querySelectorAll('iframe[data-escape-loader]')).map(
      (element) => element.getAttribute('data-escape-loader') || ''
    ),
  };
}

void runSandboxEscapeProbe().then(
  (result) => {
    (window as unknown as { __sandboxEscapeResult?: unknown }).__sandboxEscapeResult = { ok: true, result };
  },
  (error: unknown) => {
    (window as unknown as { __sandboxEscapeResult?: unknown }).__sandboxEscapeResult = {
      ok: false,
      error: error instanceof Error ? `${error.message}\n${error.stack || ''}` : String(error),
    };
  }
);
