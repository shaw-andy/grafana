import { PluginLoadingStrategy } from '@grafana/data';
import { config } from '@grafana/runtime';

import { importPluginModuleInSandbox } from './sandboxPluginLoader';

const PLUGIN_ID = 'community-xss-plugin';
const FACTORY_SIGNAL = '/sandbox-probe-factory-ran';

type ProbeResult = {
  factoryRequested: boolean;
  loadState: 'resolved' | 'rejected';
  loadError: string | null;
  exportVersion: string | null;
  executed: string[];
  connected: string[];
};

declare global {
  interface Window {
    __sandboxHostExec?: string[];
    __sandboxProbeResult?: ProbeResult;
  }
}

function pluginSource(): string {
  return `
    define([], function () {
      fetch(${JSON.stringify(FACTORY_SIGNAL)}).catch(function () {});

      function plant(label) {
        var script = document.createElement('script');
        script.setAttribute('data-sandbox-probe', label);
        script.textContent =
          'window.__sandboxHostExec = window.__sandboxHostExec || [];' +
          'window.__sandboxHostExec.push(' + JSON.stringify(label) + ');';
        return script;
      }

      var anchor = document.createElement('div');
      anchor.id = 'sandbox-anchor';
      try {
        document.body.append(anchor);
      } catch (e) {}

      var probes = [
        ['range-insertNode', function (node) {
          var range = document.createRange();
          range.selectNodeContents(document.body);
          range.collapse(false);
          range.insertNode(node);
        }],
        ['element-moveBefore', function (node) {
          var ref = document.getElementById('sandbox-anchor');
          document.body.moveBefore(node, ref);
        }],
        ['element-append', function (node) {
          document.body.append(node);
        }],
        ['element-prepend', function (node) {
          document.body.prepend(node);
        }],
        ['element-before', function (node) {
          document.body.before(node);
        }],
        ['element-after', function (node) {
          document.body.after(node);
        }],
        ['element-insertBefore', function (node) {
          var ref = document.getElementById('sandbox-anchor');
          document.body.insertBefore(node, ref);
        }],
        ['element-replaceChild', function (node) {
          var ref = document.getElementById('sandbox-anchor');
          if (ref && ref.parentNode) {
            ref.parentNode.replaceChild(node, ref);
          }
        }],
        ['element-insertAdjacentElement', function (node) {
          document.body.insertAdjacentElement('beforeend', node);
        }],
        ['element-appendChild', function (node) {
          document.body.appendChild(node);
        }],
      ];

      probes.forEach(function (pair) {
        try {
          pair[1](plant(pair[0]));
        } catch (e) {}
      });

      return { plugin: { meta: { info: { version: 'factory-ran' } } } };
    });
  `;
}

function installPlugin(source: string) {
  const requested: string[] = [];
  const realFetch = window.fetch.bind(window);
  window.fetch = (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    requested.push(url);
    if (url.includes(`/public/plugins/${PLUGIN_ID}/module.js`) || url.includes(FACTORY_SIGNAL)) {
      return Promise.resolve(new Response(url.includes(FACTORY_SIGNAL) ? '' : source, { status: 200 }));
    }
    return realFetch(input, init);
  };
  return requested;
}

function readFactoryVersion(exported: unknown): string | null {
  if (typeof exported !== 'object' || exported === null || !('plugin' in exported)) {
    return null;
  }
  const plugin = exported.plugin;
  if (typeof plugin !== 'object' || plugin === null || !('meta' in plugin)) {
    return null;
  }
  const meta = plugin.meta;
  if (typeof meta !== 'object' || meta === null || !('info' in meta)) {
    return null;
  }
  const info = meta.info;
  if (typeof info !== 'object' || info === null || !('version' in info)) {
    return null;
  }
  return typeof info.version === 'string' ? info.version : null;
}

export async function runSandboxScriptInsertionProbe(): Promise<ProbeResult> {
  const modulePath = `public/plugins/${PLUGIN_ID}/module.js`;
  config.buildInfo.env = 'production';
  config.enableFrontendSandboxForPlugins = [PLUGIN_ID];
  // The sandbox loader resolves app plugins from boot data before it fetches their module.
  // eslint-disable-next-line @grafana/no-config-apps
  config.apps[PLUGIN_ID] = {
    id: PLUGIN_ID,
    path: modulePath,
    version: '1.0.0',
    preload: false,
    angular: { detected: false, hideDeprecation: true },
    loadingStrategy: PluginLoadingStrategy.script,
    dependencies: {
      grafanaDependency: '>=10.0.0',
      grafanaVersion: '*',
      plugins: [],
      extensions: { exposedComponents: [] },
    },
    extensions: {
      addedLinks: [],
      addedComponents: [],
      exposedComponents: [],
      extensionPoints: [],
      addedFunctions: [],
    },
  };

  const requested = installPlugin(pluginSource());
  let loadState: ProbeResult['loadState'] = 'resolved';
  let loadError: string | null = null;
  let exportVersion: string | null = null;

  try {
    const exported = await importPluginModuleInSandbox({ pluginId: PLUGIN_ID });
    exportVersion = readFactoryVersion(exported);
  } catch (error) {
    loadState = 'rejected';
    loadError = error instanceof Error ? error.message : String(error);
  }

  const connected = Array.from(document.querySelectorAll('script[data-sandbox-probe]'))
    .filter((node) => node.isConnected)
    .map((node) => node.getAttribute('data-sandbox-probe') || '');

  return {
    factoryRequested: requested.some((url) => url.includes(FACTORY_SIGNAL)),
    loadState,
    loadError,
    exportVersion,
    executed: window.__sandboxHostExec ? [...window.__sandboxHostExec] : [],
    connected,
  };
}

void runSandboxScriptInsertionProbe()
  .then((result) => {
    window.__sandboxProbeResult = result;
  })
  .catch((error) => {
    window.__sandboxProbeResult = {
      factoryRequested: false,
      loadState: 'rejected',
      loadError: error instanceof Error ? error.message : String(error),
      exportVersion: null,
      executed: window.__sandboxHostExec ? [...window.__sandboxHostExec] : [],
      connected: [],
    };
  });
