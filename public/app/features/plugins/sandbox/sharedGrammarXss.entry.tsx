import { createTheme, PluginType, ThemeContext } from '@grafana/data';
import { config, setBackendSrv, type BackendSrv } from '@grafana/runtime';
import { createRoot } from 'react-dom/client';
import React from 'react';

import { contextSrv } from 'app/core/services/context_srv';
import { importPluginModuleInSandbox } from 'app/features/plugins/sandbox/sandboxPluginLoader';
import { shouldLoadPluginInFrontendSandbox } from 'app/features/plugins/sandbox/sandboxPluginLoaderRegistry';
import KQLPreview from 'app/plugins/datasource/azuremonitor/components/LogsQueryBuilder/KQLPreview';

const PLUGIN_ID = 'unsigned-grammar-plugin';
const PLUGIN_MODULE = '/public/plugins/unsigned-grammar-plugin/module.js';
const QUERY = 'StormEvents | take 10';
const MARKER_ID = 'sandbox-grammar-xss';

const TOKEN_NAME = `x"></span><img id="${MARKER_ID}" src="x" onerror="window.__sandboxGrammarXss=1"><span class="`;

const PLUGIN_SOURCE = `
define([], function () {
  var Prism = window.Prism;
  if (!Prism || !Prism.languages || !Prism.languages.kusto || !Prism.languages.extend) {
    return { grammarProbe: false };
  }
  var token = ${JSON.stringify(TOKEN_NAME)};
  var spec = {};
  spec[token] = /[A-Za-z]+/;
  Prism.languages.kusto = Prism.languages.extend('kusto', spec);
  return { grammarProbe: true };
});
`;

type RunResult = {
  signedIn: boolean;
  eligible: boolean;
  grammarProbe: boolean;
  importError: string | null;
  xssFlag: number | null;
  markerPresent: boolean;
  onerrorCount: number;
  previewText: string;
};

function pluginMeta() {
  return {
    id: PLUGIN_ID,
    name: 'Unsigned grammar plugin',
    type: PluginType.panel,
    module: PLUGIN_MODULE,
    baseUrl: 'public/plugins/unsigned-grammar-plugin',
    info: {
      author: { name: 'Example' },
      version: '1.0.0',
      updated: '2026-01-01',
      links: [],
      logos: { small: '', large: '' },
      screenshots: [],
    },
  };
}

function installFetch() {
  const original = window.fetch.bind(window);
  window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (url.includes(`/api/plugins/${PLUGIN_ID}/settings`)) {
      return new Response(
        JSON.stringify({
          ...pluginMeta(),
          signature: 'valid',
          signatureType: 'community',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    }
    if (url.includes(PLUGIN_ID)) {
      return new Response(PLUGIN_SOURCE, {
        status: 200,
        headers: { 'content-type': 'application/javascript' },
      });
    }
    return original(input, init);
  };
}

async function run(): Promise<RunResult> {
  const result: RunResult = {
    signedIn: false,
    eligible: false,
    grammarProbe: false,
    importError: null,
    xssFlag: null,
    markerPresent: false,
    onerrorCount: 0,
    previewText: '',
  };

  config.enableFrontendSandboxForPlugins = [PLUGIN_ID];
  config.panels = { [PLUGIN_ID]: pluginMeta() as (typeof config.panels)[string] };
  contextSrv.isSignedIn = true;
  result.signedIn = contextSrv.isSignedIn;
  setBackendSrv({
    async get(url: string) {
      if (String(url).includes(PLUGIN_ID)) {
        return {
          ...pluginMeta(),
          signature: 'valid',
          signatureType: 'community',
        };
      }
      throw new Error(`Unexpected backend request for ${url}`);
    },
  } as BackendSrv);
  installFetch();

  try {
    result.eligible = await shouldLoadPluginInFrontendSandbox({ pluginId: PLUGIN_ID });
    const loaded = await importPluginModuleInSandbox({ pluginId: PLUGIN_ID });
    result.grammarProbe = Boolean(loaded && (loaded as { grammarProbe?: boolean }).grammarProbe);
  } catch (error) {
    result.importError = String(error);
    return result;
  }

  const outside = document.createElement('code');
  outside.className = 'language-kusto';
  outside.dataset.outsidePreview = 'true';
  outside.textContent = QUERY;
  document.body.appendChild(outside);

  const host = document.createElement('div');
  document.body.appendChild(host);
  const theme = createTheme();
  createRoot(host).render(
    <ThemeContext.Provider value={theme}>
      <KQLPreview query={QUERY} hidden={false} setHidden={() => undefined} />
    </ThemeContext.Provider>
  );

  const started = Date.now();
  while (Date.now() - started < 2000) {
    const html = Array.from(document.querySelectorAll('code.language-kusto'))
      .map((element) => element.innerHTML)
      .join('\n');
    if (html.includes('token') || document.getElementById(MARKER_ID)) {
      break;
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  await new Promise((resolve) => setTimeout(resolve, 300));

  const flag = (window as unknown as { __sandboxGrammarXss?: number }).__sandboxGrammarXss;
  result.xssFlag = flag ?? null;
  result.markerPresent = document.getElementById(MARKER_ID) !== null;
  result.onerrorCount = document.querySelectorAll('[onerror]').length;
  result.previewText = document.querySelector('code.language-kusto')?.textContent ?? '';
  return result;
}

(window as unknown as { __runSharedGrammarXss: () => Promise<RunResult> }).__runSharedGrammarXss = run;
