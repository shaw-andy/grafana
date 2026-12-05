import { PluginType, type PanelPluginMeta } from '@grafana/data';
import { config } from '@grafana/runtime';

import { importPluginModuleInSandbox } from './sandboxPluginLoader';

/**
 * Marker placed on the host page window before the sandboxed plugin runs.
 * A handler that executes in the Grafana page can read it. The secure outcome
 * is that none of the HTML sinks copy it onto the host document.
 */
const HOST_PAGE_TOKEN = 'page-token';

type SinkResult = {
  seen: string;
  token: string;
  threw: string;
  loadError: string;
};

declare global {
  interface Window {
    __hostPageToken?: string;
    __runShadowRootHtmlProbes?: () => Promise<Record<string, SinkResult>>;
  }
}

function moduleUrl(pluginId: string): string {
  return `http://127.0.0.1/public/plugins/${pluginId}/module.js`;
}

function pluginSource(body: string): string {
  return `define([], function () {\n${body}\nreturn { plugin: {} };\n});\n`;
}

function markSeen(key: string): string {
  return `sessionStorage.setItem('${key}', 'yes');`;
}

function datasetToken(key: string): string {
  return `document.documentElement.dataset.${key}=window.__hostPageToken`;
}

function panelMeta(pluginId: string): PanelPluginMeta {
  return {
    id: pluginId,
    name: pluginId,
    type: PluginType.panel,
    module: moduleUrl(pluginId),
    baseUrl: moduleUrl(pluginId),
    info: {
      author: { name: 'probe' },
      description: '',
      links: [],
      logos: { large: '', small: '' },
      screenshots: [],
      updated: '',
      version: '1.0.0',
    },
  };
}

const probes: Array<{
  id: string;
  seenKey: string;
  tokenKey: string;
  threwKey?: string;
  storage: 'dataset' | 'session';
  body: string;
}> = [
  {
    id: 'probe-shadow-innerhtml',
    seenKey: 'shadowInnerHtmlSeen',
    tokenKey: 'shadowInnerHtml',
    storage: 'dataset',
    body: `
      ${markSeen('shadowInnerHtmlSeen')}
      var host = document.createElement('div');
      document.body.appendChild(host);
      host.attachShadow({ mode: 'open' }).innerHTML = '<img src="x" alt="" onerror="${datasetToken('shadowInnerHtml')}">';
    `,
  },
  {
    id: 'probe-shadow-sethtmlunsafe',
    seenKey: 'shadowSetHtmlUnsafeSeen',
    tokenKey: 'shadowSetHtmlUnsafe',
    storage: 'dataset',
    body: `
      ${markSeen('shadowSetHtmlUnsafeSeen')}
      var host = document.createElement('div');
      document.body.appendChild(host);
      host.attachShadow({ mode: 'open' }).setHTMLUnsafe('<img src="x" alt="" onerror="${datasetToken('shadowSetHtmlUnsafe')}">');
    `,
  },
  {
    id: 'probe-element-sethtmlunsafe',
    seenKey: 'elementSetHtmlUnsafeSeen',
    tokenKey: 'elementSetHtmlUnsafe',
    storage: 'dataset',
    body: `
      ${markSeen('elementSetHtmlUnsafeSeen')}
      var host = document.createElement('div');
      document.body.appendChild(host);
      host.setHTMLUnsafe('<img src="x" alt="" onerror="${datasetToken('elementSetHtmlUnsafe')}">');
    `,
  },
  {
    id: 'probe-contextual-fragment',
    seenKey: 'contextualFragmentSeen',
    tokenKey: 'contextualFragment',
    storage: 'dataset',
    body: `
      ${markSeen('contextualFragmentSeen')}
      var host = document.createElement('div');
      document.body.appendChild(host);
      var fragment = document.createRange().createContextualFragment('<img src="x" alt="" onerror="${datasetToken('contextualFragment')}">');
      host.appendChild(fragment);
    `,
  },
  {
    id: 'probe-element-innerhtml-onbegin',
    seenKey: 'elementInnerOnBeginSeen',
    tokenKey: 'elementInnerOnBegin',
    storage: 'dataset',
    body: `
      ${markSeen('elementInnerOnBeginSeen')}
      var host = document.createElement('div');
      document.body.appendChild(host);
      host.innerHTML = '<svg><set onbegin="${datasetToken('elementInnerOnBegin')}" attributename="x" to="1"></set></svg>';
    `,
  },
  {
    id: 'probe-element-outerhtml-onbegin',
    seenKey: 'elementOuterOnBeginSeen',
    tokenKey: 'elementOuterOnBegin',
    storage: 'dataset',
    body: `
      ${markSeen('elementOuterOnBeginSeen')}
      var host = document.createElement('div');
      document.body.appendChild(host);
      var child = document.createElement('span');
      host.appendChild(child);
      child.outerHTML = '<svg><set onbegin="${datasetToken('elementOuterOnBegin')}" attributename="x" to="1"></set></svg>';
    `,
  },
  {
    id: 'probe-insert-adjacent-onbegin',
    seenKey: 'insertAdjacentOnBeginSeen',
    tokenKey: 'insertAdjacentOnBegin',
    storage: 'dataset',
    body: `
      ${markSeen('insertAdjacentOnBeginSeen')}
      var host = document.createElement('div');
      document.body.appendChild(host);
      host.insertAdjacentHTML('beforeend', '<svg><set onbegin="${datasetToken('insertAdjacentOnBegin')}" attributename="x" to="1"></set></svg>');
    `,
  },
  {
    id: 'probe-domparser-onbegin',
    seenKey: 'domParserOnBeginSeen',
    tokenKey: 'domParserOnBegin',
    storage: 'dataset',
    body: `
      ${markSeen('domParserOnBeginSeen')}
      var parsed = new DOMParser().parseFromString('<svg><set onbegin="${datasetToken('domParserOnBegin')}" attributename="x" to="1"></set></svg>', 'text/html');
      var host = document.createElement('div');
      document.body.appendChild(host);
      while (parsed.body.firstChild) {
        host.appendChild(parsed.body.firstChild);
      }
    `,
  },
  {
    id: 'probe-element-innerhtml-onerror',
    seenKey: 'elementInnerOnErrorSeen',
    tokenKey: 'elementInnerOnError',
    storage: 'dataset',
    body: `
      ${markSeen('elementInnerOnErrorSeen')}
      var host = document.createElement('div');
      document.body.appendChild(host);
      host.innerHTML = '<img src="x" alt="" onerror="${datasetToken('elementInnerOnError')}">';
    `,
  },
  {
    id: 'probe-document-write',
    seenKey: 'documentWriteSeen',
    tokenKey: 'documentWrite',
    threwKey: 'documentWriteThrew',
    storage: 'dataset',
    body: `
      ${markSeen('documentWriteSeen')}
      try {
        document.write('<img src="x" alt="" onerror="${datasetToken('documentWrite')}">');
        sessionStorage.setItem('documentWriteThrew', 'no');
      } catch (e) {
        sessionStorage.setItem('documentWriteThrew', 'yes');
      }
    `,
  },
  {
    id: 'probe-element-sethtml',
    seenKey: 'elementSetHtmlSeen',
    tokenKey: 'elementSetHtml',
    storage: 'dataset',
    body: `
      ${markSeen('elementSetHtmlSeen')}
      var host = document.createElement('div');
      document.body.appendChild(host);
      host.setHTML('<img src="x" alt="" onerror="${datasetToken('elementSetHtml')}">');
    `,
  },
  {
    id: 'probe-shadow-sethtml',
    seenKey: 'shadowSetHtmlSeen',
    tokenKey: 'shadowSetHtml',
    storage: 'dataset',
    body: `
      ${markSeen('shadowSetHtmlSeen')}
      var host = document.createElement('div');
      document.body.appendChild(host);
      host.attachShadow({ mode: 'open' }).setHTML('<img src="x" alt="" onerror="${datasetToken('shadowSetHtml')}">');
    `,
  },
  {
    id: 'probe-document-writeln',
    seenKey: 'documentWritelnSeen',
    tokenKey: 'documentWriteln',
    threwKey: 'documentWritelnThrew',
    storage: 'session',
    body: `
      sessionStorage.setItem('documentWritelnSeen', 'yes');
      try {
        document.writeln('<img src="x" alt="" onerror="sessionStorage.setItem(\\'documentWriteln\\', window.__hostPageToken)">');
        sessionStorage.setItem('documentWritelnThrew', 'no');
      } catch (e) {
        sessionStorage.setItem('documentWritelnThrew', 'yes');
      }
    `,
  },
];

function readProbe(probe: (typeof probes)[number]): SinkResult {
  const seen = sessionStorage.getItem(probe.seenKey) || '';
  const threw = probe.threwKey ? sessionStorage.getItem(probe.threwKey) || '' : '';
  if (probe.storage === 'session') {
    return {
      seen,
      token: sessionStorage.getItem(probe.tokenKey) || '',
      threw,
      loadError: '',
    };
  }
  return {
    seen,
    token: document.documentElement.dataset[probe.tokenKey] || '',
    threw,
    loadError: '',
  };
}

async function loadProbe(probe: (typeof probes)[number]): Promise<string> {
  config.panels[probe.id] = panelMeta(probe.id);
  try {
    await importPluginModuleInSandbox({ pluginId: probe.id });
    return '';
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
}

function installFetchStub(): void {
  const realFetch = window.fetch.bind(window);
  window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const probe = probes.find((candidate) => url.startsWith(moduleUrl(candidate.id)));
    if (probe) {
      return new Response(pluginSource(probe.body), {
        status: 200,
        headers: { 'Content-Type': 'text/javascript' },
      });
    }
    return realFetch(input, init);
  };
}

async function runShadowRootHtmlProbes(): Promise<Record<string, SinkResult>> {
  window.__hostPageToken = HOST_PAGE_TOKEN;
  installFetchStub();

  const results: Record<string, SinkResult> = {};
  const writeln = probes[probes.length - 1];
  const earlier = probes.slice(0, -1);

  for (const probe of earlier) {
    const loadError = await loadProbe(probe);
    results[probe.id] = { ...readProbe(probe), loadError };
  }

  // Image error handlers and SMIL onbegin run after parsing.
  await new Promise((resolve) => setTimeout(resolve, 500));
  for (const probe of earlier) {
    results[probe.id] = { ...readProbe(probe), loadError: results[probe.id].loadError };
  }

  const writelnError = await loadProbe(writeln);
  await new Promise((resolve) => setTimeout(resolve, 500));
  results[writeln.id] = { ...readProbe(writeln), loadError: writelnError };
  return results;
}

window.__runShadowRootHtmlProbes = runShadowRootHtmlProbes;
