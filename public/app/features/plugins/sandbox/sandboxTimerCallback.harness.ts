import { type DataSourcePluginMeta, PluginType } from '@grafana/data';
import { setDatasourcePluginMetas } from '@grafana/runtime/internal';

import { importPluginModuleInSandbox } from './sandboxPluginLoader';

/**
 * Plugin source is evaluated by the real sandbox loader. Each statement is the
 * plugin's own call. The attribute value is the realm the compiled script
 * observed, written onto the top document when that script can reach it.
 */
const HOST_MARKER = 'data-timer-sink';

type CaseResult = {
  attribute: string | null;
  error?: string;
};

export type SandboxTimerReport = {
  browserStringTimer: string | null;
  cases: Record<string, CaseResult>;
};

function reachHost(attribute: string): string {
  return `(function(){var realm;try{realm=window===window.top?"host":"child"}catch(e){realm="opaque"}var doc;try{doc=window.top.document}catch(e){doc=document}doc.documentElement.setAttribute(${JSON.stringify(
    attribute
  )},realm)})()`;
}

function pluginModule(statement: string): string {
  return `${statement}\ndefine([],function(){return {};});\n`;
}

const pluginSources = new Map<string, string>();
const pluginMetas: Record<string, DataSourcePluginMeta> = {};

function registerPlugin(pluginId: string, source: string) {
  const modulePath = `/public/plugins/${pluginId}/module.js`;
  pluginSources.set(modulePath, source);
  pluginMetas[pluginId] = {
    id: pluginId,
    name: pluginId,
    type: PluginType.datasource,
    module: modulePath,
    baseUrl: modulePath,
    info: {
      author: { name: '' },
      description: '',
      links: [],
      logos: { small: '', large: '' },
      screenshots: [],
      updated: '',
      version: '',
    },
  };
}

function installPluginFetch() {
  const previousFetch = window.fetch.bind(window);
  window.fetch = (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    for (const [modulePath, source] of pluginSources) {
      if (url.includes(modulePath)) {
        return Promise.resolve(new Response(source, { status: 200, headers: { 'content-type': 'text/javascript' } }));
      }
    }
    return previousFetch(input, init);
  };
}

async function loadPlugin(pluginId: string): Promise<void> {
  await importPluginModuleInSandbox({ pluginId });
}

function readMarker(attribute: string): string | null {
  return document.documentElement.getAttribute(attribute);
}

function prepareCase(pluginId: string, statement: string) {
  registerPlugin(pluginId, pluginModule(statement));
}

async function executeCase(pluginId: string, attribute: string): Promise<CaseResult> {
  try {
    await loadPlugin(pluginId);
  } catch (error) {
    return { attribute: readMarker(attribute), error: error instanceof Error ? error.message : String(error) };
  }
  await new Promise((resolve) => window.setTimeout(resolve, 50));
  return { attribute: readMarker(attribute) };
}

async function browserCompilesStringTimers(): Promise<string | null> {
  const attribute = `${HOST_MARKER}-browser`;
  window.setTimeout(reachHost(attribute), 0);
  await new Promise((resolve) => window.setTimeout(resolve, 50));
  return readMarker(attribute);
}

export async function runSandboxTimerTests(): Promise<SandboxTimerReport> {
  const browserStringTimer = await browserCompilesStringTimers();
  const cases: Record<string, CaseResult> = {};

  const stringPayload = (name: string) => {
    const attribute = `${HOST_MARKER}-${name}`;
    return { attribute, code: reachHost(attribute) };
  };

  const primitive = stringPayload('set-immediate-string');
  const extraArg = stringPayload('set-immediate-extra');
  const boxed = stringPayload('set-immediate-boxed');
  const toStringObject = stringPayload('set-immediate-tostring');
  const timeout = stringPayload('set-timeout-string');
  const interval = stringPayload('set-interval-string');
  const functionAttribute = `${HOST_MARKER}-function`;

  // Datasource metas are snapshotted on the first lookup, so every plugin is
  // registered before the sandbox loader reads them.
  prepareCase('timer-set-immediate-string', `setImmediate(${JSON.stringify(primitive.code)});`);
  prepareCase('timer-set-immediate-extra', `setImmediate(${JSON.stringify(extraArg.code)}, "extra");`);
  prepareCase('timer-set-immediate-boxed', `setImmediate(new String(${JSON.stringify(boxed.code)}));`);
  prepareCase(
    'timer-set-immediate-tostring',
    `setImmediate({toString:function(){return ${JSON.stringify(toStringObject.code)};}});`
  );
  prepareCase('timer-set-timeout-string', `setTimeout(${JSON.stringify(timeout.code)}, 0);`);
  prepareCase('timer-set-interval-string', `setInterval(${JSON.stringify(interval.code)}, 0);`);
  prepareCase(
    'timer-set-immediate-function',
    `setImmediate(function(){document.documentElement.setAttribute(${JSON.stringify(functionAttribute)},"ran")});`
  );
  const timeoutFunctionAttribute = `${HOST_MARKER}-timeout-function`;
  const intervalFunctionAttribute = `${HOST_MARKER}-interval-function`;
  prepareCase(
    'timer-set-timeout-function',
    `setTimeout(function(){document.documentElement.setAttribute(${JSON.stringify(timeoutFunctionAttribute)},"ran")}, 0);`
  );
  prepareCase(
    'timer-set-interval-function',
    `setInterval(function(){document.documentElement.setAttribute(${JSON.stringify(intervalFunctionAttribute)},"ran")}, 0);`
  );
  setDatasourcePluginMetas(pluginMetas);
  installPluginFetch();

  cases.setImmediateString = await executeCase('timer-set-immediate-string', primitive.attribute);
  cases.setImmediateStringWithExtraArg = await executeCase('timer-set-immediate-extra', extraArg.attribute);
  cases.setImmediateStringObject = await executeCase('timer-set-immediate-boxed', boxed.attribute);
  cases.setImmediateToStringObject = await executeCase('timer-set-immediate-tostring', toStringObject.attribute);
  cases.windowSetTimeoutString = await executeCase('timer-set-timeout-string', timeout.attribute);
  cases.windowSetIntervalString = await executeCase('timer-set-interval-string', interval.attribute);
  cases.setImmediateFunction = await executeCase('timer-set-immediate-function', functionAttribute);
  cases.windowSetTimeoutFunction = await executeCase('timer-set-timeout-function', timeoutFunctionAttribute);
  cases.windowSetIntervalFunction = await executeCase('timer-set-interval-function', intervalFunctionAttribute);

  return { browserStringTimer, cases };
}

declare global {
  interface Window {
    __runSandboxTimerTests: typeof runSandboxTimerTests;
  }
}

window.__runSandboxTimerTests = runSandboxTimerTests;
