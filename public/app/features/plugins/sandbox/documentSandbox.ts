import { isNearMembraneProxy, type ProxyTarget } from '@locker/near-membrane-shared';
import { cloneDeep } from 'lodash';
import type Prism from 'prismjs';

import { CustomVariableSupport, DataSourceApi } from '@grafana/data';

import { forbiddenElements } from './constants';
import { isReactClassComponent, logWarning, unboxNearMembraneProxies } from './utils';

// IMPORTANT: NEVER export this symbol from a public (e.g `@grafana/*`) package
const SANDBOX_LIVE_VALUE = Symbol.for('@@SANDBOX_LIVE_VALUE');

export function getSafeSandboxDomElement(element: Element, pluginId: string): Element {
  const nodeName = Reflect.get(element, 'nodeName');

  // the condition redundancy is intentional
  if (nodeName === 'body' || element === document.body) {
    return document.body;
  }

  // allow access to the head
  // the condition redundancy is intentional
  if (nodeName === 'head' || element === document.head) {
    return element;
  }

  // allow access to the HTML element
  if (element === document.documentElement) {
    return element;
  }

  if (forbiddenElements.includes(nodeName)) {
    logWarning('<' + nodeName + '> is not allowed in sandboxed plugins', {
      pluginId,
      param: nodeName,
    });

    throw new Error('<' + nodeName + '> is not allowed in sandboxed plugins');
  }

  // allow elements inside the sandbox or the sandbox body
  if (isDomElementInsideSandbox(element, pluginId)) {
    return element;
  }

  if (element.parentNode === document.body || element.closest('#reactRoot') === null) {
    return element;
  }

  // any other element gets a mock
  const mockElement = document.createElement(nodeName);
  mockElement.dataset.grafanaPluginSandboxElement = 'true';
  // we are not logging this because a high number of warnings can be generated
  return mockElement;
}

export function isDomElement(obj: unknown): obj is Element {
  if (typeof obj === 'object' && obj instanceof Element) {
    try {
      return obj.nodeName !== undefined;
    } catch (e) {
      return false;
    }
  }
  return false;
}

/**
 * Mark an element style attribute as a live target inside the sandbox
 * A "live target" is an object which attributes can be observed
 * and modified directly inside the sandbox
 *
 * This is necessary for plugins working with style attributes to work in Chrome
 */
export function markDomElementStyleAsALiveTarget(el: Element) {
  const style = Reflect.get(el, 'style');
  if (!Object.hasOwn(style, SANDBOX_LIVE_VALUE)) {
    Reflect.defineProperty(style, SANDBOX_LIVE_VALUE, {});
  }
}

export function recursivePatchObjectAsLiveTarget(obj: unknown) {
  if (!obj) {
    return;
  }
  if (Array.isArray(obj)) {
    obj.forEach(recursivePatchObjectAsLiveTarget);
    unconditionallyPatchObjectAsLiveTarget(obj);
  } else if (typeof obj === 'object') {
    Object.values(obj).forEach(recursivePatchObjectAsLiveTarget);
    unconditionallyPatchObjectAsLiveTarget(obj);
  }
}

function unconditionallyPatchObjectAsLiveTarget(obj: unknown) {
  if (!obj) {
    return;
  }
  // do not patch it twice
  if (Object.hasOwn(obj, SANDBOX_LIVE_VALUE)) {
    return obj;
  }

  Reflect.defineProperty(obj, SANDBOX_LIVE_VALUE, {});
  return obj;
}

/**
 * Some specific near membrane proxies interfere with plugins
 * an example of this is React class components state and their fast life cycles
 * with cached objects.
 *
 * This function marks an object as a live target inside the sandbox
 * but not all objects, only the ones that are allowed to be modified
 */
export function patchObjectAsLiveTarget(obj: unknown) {
  if (!obj) {
    return;
  }

  // do not patch it twice
  if (Object.hasOwn(obj, SANDBOX_LIVE_VALUE)) {
    return;
  }

  if (
    // only for proxies
    isNearMembraneProxy(obj) &&
    // do not patch functions
    !(obj instanceof Function) &&
    // conditions for allowed objects
    // react class components
    (isReactClassComponent(obj) || obj instanceof DataSourceApi || obj instanceof CustomVariableSupport)
  ) {
    Reflect.defineProperty(obj, SANDBOX_LIVE_VALUE, {});
  }
}

type PrismInstance = typeof Prism;
type GrammarRecord = Record<string, unknown>;

function isPlainObject(value: unknown): value is GrammarRecord {
  if (typeof value !== 'object' || value === null) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Deep copies prism grammars so nothing in the copy is shared with the page's grammars.
 * The copies are marked as live targets so plugins can change them like they would
 * change `Prism.languages`, without the change ever reaching the page's highlighter.
 */
function cloneGrammar(value: unknown, visited: WeakMap<object, unknown>, owned: WeakSet<object>): unknown {
  if (value instanceof RegExp) {
    return new RegExp(value.source, value.flags);
  }
  if (!Array.isArray(value) && !isPlainObject(value)) {
    return value;
  }
  if (visited.has(value)) {
    return visited.get(value);
  }
  if (Array.isArray(value)) {
    const copy: unknown[] = [];
    visited.set(value, copy);
    for (const item of value) {
      copy.push(cloneGrammar(item, visited, owned));
    }
    owned.add(copy);
    unconditionallyPatchObjectAsLiveTarget(copy);
    return copy;
  }
  const copy: GrammarRecord = {};
  visited.set(value, copy);
  for (const [key, item] of Object.entries(value)) {
    copy[key] = cloneGrammar(item, visited, owned);
  }
  owned.add(copy);
  unconditionallyPatchObjectAsLiveTarget(copy);
  return copy;
}

function isRecord(value: unknown): value is GrammarRecord {
  return typeof value === 'object' && value !== null;
}

function replaceGrammarReference(
  node: unknown,
  old: unknown,
  ret: GrammarRecord,
  skipKey: string,
  seen: WeakSet<object>
) {
  if (!(Array.isArray(node) || isPlainObject(node)) || seen.has(node)) {
    return;
  }
  seen.add(node);
  if (Array.isArray(node)) {
    node.forEach((item, index) => {
      if (item === old) {
        node[index] = ret;
      }
      replaceGrammarReference(item, old, ret, skipKey, seen);
    });
    return;
  }
  for (const [key, value] of Object.entries(node)) {
    if (value === old && key !== skipKey) {
      node[key] = ret;
    }
    replaceGrammarReference(value, old, ret, skipKey, seen);
  }
}

export interface SandboxPrism {
  prism: object;
  sync: () => void;
}

/**
 * Plugins define syntax by changing `Prism.languages`. The page's prism instance renders
 * token names into HTML without encoding them, so sandboxed plugins must never be able to
 * change the page's grammars or hooks. Each sandbox gets its own languages table and hooks;
 * prism's highlighting functions are shared and only ever see the page's own grammars or
 * the grammars a plugin passes to them explicitly.
 */
export function createSandboxPrism(pagePrism: PrismInstance): SandboxPrism {
  const visited = new WeakMap<object, unknown>();
  const owned = new WeakSet<object>();
  const languages: GrammarRecord = {};
  visited.set(pagePrism.languages, languages);
  owned.add(languages);
  unconditionallyPatchObjectAsLiveTarget(languages);

  // languages can be registered on the page after the plugin first accessed Prism
  const sync = () => {
    for (const [id, grammar] of Object.entries(pagePrism.languages)) {
      if (!Object.hasOwn(languages, id)) {
        languages[id] = cloneGrammar(grammar, visited, owned);
      }
    }
  };
  sync();

  // prism's own extend and insertBefore read from and write to the page's languages table
  languages.extend = (id: string, redef: GrammarRecord) => {
    const lang: GrammarRecord = {};
    owned.add(lang);
    unconditionallyPatchObjectAsLiveTarget(lang);
    const base = cloneGrammar(languages[id], new WeakMap(), owned);
    if (isRecord(base)) {
      Object.assign(lang, base);
    }
    for (const key in redef) {
      lang[key] = redef[key];
    }
    return lang;
  };

  const isOwnedGrammar = (value: unknown): value is GrammarRecord => isRecord(value) && owned.has(value);

  languages.insertBefore = (inside: string, before: string, insert: GrammarRecord, root: unknown = languages) => {
    if (!isOwnedGrammar(root)) {
      throw new TypeError(
        'Prism.languages.insertBefore only accepts grammars from Prism.languages in sandboxed plugins'
      );
    }
    const old = root[inside];
    const grammar: GrammarRecord = isRecord(old) ? old : {};
    const ret: GrammarRecord = {};
    for (const token in grammar) {
      if (Object.hasOwn(grammar, token)) {
        if (token === before) {
          for (const newToken in insert) {
            if (Object.hasOwn(insert, newToken)) {
              ret[newToken] = insert[newToken];
            }
          }
        }
        if (!Object.hasOwn(insert, token)) {
          ret[token] = grammar[token];
        }
      }
    }
    owned.add(ret);
    unconditionallyPatchObjectAsLiveTarget(ret);
    root[inside] = ret;
    replaceGrammarReference(languages, old, ret, inside, new WeakSet());
    return ret;
  };

  const hookCallbacks: Record<string, Function[]> = {};
  const hooks = {
    all: hookCallbacks,
    add(name: string, callback: Function) {
      hookCallbacks[name] = hookCallbacks[name] || [];
      hookCallbacks[name].push(callback);
    },
    run(name: string, env: unknown) {
      for (const callback of hookCallbacks[name] || []) {
        callback(env);
      }
    },
  };

  const prism = {
    ...pagePrism,
    util: { ...pagePrism.util },
    plugins: {},
    hooks,
    languages,
  };

  return { prism, sync };
}

export function isLiveTarget(el: ProxyTarget) {
  return Object.hasOwn(el, SANDBOX_LIVE_VALUE);
}

/*
 * An element is considered to be inside the sandbox if:
 * - is not part of the document (detached)
 * - is inside a div[data-plugin-sandbox]
 *
 */
function isDomElementInsideSandbox(el: Element, pluginId: string): boolean {
  return !document.contains(el) || el.closest(`[data-plugin-sandbox=${pluginId}]`) !== null;
}

let nativeAPIsPatched = false;

export function patchWebAPIs() {
  if (!nativeAPIsPatched) {
    nativeAPIsPatched = true;
    patchHistoryReplaceState();
    patchWorkerPostMessage();
  }
}

/*
 *
 * Worker.postMessage uses internally structureClone which won't work with proxies.
 *
 * In case where the blue realm code is directly handling proxy objects that
 * should be send over a post message the blue realm will call postMessage and try to
 * send the proxy resulting in an error.
 *
 * This makes sure all proxies are unboxed before being sent over the post message
 */
function patchWorkerPostMessage() {
  const originalPostMessage = Worker.prototype.postMessage;
  Object.defineProperty(Worker.prototype, 'postMessage', {
    value: function (...args: Parameters<typeof Worker.prototype.postMessage>) {
      // eslint-disable-next-line
      return originalPostMessage.apply(this, unboxNearMembraneProxies(args) as typeof args);
    },
  });
}

/*
 * window.history.replaceState is a native API that won't work with proxies
 * so we need to patch it to unwrap any possible proxies you pass to it.
 *
 * Why can't we directly distord window.history.replaceState calls inside plugins?
 *
 * We can. Except that plugins don't call window.history.replaceState directly they
 * instead use the history object from react-router.
 *
 * react-router is a runtime dependency and it is executed in the blue realm
 * and calls window.history.replaceState directly where the sandbox is not involved at all
 *
 * It is most likely this "original" function is not really the native function because
 * `useLocation` from `react-use` patches this function before the sandbox kicks in.
 *
 * Regarding the performance impact of this cloneDeep. The structures passed to history.replaceState
 * are minimalistic and its impact will be neglegible.
 */
function patchHistoryReplaceState() {
  const original = window.history.replaceState;
  Object.defineProperty(window.history, 'replaceState', {
    value: function (...args: Parameters<typeof window.history.replaceState>) {
      let newArgs = args;
      try {
        newArgs = cloneDeep(args);
      } catch (e) {
        logWarning('Error cloning args in window.history.replaceState', {
          error: String(e),
        });
      }
      return Reflect.apply(original, this, newArgs);
    },
    writable: true,
    configurable: true,
    enumerable: false,
  });
}
