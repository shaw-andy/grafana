import { isNearMembraneProxy, type ProxyTarget } from '@locker/near-membrane-shared';
import { cloneDeep } from 'lodash';
import Prism from 'prismjs';

import { CustomVariableSupport, DataSourceApi } from '@grafana/data';

import { forbiddenElements } from './constants';
import { isReactClassComponent, logWarning, unboxNearMembraneProxies } from './utils';

// IMPORTANT: NEVER export this symbol from a public (e.g `@grafana/*`) package
const SANDBOX_LIVE_VALUE = Symbol.for('@@SANDBOX_LIVE_VALUE');

const sandboxDocumentStandIns = new Map<string, HTMLElement>();
let sandboxDocumentStandInHost: HTMLElement | undefined;

export function getSafeSandboxDomElement(element: Element, pluginId: string): Element {
  const nodeName = Reflect.get(element, 'nodeName');

  // body, head and the document element contain the whole Grafana page.
  // Plugins get a container of their own in their place.
  if (element === document.body || element === document.head || element === document.documentElement) {
    return getSandboxDocumentStandIn(pluginId);
  }

  if (forbiddenElements.includes(nodeName)) {
    logWarning('<' + nodeName + '> is not allowed in sandboxed plugins', {
      pluginId,
      param: nodeName,
    });

    throw new Error('<' + nodeName + '> is not allowed in sandboxed plugins');
  }

  if (isDomNodeInsideSandbox(element, pluginId)) {
    return element;
  }

  // any other element gets a mock
  const mockElement = document.createElement(nodeName);
  mockElement.dataset.grafanaPluginSandboxElement = 'true';
  // we are not logging this because a high number of warnings can be generated
  return mockElement;
}

/**
 * Same as getSafeSandboxDomElement for nodes that are not elements (text, comments, attributes...)
 */
export function getSafeSandboxDomNode(node: Node, pluginId: string): Node {
  if (isDomNodeInsideSandbox(node, pluginId)) {
    return node;
  }

  if (node instanceof CharacterData || node instanceof Attr) {
    const mockNode = node.cloneNode(false);
    mockNode.nodeValue = '';
    return mockNode;
  }
  return document.createDocumentFragment();
}

/**
 * A container attached to the document that stands in for body, head and the document element.
 * Anything a plugin appends to them (overlays, styles) is rendered and stays inside the plugin sandbox.
 */
function getSandboxDocumentStandIn(pluginId: string): HTMLElement {
  let standIn = sandboxDocumentStandIns.get(pluginId);
  if (!standIn) {
    standIn = document.createElement('div');
    standIn.dataset.pluginSandbox = pluginId;
    sandboxDocumentStandIns.set(pluginId, standIn);
  }

  if (!standIn.isConnected) {
    if (!sandboxDocumentStandInHost) {
      sandboxDocumentStandInHost = document.createElement('div');
      sandboxDocumentStandInHost.dataset.pluginSandboxHost = 'true';
      // lays out the stand-ins as if they were direct children of body
      sandboxDocumentStandInHost.style.display = 'contents';
    }
    if (!sandboxDocumentStandInHost.isConnected) {
      document.body.append(sandboxDocumentStandInHost);
    }
    sandboxDocumentStandInHost.append(standIn);
  }
  return standIn;
}

export function isDomNode(obj: unknown): obj is Node {
  if (typeof obj === 'object' && obj instanceof Node && obj !== document) {
    // interface prototypes (e.g. Text.prototype) are instances of Node but are not nodes
    try {
      return obj.nodeType !== undefined;
    } catch (e) {
      return false;
    }
  }
  return false;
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
  } else {
    // prismjs languages are defined by directly modifying the prism.languages objects.
    // Plugins inside the sandbox can't modify objects from the blue realm and prismjs.languages
    // is one of them.
    // Marking it as a live target allows plugins inside the sandbox to modify the object directly
    // and make syntax work again.
    if (obj === Prism.languages) {
      Object.defineProperty(obj, SANDBOX_LIVE_VALUE, {});
    }
  }
}

export function isLiveTarget(el: ProxyTarget) {
  return Object.hasOwn(el, SANDBOX_LIVE_VALUE);
}

/*
 * A node is considered to be inside the sandbox if:
 * - is not part of the document (detached or from another document)
 * - is inside a div[data-plugin-sandbox] of the plugin
 * - was rendered by React from inside a div[data-plugin-sandbox] of the plugin (e.g. through a portal)
 *
 * Anything else, including the application root and every other direct child of body, is outside.
 */
export function isDomNodeInsideSandbox(node: Node, pluginId: string): boolean {
  const anchor = node instanceof Attr ? node.ownerElement : node;
  if (anchor === null) {
    return true;
  }

  if (anchor.getRootNode({ composed: true }) !== document) {
    return true;
  }

  const element = getComposedParentElement(anchor);
  if (element === null) {
    return false;
  }

  return (
    getComposedClosest(element, `[data-plugin-sandbox="${pluginId}"]`) !== null ||
    isRenderedInsideSandbox(element, pluginId)
  );
}

/**
 * Whether the node belongs to the live Grafana document, including shadow trees attached to it
 */
export function isPartOfGrafanaDocument(node: Node): boolean {
  const anchor = node instanceof Attr ? node.ownerElement : node;
  return anchor !== null && anchor.getRootNode({ composed: true }) === document;
}

function getComposedParentElement(node: Node): Element | null {
  if (node instanceof Element) {
    return node;
  }
  if (node instanceof ShadowRoot) {
    return node.host;
  }
  const parent = node.parentNode;
  if (parent instanceof ShadowRoot) {
    return parent.host;
  }
  return node.parentElement;
}

function getComposedClosest(element: Element, selector: string): Element | null {
  let current: Element | null = element;
  while (current) {
    const match = current.closest(selector);
    if (match) {
      return match;
    }
    const root = current.getRootNode();
    current = root instanceof ShadowRoot ? root.host : null;
  }
  return null;
}

interface ReactFiberLike {
  type?: unknown;
  memoizedProps?: Record<string, unknown> | null;
  return?: ReactFiberLike | null;
}

/**
 * Portals (tooltips, menus, modals) render a plugin's elements outside of its container.
 * The React fiber tree still links those elements to the container that rendered them.
 */
function isRenderedInsideSandbox(element: Element, pluginId: string): boolean {
  const fiberKey = Object.keys(element).find((key) => key.startsWith('__reactFiber$'));
  if (!fiberKey) {
    return false;
  }

  let fiber: ReactFiberLike | null | undefined = Reflect.get(element, fiberKey);
  while (fiber) {
    if (typeof fiber.type === 'string' && fiber.memoizedProps?.['data-plugin-sandbox'] === pluginId) {
      return true;
    }
    fiber = fiber.return;
  }
  return false;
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
