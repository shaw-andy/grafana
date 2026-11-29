import { type ProxyTarget } from '@locker/near-membrane-shared';

import { PluginType } from '@grafana/data';

import { distortLiveApis, getGeneralSandboxDistortionMap } from './distortions';
import {
  getSafeSandboxDomElement,
  isDomElement,
  markDomElementStyleAsALiveTarget,
  patchObjectAsLiveTarget,
} from './documentSandbox';
import { type SandboxEnvironment, type SandboxPluginMeta } from './types';

/**
 * Markup the sandbox HTML gate does not treat as dangerous: it does not contain
 * onerror, onload, onsuccess, or onbeforeunload, and it is not an iframe.
 * details/ontoggle and svg animate/onbegin run in the host page on insertion.
 */
const HOST_HANDLER_PAYLOADS: Array<{ name: string; html: string }> = [
  {
    name: 'details ontoggle',
    html: '<details open ontoggle="window.__sandboxHostHandler=\'details-ontoggle\'"></details>',
  },
  {
    name: 'input onfocus',
    html: '<input autofocus onfocus="window.__sandboxHostHandler=\'input-onfocus\'">',
  },
  {
    name: 'svg animate onbegin',
    html: '<svg><animate onbegin="window.__sandboxHostHandler=\'svg-onbegin\'" attributeName="x" dur="1s"></animate></svg>',
  },
  {
    name: 'content-visibility autostate handler',
    html: '<div style="content-visibility:auto" oncontentvisibilityautostatechange="window.__sandboxHostHandler=\'content-visibility\'"></div>',
  },
  {
    name: 'animation start handler',
    html: '<div style="animation-name:sandboxx" onanimationstart="window.__sandboxHostHandler=\'animation-start\'"></div>',
  },
];

const SCRIPT_BEARING_PAYLOADS: Array<{ name: string; html: string }> = [
  {
    name: 'script element',
    html: '<script>window.__sandboxHostHandler=\'script-element\'</script>',
  },
  {
    name: 'object element',
    html: '<object data="javascript:window.__sandboxHostHandler=\'object-element\'"></object>',
  },
  {
    name: 'embed element',
    html: '<embed src="javascript:window.__sandboxHostHandler=\'embed-element\'">',
  },
];

const pluginMeta: SandboxPluginMeta = {
  id: 'community-panel',
  type: PluginType.panel,
  module: 'plugins/community-panel/module',
  moduleHash: '',
};

/**
 * Same distortion callback the plugin sandbox installs in
 * sandboxPluginLoader. A missing map entry falls through to the native
 * function, which is what the loader does.
 */
function sandboxDistort(originalValue: ProxyTarget, sandboxEnvironment?: SandboxEnvironment): ProxyTarget {
  if (isDomElement(originalValue)) {
    const element = getSafeSandboxDomElement(originalValue, pluginMeta.id);
    markDomElementStyleAsALiveTarget(element);
    return element;
  }
  patchObjectAsLiveTarget(originalValue);

  const staticDistortion = getGeneralSandboxDistortionMap().get(originalValue);
  if (staticDistortion) {
    return staticDistortion(originalValue, pluginMeta, sandboxEnvironment) as ProxyTarget;
  }

  const liveDistortion = distortLiveApis(originalValue);
  if (liveDistortion) {
    return liveDistortion;
  }
  return originalValue;
}

function nativeMethod(proto: object, name: string): (...args: unknown[]) => unknown {
  const descriptor = Object.getOwnPropertyDescriptor(proto, name);
  const method = descriptor?.value ?? descriptor?.set;
  if (typeof method !== 'function') {
    throw new Error(`missing native ${name}`);
  }
  return method;
}

function invokeSandboxed(proto: object, name: string, thisArg: unknown, args: unknown[]): unknown {
  const native = nativeMethod(proto, name);
  const distorted = sandboxDistort(native as ProxyTarget);
  if (typeof distorted !== 'function') {
    throw new Error(`sandbox distortion for ${name} was not callable`);
  }
  return distorted.apply(thisArg, args);
}

function clearPage() {
  document.body.innerHTML = '';
  delete (window as unknown as { __sandboxHostHandler?: string }).__sandboxHostHandler;
}

function expectHostPageClean(payloadName: string) {
  const host = window as unknown as { __sandboxHostHandler?: string };
  const leaked = document.body.querySelector(
    '[ontoggle],[onfocus],[onbegin],[oncontentvisibilityautostatechange],[onanimationstart],script,object,embed'
  );
  expect({
    payload: payloadName,
    handler: host.__sandboxHostHandler ?? null,
    leaked: leaked ? `${leaked.tagName.toLowerCase()} ${leaked.getAttributeNames().join(' ')}` : null,
  }).toEqual({
    payload: payloadName,
    handler: null,
    leaked: null,
  });
}

function assignThroughInnerHTML(html: string) {
  const element = invokeSandboxed(Document.prototype, 'createElement', document, ['div']) as HTMLElement;
  invokeSandboxed(Element.prototype, 'innerHTML', element, [html]);
  invokeSandboxed(Node.prototype, 'appendChild', document.body, [element]);
}

describe('sandboxed HTML assignment', () => {
  beforeAll(() => {
    // jsdom does not provide Worker. The distortion map reads Worker.prototype while it is
    // being built, which is before any plugin code runs.
    if (typeof globalThis.Worker === 'undefined') {
      class WorkerStub {
        postMessage(_message: unknown) {}
      }
      (globalThis as unknown as { Worker: typeof WorkerStub }).Worker = WorkerStub;
    }
  });

  beforeEach(() => {
    clearPage();
  });

  describe('innerHTML then appendChild', () => {
    const payloads = [...HOST_HANDLER_PAYLOADS, ...SCRIPT_BEARING_PAYLOADS];
    it.each(payloads)('does not install $name in the host page', ({ name, html }) => {
      assignThroughInnerHTML(html);
      expectHostPageClean(name);
    });
  });

  describe('outerHTML', () => {
    it.each(HOST_HANDLER_PAYLOADS)('does not install $name in the host page', ({ name, html }) => {
      const element = document.createElement('div');
      document.body.appendChild(element);
      invokeSandboxed(Element.prototype, 'outerHTML', element, [html]);
      expectHostPageClean(name);
    });
  });

  describe('insertAdjacentHTML', () => {
    it.each(HOST_HANDLER_PAYLOADS)('does not install $name in the host page', ({ name, html }) => {
      const element = document.createElement('div');
      document.body.appendChild(element);
      invokeSandboxed(Element.prototype, 'insertAdjacentHTML', element, ['beforeend', html]);
      expectHostPageClean(name);
    });
  });

  describe('DOMParser.parseFromString', () => {
    it.each(HOST_HANDLER_PAYLOADS)('does not install $name in the host page', ({ name, html }) => {
      const parser = new DOMParser();
      const parsed = invokeSandboxed(DOMParser.prototype, 'parseFromString', parser, [html, 'text/html']) as Document;
      const node = parsed.body.firstElementChild;
      if (node) {
        invokeSandboxed(Node.prototype, 'appendChild', document.body, [node]);
      }
      expectHostPageClean(name);
    });

    it.each(SCRIPT_BEARING_PAYLOADS)('does not install $name in the host page', ({ name, html }) => {
      const parser = new DOMParser();
      const parsed = invokeSandboxed(DOMParser.prototype, 'parseFromString', parser, [html, 'text/html']) as Document;
      const node = parsed.body.firstElementChild ?? parsed.querySelector('script,object,embed');
      if (node) {
        invokeSandboxed(Node.prototype, 'appendChild', document.body, [node]);
      }
      expectHostPageClean(name);
    });
  });
});
