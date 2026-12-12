import DOMPurify from 'dompurify';
import { createElement, type ReactNode } from 'react';

/**
 * Marks the React subtree that belongs to a sandboxed plugin.
 *
 * Host React commits plugin elements with the page's native DOM APIs, so raw HTML props
 * (dangerouslySetInnerHTML, srcDoc) never pass through the sandbox distortions. The guard
 * below finds the fiber React attaches to each DOM node it creates and sanitizes the markup
 * when the node is rendered anywhere below this boundary, no matter how the element was built.
 */
export function SandboxHtmlBoundary({ children }: { children?: ReactNode }) {
  return children;
}

const REACT_FIBER_KEY_PREFIX = '__reactFiber$';

type FiberLike = { type?: unknown; return?: FiberLike | null };

function getFiber(node: Node): FiberLike | undefined {
  for (const key of Object.keys(node)) {
    if (key.startsWith(REACT_FIBER_KEY_PREFIX)) {
      return Reflect.get(node, key);
    }
  }
  return undefined;
}

export function isInSandboxedReactTree(node: Node): boolean {
  let fiber = getFiber(node);
  while (fiber) {
    if (fiber.type === SandboxHtmlBoundary) {
      return true;
    }
    fiber = fiber.return ?? undefined;
  }
  return false;
}

function sanitizeMarkup(value: unknown): string {
  // String() clones the value; DOMPurify's anti-tamper check rejects strings that were touched before
  return DOMPurify.sanitize(String(value));
}

let installed = false;

/**
 * Must run before the sandbox distortion map reads the Element.prototype descriptors, so
 * the distortions wrap the guarded setters instead of the originals.
 */
export function installSandboxReactHtmlGuard() {
  if (installed) {
    return;
  }
  installed = true;

  const innerHTML = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML');
  const originalInnerHTMLSet = innerHTML?.set;
  if (innerHTML && originalInnerHTMLSet) {
    Object.defineProperty(Element.prototype, 'innerHTML', {
      ...innerHTML,
      set(this: Element, value: unknown) {
        if (value != null && isInSandboxedReactTree(this)) {
          return originalInnerHTMLSet.call(this, sanitizeMarkup(value));
        }
        return originalInnerHTMLSet.call(this, value);
      },
    });
  }

  const originalSetAttribute = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function setAttribute(this: Element, name: string, value: string) {
    if (String(name).toLowerCase() === 'srcdoc' && isInSandboxedReactTree(this)) {
      return originalSetAttribute.call(this, name, sanitizeMarkup(value));
    }
    return originalSetAttribute.call(this, name, value);
  };
}

type RootLike = { render: (children: ReactNode) => void };
type ReactDomClientLike = {
  createRoot: (...args: unknown[]) => RootLike;
  hydrateRoot: (container: unknown, initialChildren: ReactNode, ...rest: unknown[]) => RootLike;
};

function guardRoot(root: RootLike): RootLike {
  const render = root.render.bind(root);
  root.render = (children: ReactNode) => render(createElement(SandboxHtmlBoundary, null, children));
  return root;
}

/**
 * Plugins receive the host react-dom/client, so roots they create must be marked as sandboxed too.
 */
function isReactDomClient(module: unknown): module is ReactDomClientLike {
  return (
    typeof module === 'object' &&
    module !== null &&
    typeof Reflect.get(module, 'createRoot') === 'function' &&
    typeof Reflect.get(module, 'hydrateRoot') === 'function'
  );
}

export function guardSandboxReactDomClient(dep: string, module: unknown): unknown {
  if (dep !== 'react-dom/client' || !isReactDomClient(module)) {
    return module;
  }
  const client = module;
  return {
    ...client,
    createRoot: (...args: unknown[]) => guardRoot(client.createRoot(...args)),
    hydrateRoot: (container: unknown, initialChildren: ReactNode, ...rest: unknown[]) =>
      guardRoot(client.hydrateRoot(container, createElement(SandboxHtmlBoundary, null, initialChildren), ...rest)),
  };
}
