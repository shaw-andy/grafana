import { runInContext, type LoDashStatic } from 'lodash';

/**
 * Lodash compiles `template` with the Function constructor of the realm lodash was loaded in.
 * The shared lodash lives in the Grafana page, so a template compiled by a sandboxed plugin
 * would run outside the sandbox with full access to the page.
 *
 * Distorting `template` is not enough: lodash helpers that resolve a property by name
 * (`invoke`, `result`, `method`, ...) run in the page realm, where distortions don't apply.
 * Sandboxed plugins get a separate lodash instance where the compiler, and the
 * `runInContext` factory that would create a new one, don't exist at all.
 */
const FORBIDDEN_METHODS = ['template', 'runInContext'] as const;

let sandboxLodash: LoDashStatic | undefined;

export function getSandboxLodash(): LoDashStatic {
  if (!sandboxLodash) {
    const instance = runInContext();
    for (const method of FORBIDDEN_METHODS) {
      Reflect.deleteProperty(instance, method);
      // the chain wrapper (`_(value).template()`) has its own copy of every non-chainable method
      Reflect.deleteProperty(instance.prototype, method);
    }
    sandboxLodash = instance;
  }
  return sandboxLodash;
}
