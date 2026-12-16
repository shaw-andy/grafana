import { runInNewContext } from 'node:vm';

import { sharedDependenciesMap } from '../loader/sharedDependencies';

import { sandboxPluginDependencies } from './pluginDependencies';
import { resolvePluginDependencies } from './sandboxPluginLoader';
import { type SandboxPluginMeta } from './types';

const pluginMeta = { id: 'sandboxed-plugin', module: 'public/plugins/sandboxed-plugin/module.js' } as SandboxPluginMeta;

const hostOnlyGlobal = '__grafanaPageOnly';

// Each body compiles a template that calls a function only the host page can see.
const escapeAttempts: Record<string, string> = {
  'direct call': `_.template('<% ${hostOnlyGlobal}() %>')()`,
  'chain wrapper': `_('<% ${hostOnlyGlobal}() %>').template()()`,
  'explicit chain': `_.chain('<% ${hostOnlyGlobal}() %>').template().value()()`,
  'invoke by name': `_.invoke(_, 'template', '<% ${hostOnlyGlobal}() %>')()`,
  'method by name': `_.method('template', '<% ${hostOnlyGlobal}() %>')(_)()`,
  'invokeMap by name': `_.invokeMap([_], 'template', '<% ${hostOnlyGlobal}() %>')[0]()`,
  'fresh instance': `_.runInContext().template('<% ${hostOnlyGlobal}() %>')()`,
};

describe('lodash given to sandboxed plugins', () => {
  let hostCalls = 0;

  beforeAll(() => {
    sandboxPluginDependencies.set('lodash', sharedDependenciesMap.lodash);
    Reflect.set(globalThis, hostOnlyGlobal, () => {
      hostCalls++;
    });
  });

  afterAll(() => {
    Reflect.deleteProperty(globalThis, hostOnlyGlobal);
  });

  beforeEach(() => {
    hostCalls = 0;
  });

  it.each(Object.entries(escapeAttempts))('cannot compile a template that runs in the page (%s)', async (_, body) => {
    const [lodash] = await resolvePluginDependencies(['lodash'], pluginMeta);

    // plugin code runs in another realm, as it does inside the near-membrane sandbox
    try {
      runInNewContext(body, { _: lodash });
    } catch {}

    expect(hostCalls).toBe(0);
  });

  it('keeps the lodash helpers plugins rely on', async () => {
    const [lodash] = await resolvePluginDependencies(['lodash'], pluginMeta);

    const result = runInNewContext(
      `[_.map([1, 2], (n) => n * 2), _.get({ a: { b: 'c' } }, 'a.b'), _([3, 1, 2]).sortBy().value(), _.cloneDeep({ x: [1] })]`,
      { _: lodash }
    );

    expect(JSON.parse(JSON.stringify(result))).toEqual([[2, 4], 'c', [1, 2, 3], { x: [1] }]);
  });
});
