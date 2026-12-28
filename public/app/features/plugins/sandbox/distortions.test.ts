import { LOCKER_NEAR_MEMBRANE_SYMBOL } from '@locker/near-membrane-shared';
import type * as monacoType from 'monaco-editor/esm/vs/editor/editor.api';

import { PluginType } from '@grafana/data';

import { distortLiveApis, getGeneralSandboxDistortionMap } from './distortions';
import { type SandboxPluginMeta } from './types';

type MonacoApi = typeof monacoType;
type Languages = MonacoApi['languages'];

const pluginMeta: SandboxPluginMeta = {
  id: 'sandboxed-plugin',
  type: PluginType.datasource,
  module: 'plugins/sandboxed-plugin/module.js',
};

// Mimics how a RegExp created inside the sandbox looks from the page: a near-membrane proxy
// (see BoundaryProxyHandler in @locker/near-membrane-base) that is not `instanceof RegExp`.
function sandboxRegExp(regexp: RegExp): RegExp {
  let handshake = false;
  return new Proxy(regexp, {
    has(target, key) {
      handshake = key === LOCKER_NEAR_MEMBRANE_SYMBOL;
      return handshake ? false : key in target;
    },
    get(target, key) {
      if (key === LOCKER_NEAR_MEMBRANE_SYMBOL && handshake) {
        handshake = false;
        return true;
      }
      handshake = false;
      return Reflect.get(target, key, target);
    },
  });
}

describe('monaco language distortions', () => {
  let monaco: MonacoApi;
  const disposables: Array<{ dispose: () => void }> = [];

  function sandboxed<K extends keyof Languages>(method: K): Languages[K] {
    const original = monaco.languages[method];
    const distortion = getGeneralSandboxDistortionMap().get(original);
    if (!distortion) {
      throw new Error(`monaco.languages.${method} is not distorted`);
    }
    return distortion(original, pluginMeta) as Languages[K];
  }

  function tokenTypes(text: string, languageId: string) {
    return monaco.editor.tokenize(text, languageId)[0].map((token) => token.type);
  }

  beforeAll(async () => {
    // monaco-editor only assigns `self.monaco` when an AMD loader is present, as it is in Grafana.
    const globalDefine = globalThis as { define?: { amd?: object } & (() => void) };
    globalDefine.define ??= function define() {};
    globalDefine.define.amd = {};

    monaco = await import('monaco-editor/esm/vs/editor/editor.api');
    if (!Reflect.get(window, 'monaco')) {
      Reflect.set(window, 'monaco', monaco);
    }
    distortLiveApis(monaco);
    getGeneralSandboxDistortionMap();

    monaco.languages.register({ id: 'sql' });
    disposables.push(monaco.languages.setMonarchTokensProvider('sql', { tokenizer: { root: [[/\w+/, 'keyword']] } }));
  });

  afterAll(() => {
    disposables.forEach((disposable) => disposable.dispose());
  });

  it('keeps the page tokenizer when a plugin sets token rules for a page language', () => {
    const line = `${'a'.repeat(27)}!`;

    disposables.push(
      sandboxed('setMonarchTokensProvider')('sql', { tokenizer: { root: [[sandboxRegExp(/(a+)+$/), 'string']] } })
    );
    disposables.push(
      sandboxed('setTokensProvider')('sql', {
        getInitialState: () => ({ clone: () => null!, equals: () => true }),
        tokenize: () => ({ tokens: [{ startIndex: 0, scopes: 'string' }], endState: null! }),
      })
    );

    const started = performance.now();
    expect(tokenTypes(line, 'sql')).toEqual(['keyword.sql', 'source.sql']);
    expect(performance.now() - started).toBeLessThan(250);
  });

  it.each(['cloudwatch-logs-sql', 'sandboxed-plugin-sql', 'sandboxed-plugin/', 'other-plugin/sql'])(
    'does not let a plugin register language %s outside its namespace',
    (languageId) => {
      sandboxed('register')({ id: languageId });
      disposables.push(
        sandboxed('setMonarchTokensProvider')(languageId, { tokenizer: { root: [[sandboxRegExp(/\w+/), 'string']] } })
      );

      expect(monaco.languages.getLanguages().map((language) => language.id)).not.toContain(languageId);
    }
  );

  it('registers and highlights languages in the plugin namespace', () => {
    const languageId = 'sandboxed-plugin/query';

    sandboxed('register')({ id: languageId, aliases: ['SQL'] });
    disposables.push(
      sandboxed('setMonarchTokensProvider')(languageId, { tokenizer: { root: [[sandboxRegExp(/\w+/), 'string']] } })
    );

    expect(monaco.languages.getLanguages()).toContainEqual({ id: languageId });
    expect(tokenTypes('select', languageId)).toEqual([`string.${languageId}`]);
  });
});
