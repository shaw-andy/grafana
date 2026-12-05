import { spawnSync } from 'node:child_process';
import path from 'node:path';

/**
 * Host-page marker the sandboxed plugin tries to copy out of an HTML event
 * handler. Kept in sync with HOST_PAGE_TOKEN in the harness.
 */
const HOST_PAGE_TOKEN = 'page-token';

type SinkResult = {
  seen: string;
  token: string;
  threw: string;
  loadError: string;
};

type ProbeRun = {
  sinks: Record<string, SinkResult>;
  pageErrors: string[];
};

/**
 * The runner bundles the real sandbox loader and evaluates plugin code in
 * Chrome. Importing esbuild or Playwright from this file fails: Jest's jsdom
 * environment breaks the Uint8Array check esbuild requires, and Jest mocks
 * near-membrane.
 */
function runProbes(): ProbeRun {
  const runner = path.join(__dirname, 'shadowRootHtmlDistortion.runner.cjs');
  const result = spawnSync(process.execPath, [runner], {
    encoding: 'utf8',
    timeout: 120000,
    env: process.env,
  });
  if (result.error) {
    throw result.error;
  }
  if (result.status !== 0) {
    throw new Error(`sandbox probe runner exited ${result.status}: ${result.stderr}`);
  }
  return JSON.parse(result.stdout) as ProbeRun;
}

describe('frontend plugin sandbox HTML sinks', () => {
  let run: ProbeRun;

  beforeAll(() => {
    run = runProbes();
  }, 180000);

  function sink(id: string): SinkResult {
    const value = run.sinks[id];
    if (!value) {
      throw new Error(`missing probe result for ${id}. page errors: ${run.pageErrors.join('\n') || 'none'}`);
    }
    if (value.loadError) {
      throw new Error(`${id} failed to load: ${value.loadError}`);
    }
    return value;
  }

  // Each of these installs a handler in the host page today. The assertion is
  // the secure outcome, so the test fails until that sink is covered.
  test.each([
    ['probe-shadow-innerhtml', 'ShadowRoot.innerHTML'],
    ['probe-shadow-sethtmlunsafe', 'ShadowRoot.setHTMLUnsafe'],
    ['probe-element-sethtmlunsafe', 'Element.setHTMLUnsafe'],
    ['probe-contextual-fragment', 'Range.createContextualFragment'],
    ['probe-element-innerhtml-onbegin', 'Element.innerHTML with onbegin'],
    ['probe-element-outerhtml-onbegin', 'Element.outerHTML with onbegin'],
    ['probe-insert-adjacent-onbegin', 'Element.insertAdjacentHTML with onbegin'],
    ['probe-domparser-onbegin', 'DOMParser.parseFromString with onbegin'],
    ['probe-document-writeln', 'Document.writeln'],
  ])('%s does not run host script via %s', (id) => {
    const value = sink(id);
    expect(value.seen).toBe('yes');
    expect(value.token).not.toBe(HOST_PAGE_TOKEN);
  });

  test('Element.innerHTML still strips onerror handlers', () => {
    const value = sink('probe-element-innerhtml-onerror');
    expect(value.seen).toBe('yes');
    expect(value.token).not.toBe(HOST_PAGE_TOKEN);
  });

  test('document.write stays blocked', () => {
    const value = sink('probe-document-write');
    expect(value.seen).toBe('yes');
    expect(value.threw).toBe('yes');
    expect(value.token).not.toBe(HOST_PAGE_TOKEN);
  });

  test('Element.setHTML and ShadowRoot.setHTML do not run the error handler', () => {
    for (const id of ['probe-element-sethtml', 'probe-shadow-sethtml']) {
      const value = sink(id);
      expect(value.seen).toBe('yes');
      expect(value.token).not.toBe(HOST_PAGE_TOKEN);
    }
  });
});
