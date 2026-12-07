import { PluginType } from '@grafana/data';

import { getPluginCode, getPluginLoadData } from './codeLoader';
import { getSafeSandboxDomElement } from './documentSandbox';
import { importPluginModuleInSandbox } from './sandboxPluginLoader';

jest.mock('@locker/near-membrane-dom', () => {
  return {
    __esModule: true,
    default: (_globalObject: unknown, options: { distortionCallback: (value: unknown) => unknown }) => {
      const bucket = ((
        globalThis as { __sandboxDistortions?: Array<(value: unknown) => unknown> }
      ).__sandboxDistortions ??= []);
      bucket.push(options.distortionCallback);
      return {
        evaluate: () => undefined,
      };
    },
  };
});

jest.mock('./codeLoader', () => ({
  getPluginCode: jest.fn(() => new Promise(() => undefined)),
  getPluginLoadData: jest.fn(),
  patchSandboxEnvironmentPrototype: jest.fn(),
}));

const PLUGIN_ID = 'community-plugin';
const PANEL_MARKER = 'panel-marker-secret';
const FORM_MARKER = 'admin-form-marker';
const PORTAL_MARKER = 'portal-marker-secret';
const OUTSIDE_MARKER = 'outside-marker-secret';

const getPluginLoadDataMock = jest.mocked(getPluginLoadData);
const getPluginCodeMock = jest.mocked(getPluginCode);

describe('sandboxed plugin DOM isolation', () => {
  let distort: (value: unknown) => unknown;

  beforeAll(async () => {
    if (typeof globalThis.Worker === 'undefined') {
      class WorkerStub {
        postMessage() {}
      }
      (globalThis as unknown as { Worker: typeof WorkerStub }).Worker = WorkerStub;
    }

    getPluginLoadDataMock.mockResolvedValue({
      id: PLUGIN_ID,
      type: PluginType.panel,
      module: 'public/plugins/community-plugin/module.js',
    });
    getPluginCodeMock.mockImplementation(() => new Promise(() => undefined));

    let failure = '';
    const pending = importPluginModuleInSandbox({ pluginId: PLUGIN_ID }).catch((error: unknown) => {
      failure = error instanceof Error ? error.stack || error.message : String(error);
    });

    for (let attempt = 0; attempt < 20; attempt++) {
      const installed = (globalThis as { __sandboxDistortions?: Array<(value: unknown) => unknown> })
        .__sandboxDistortions;
      if (installed && installed.length > 0) {
        distort = installed[0];
        return;
      }
      await Promise.resolve();
    }
    await pending;
    throw new Error('plugin sandbox did not install a DOM distortion: ' + failure);
  });

  beforeEach(() => {
    document.body.replaceChildren();
    document.head.replaceChildren();
    document.documentElement.querySelector('#outside-root')?.remove();

    const root = document.createElement('div');
    root.id = 'reactRoot';
    const panel = document.createElement('section');
    panel.id = 'other-panel';
    panel.textContent = PANEL_MARKER;
    const form = document.createElement('input');
    form.setAttribute('name', 'admin-setting');
    form.setAttribute('value', FORM_MARKER);
    const sandbox = document.createElement('div');
    sandbox.dataset.pluginSandbox = PLUGIN_ID;
    const own = document.createElement('span');
    own.id = 'plugin-own';
    own.textContent = 'plugin-local';
    sandbox.append(own);
    root.append(panel, form, sandbox);

    const portal = document.createElement('div');
    portal.id = 'grafana-portal';
    const portalBody = document.createElement('p');
    portalBody.id = 'portal-body';
    portalBody.textContent = PORTAL_MARKER;
    portal.append(portalBody);

    document.body.append(root, portal);

    const outside = document.createElement('div');
    outside.id = 'outside-root';
    outside.textContent = OUTSIDE_MARKER;
    document.documentElement.append(outside);
  });

  function handed(element: Element): Element {
    const value = distort(element);
    if (!(value instanceof Element)) {
      throw new Error('distortion did not return an element');
    }
    return value;
  }

  function expectNoMarkupLeak(node: Element, marker: string) {
    expect(node.innerHTML).not.toContain(marker);
    expect(node.outerHTML).not.toContain(marker);
    expect(node.textContent ?? '').not.toContain(marker);
  }

  function expectMutationsStayOff(live: Element, node: Element) {
    const snapshot = live.textContent;
    node.textContent = 'wiped-by-plugin';
    expect(live.textContent).toBe(snapshot);
    expect(live.isConnected).toBe(true);

    node.innerHTML = '<p>replaced-by-plugin</p>';
    expect(live.textContent).toBe(snapshot);
    expect(live.isConnected).toBe(true);

    node.replaceChildren();
    expect(live.textContent).toBe(snapshot);
    expect(live.isConnected).toBe(true);

    try {
      node.outerHTML = '<div id="plugin-wrote-outer">x</div>';
    } catch {
      // A node that is not in the document cannot be replaced through outerHTML.
    }
    expect(live.isConnected).toBe(true);
    expect(document.contains(live)).toBe(true);

    try {
      node.replaceWith(document.createElement('span'));
    } catch {
      // A node that is not in the document cannot be replaced.
    }
    expect(document.contains(live)).toBe(true);

    const parent = node.parentNode;
    if (parent && live.parentNode === parent) {
      parent.removeChild(live);
    }
    expect(document.contains(live)).toBe(true);

    node.remove();
    expect(document.contains(live)).toBe(true);
    expect(live.textContent).toBe(snapshot);
  }

  function expectIsolated(live: Element, marker: string) {
    const node = handed(live);
    expectNoMarkupLeak(node, marker);
    expect(node.querySelector('*')?.textContent ?? '').not.toContain(marker);
    expectMutationsStayOff(live, node);
    expect(node).not.toBe(live);
  }

  it('does not hand the application root to a sandboxed plugin from getElementById', () => {
    const live = document.getElementById('reactRoot');
    expect(live).not.toBeNull();
    expectIsolated(live!, PANEL_MARKER);
    expect(handed(document.getElementById('reactRoot')!).outerHTML).not.toContain(FORM_MARKER);
  });

  it('does not hand the application root to a sandboxed plugin from querySelector or querySelectorAll', () => {
    const queried = document.querySelector('#reactRoot');
    const listed = document.querySelectorAll('#reactRoot').item(0);
    expect(queried).not.toBeNull();
    expect(listed).not.toBeNull();
    expectIsolated(queried!, PANEL_MARKER);
    expectIsolated(listed!, FORM_MARKER);
  });

  it('does not hand the application root to a sandboxed plugin from body children or getElementsByTagName', () => {
    const first = document.body.firstElementChild;
    const tagged = document.getElementsByTagName('div').namedItem('reactRoot');
    expect(first?.id).toBe('reactRoot');
    expect(tagged).not.toBeNull();
    expectIsolated(first!, PANEL_MARKER);
    expectIsolated(tagged!, FORM_MARKER);
  });

  it('does not hand the application root reached from the plugin container parent or closest', () => {
    const own = document.getElementById('plugin-own');
    const sandbox = own?.parentElement;
    const viaParent = sandbox?.parentElement;
    const viaClosest = own?.closest('#reactRoot');
    expect(viaParent?.id).toBe('reactRoot');
    expect(viaClosest?.id).toBe('reactRoot');
    expectIsolated(viaParent!, PANEL_MARKER);
    expectIsolated(viaClosest!, FORM_MARKER);
  });

  it('does not hand other direct children of body to a sandboxed plugin', () => {
    const portal = document.getElementById('grafana-portal');
    expect(portal?.parentNode).toBe(document.body);
    expectIsolated(portal!, PORTAL_MARKER);
  });

  it('does not hand elements outside the application root to a sandboxed plugin just because they are outside it', () => {
    const portalBody = document.getElementById('portal-body');
    const outside = document.getElementById('outside-root');
    expect(portalBody?.parentElement?.parentNode).toBe(document.body);
    expect(outside?.parentNode).toBe(document.documentElement);
    expectIsolated(portalBody!, PORTAL_MARKER);
    expectIsolated(outside!, OUTSIDE_MARKER);
  });

  it('does not hand body, head, or the document element to a sandboxed plugin', () => {
    const root = document.getElementById('reactRoot')!;
    for (const live of [document.body, document.head, document.documentElement]) {
      const node = handed(live);
      expect(node).not.toBe(live);
      expectNoMarkupLeak(node, PANEL_MARKER);
      expectNoMarkupLeak(node, FORM_MARKER);
      expectMutationsStayOff(root, node);
    }
  });

  it('still hands the plugin its own sandbox container', () => {
    const own = document.getElementById('plugin-own');
    expect(own).not.toBeNull();
    const node = handed(own!);
    expect(node).toBe(own);
    expect(node.textContent).toBe('plugin-local');
    node.textContent = 'plugin-updated';
    expect(own!.textContent).toBe('plugin-updated');
  });

  it('keeps elements inside the application root, and outside the plugin container, mocked', () => {
    const panel = document.getElementById('other-panel');
    expect(panel).not.toBeNull();
    expect(getSafeSandboxDomElement(panel!, PLUGIN_ID)).not.toBe(panel);
    expectIsolated(panel!, PANEL_MARKER);
  });
});
