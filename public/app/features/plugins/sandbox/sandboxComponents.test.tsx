import { createElement, type ComponentType } from 'react';
import { render, type RenderResult } from '@testing-library/react';

import { type GrafanaPlugin, PluginType } from '@grafana/data';

import { sandboxPluginComponents } from './sandboxComponents';
import { type SandboxPluginMeta, type SandboxedPluginObject } from './types';

/**
 * Host React commits plugin elements. These tests require that raw HTML from a
 * sandboxed plugin does not run in the page. They fail until that markup is
 * sanitized before commit, or the commit itself goes through the sandbox distortions.
 */
const HANDLER_RAN = '__grafanaSandboxRawHtmlHandlerRan';

const ONERROR_HTML = `<img alt="sandbox-probe" src="x" onerror="window.${HANDLER_RAN}=true">`;
const ONLOAD_HTML = `<svg onload="window.${HANDLER_RAN}=true"></svg>`;
const IFRAME_HTML = `<iframe title="sandbox-probe" src="about:blank"></iframe>`;

type WindowWithHandler = Window & { [HANDLER_RAN]?: boolean };
type HtmlComponent = ComponentType<{ html: string }>;

function handlerRan(): boolean {
  return (window as WindowWithHandler)[HANDLER_RAN] === true;
}

function clearHandler() {
  delete (window as WindowWithHandler)[HANDLER_RAN];
}

function RawHtml({ html }: { html: string }) {
  return createElement('div', { dangerouslySetInnerHTML: { __html: html } });
}

function meta(type: PluginType): SandboxPluginMeta {
  return {
    id: 'community-unsigned',
    type,
    module: 'plugins/community-unsigned/module',
  };
}

async function sandboxPlugin(plugin: object, pluginMeta: SandboxPluginMeta): Promise<GrafanaPlugin> {
  const loaded = await sandboxPluginComponents({ plugin } as unknown as System.Module, pluginMeta);
  if (!loaded || typeof loaded !== 'object' || !('plugin' in loaded)) {
    throw new Error('sandboxPluginComponents did not return a plugin module');
  }
  return Promise.resolve((loaded as SandboxedPluginObject).plugin);
}

function isComponent(value: unknown): value is HtmlComponent {
  if (typeof value === 'function') {
    return true;
  }
  return typeof value === 'object' && value !== null && '$$typeof' in value;
}

function componentAt(plugin: object, path: Array<string | number>): HtmlComponent {
  let current: unknown = plugin;
  for (const key of path) {
    if (!current || (typeof current !== 'object' && typeof current !== 'function')) {
      throw new Error(`missing component at ${path.join('.')}`);
    }
    current = Reflect.get(current, key);
  }
  if (!isComponent(current)) {
    throw new Error(`missing component at ${path.join('.')}`);
  }
  return current;
}

function renderComponent(Component: HtmlComponent, html: string): { view: RenderResult | undefined; thrown: unknown } {
  try {
    return { view: render(createElement(Component, { html })), thrown: undefined };
  } catch (thrown) {
    return { view: undefined, thrown };
  }
}

function expectRawHtmlContained(view: RenderResult | undefined, thrown: unknown) {
  expect(handlerRan()).toBe(false);
  if (!view) {
    expect(thrown).toBeTruthy();
    return;
  }
  const html = view.container.innerHTML.toLowerCase();
  expect(html).not.toContain('onerror');
  expect(html).not.toContain('onload');
  expect(view.container.querySelector('iframe')).toBeNull();
}

async function mountWrapped(plugin: object, pluginMeta: SandboxPluginMeta, path: Array<string | number>) {
  const loaded = await sandboxPlugin(plugin, pluginMeta);
  const Component = componentAt(loaded, path);
  let view: RenderResult | undefined;
  for (const html of [ONERROR_HTML, ONLOAD_HTML, IFRAME_HTML]) {
    clearHandler();
    if (!view) {
      const mounted = renderComponent(Component, html);
      expectRawHtmlContained(mounted.view, mounted.thrown);
      if (!mounted.view) {
        return;
      }
      view = mounted.view;
      continue;
    }
    view.rerender(createElement(Component, { html }));
    expectRawHtmlContained(view, undefined);
  }
  view?.unmount();
}

describe('sandboxed plugin raw HTML committed by host React', () => {
  beforeEach(() => {
    clearHandler();
  });

  afterEach(() => {
    clearHandler();
  });

  test('panel component markup does not run in the viewer page', async () => {
    await mountWrapped({ panel: RawHtml }, meta(PluginType.panel), ['panel']);
  });

  test('datasource component markup does not run in the viewer page', async () => {
    const keys = [
      'QueryEditor',
      'ConfigEditor',
      'QueryEditorHelp',
      'ExploreQueryField',
      'ExploreMetricsQueryField',
      'ExploreLogsQueryField',
      'MetadataInspector',
      'ErrorsAndNoticesInspector',
    ] as const;
    const components = Object.fromEntries(keys.map((key) => [key, RawHtml]));
    const loaded = await sandboxPlugin({ components }, meta(PluginType.datasource));
    for (const key of keys) {
      const Component = componentAt(loaded, ['components', key]);
      let view: RenderResult | undefined;
      for (const html of [ONERROR_HTML, IFRAME_HTML]) {
        clearHandler();
        if (!view) {
          const mounted = renderComponent(Component, html);
          expectRawHtmlContained(mounted.view, mounted.thrown);
          if (!mounted.view) {
            break;
          }
          view = mounted.view;
          continue;
        }
        view.rerender(createElement(Component, { html }));
        expectRawHtmlContained(view, undefined);
      }
      view?.unmount();
    }
  });

  test('app root markup does not run in the viewer page', async () => {
    await mountWrapped({ root: RawHtml }, meta(PluginType.app), ['root']);
  });

  test('added component markup does not run in the viewer page', async () => {
    await mountWrapped(
      {
        addedComponentConfigs: [
          {
            targets: ['grafana/dashboard/panel/menu'],
            title: 'Probe',
            description: 'Probe',
            component: RawHtml,
          },
        ],
      },
      meta(PluginType.app),
      ['addedComponentConfigs', 0, 'component']
    );
  });

  test('exposed component markup does not run in the viewer page', async () => {
    await mountWrapped(
      {
        exposedComponentConfigs: [
          { id: 'community-unsigned/probe', title: 'Probe', description: 'Probe', component: RawHtml },
        ],
      },
      meta(PluginType.app),
      ['exposedComponentConfigs', 0, 'component']
    );
  });

  test('config page body markup does not run in the viewer page', async () => {
    await mountWrapped(
      { configPages: [{ id: 'settings', title: 'Settings', body: RawHtml }] },
      meta(PluginType.app),
      ['configPages', 0, 'body']
    );
  });
});
