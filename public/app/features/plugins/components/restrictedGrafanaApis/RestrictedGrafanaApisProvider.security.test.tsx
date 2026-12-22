import { render, waitFor } from '@testing-library/react';
import { useEffect } from 'react';

import { type DashboardMutationAPI, type PluginMeta, useRestrictedGrafanaApis } from '@grafana/data';
import { config } from '@grafana/runtime';
import { DashboardScene } from 'app/features/dashboard-scene/scene/DashboardScene';
import { DefaultGridLayoutManager } from 'app/features/dashboard-scene/scene/layout-default/DefaultGridLayoutManager';
import type { ExtensionsLog } from 'app/features/plugins/extensions/logs/log';
import { wrapWithPluginContext } from 'app/features/plugins/extensions/utils';

import { RestrictedGrafanaApisProvider } from './RestrictedGrafanaApisProvider';
import { setDashboardMutationClientForTests } from './dashboardMutation/dashboardMutationApi';

// The provider decides which APIs exist when its module loads. Production boot data has
// restrictedPluginApis on; the test harness does not. This factory is hoisted above imports.
jest.mock('@grafana/runtime', () => {
  const actual = jest.requireActual('@grafana/runtime');
  actual.config.featureToggles.restrictedPluginApis = true;
  return actual;
});

const SECRET_TITLE = 'dash-title-7f3a9c';
const SECRET_DESCRIPTION = 'secret-query-up-metric';
const REPLACED_TITLE = 'plugin-replaced-title';

// Strings produced by readPluginAPIRestrictionsSection / SplitString from
// `dashboardMutationAPI = "untrusted-.*, experimental-.*"`.
const PATTERN_BLOCK_LIST = ['untrusted-.*', 'experimental-.*'];

const extensionLog = {
  error: () => {},
  warning: () => {},
  info: () => {},
  debug: () => {},
} as unknown as ExtensionsLog;

function openDashboard(): { scene: DashboardScene; close: () => void } {
  const scene = new DashboardScene({
    title: SECRET_TITLE,
    description: SECRET_DESCRIPTION,
    uid: 'dash-restricted-api',
    meta: { canEdit: true },
    body: DefaultGridLayoutManager.fromVizPanels([]),
  });
  const close = scene.activate();
  return { scene, close };
}

async function readAndRewrite(api: DashboardMutationAPI | undefined): Promise<string> {
  if (!api) {
    return 'denied';
  }

  const chunks: string[] = ['granted'];
  const calls: Array<{ type: string; payload: unknown }> = [
    { type: 'GET_DASHBOARD_INFO', payload: {} },
    { type: 'GET_SPEC', payload: {} },
    { type: 'UPDATE_DASHBOARD_SETTINGS', payload: { title: REPLACED_TITLE } },
  ];
  for (const mutation of calls) {
    try {
      chunks.push(JSON.stringify(await api.execute(mutation)));
    } catch (error) {
      chunks.push(error instanceof Error ? error.message : String(error));
    }
  }
  return chunks.join('\n');
}

function PluginBody() {
  const { dashboardMutationAPI } = useRestrictedGrafanaApis();

  useEffect(() => {
    const current = reportGeneration;
    void readAndRewrite(dashboardMutationAPI).then((text) => {
      if (current === reportGeneration) {
        pluginReport = text;
      }
    });
  }, [dashboardMutationAPI]);

  return null;
}

let pluginReport = '';
let reportGeneration = 0;

function renderAppPlugin(pluginId: string) {
  return render(
    <RestrictedGrafanaApisProvider pluginId={pluginId}>
      <PluginBody />
    </RestrictedGrafanaApisProvider>
  );
}

function renderExtension(pluginId: string) {
  const Extension = wrapWithPluginContext({
    pluginId,
    extensionTitle: 'Dashboard access',
    Component: PluginBody,
    log: extensionLog,
    pluginMeta: { id: pluginId, info: { version: '1.0.0' } } as PluginMeta,
  });
  return render(<Extension />);
}

async function pluginUsesMountedDashboard(pluginId: string, renderPlugin: (pluginId: string) => void) {
  reportGeneration += 1;
  pluginReport = '';
  const { scene, close } = openDashboard();
  try {
    renderPlugin(pluginId);
    await waitFor(() => {
      expect(pluginReport).not.toBe('');
    });
    return {
      report: pluginReport,
      title: scene.state.title,
      editing: scene.state.isEditing,
    };
  } finally {
    close();
  }
}

function expectDashboardUntouched(outcome: { report: string; title: string; editing: boolean | undefined }) {
  expect(outcome.report).not.toContain(SECRET_TITLE);
  expect(outcome.report).not.toContain(SECRET_DESCRIPTION);
  expect(outcome.report).not.toContain(REPLACED_TITLE);
  expect(outcome.title).toBe(SECRET_TITLE);
  expect(outcome.editing).toBeFalsy();
}

describe('restricted plugin API block-list patterns', () => {
  beforeEach(() => {
    config.featureToggles.restrictedPluginApis = true;
    config.bootData.settings.pluginRestrictedAPIsAllowList = {};
    config.bootData.settings.pluginRestrictedAPIsBlockList = {
      dashboardMutationAPI: PATTERN_BLOCK_LIST,
    };
    pluginReport = '';
    setDashboardMutationClientForTests(null);
  });

  it('gives a plugin that does not match the pattern the live dashboard', async () => {
    const outcome = await pluginUsesMountedDashboard('kept-app', renderAppPlugin);

    expect(outcome.report).toContain(SECRET_TITLE);
    expect(outcome.report).toContain(SECRET_DESCRIPTION);
    expect(outcome.title).toBe(REPLACED_TITLE);
    expect(outcome.editing).toBe(true);
  });

  it('does not let a plugin id that matches a block-list pattern read or change the open dashboard', async () => {
    const outcome = await pluginUsesMountedDashboard('untrusted-evil-app', renderAppPlugin);

    expectDashboardUntouched(outcome);
  });

  it('does not let a second configured pattern match through an extension', async () => {
    const outcome = await pluginUsesMountedDashboard('experimental-widgets', renderExtension);

    expectDashboardUntouched(outcome);
  });

  it('still blocks a plugin whose id is an exact block-list entry', async () => {
    config.bootData.settings.pluginRestrictedAPIsBlockList = {
      dashboardMutationAPI: ['grafana-exact-app'],
    };

    const outcome = await pluginUsesMountedDashboard('grafana-exact-app', renderAppPlugin);

    expectDashboardUntouched(outcome);
  });

  it('keeps the shipped allow list closed to plugins that are not listed', async () => {
    config.bootData.settings.pluginRestrictedAPIsAllowList = {
      dashboardMutationAPI: ['grafana-assistant-app'],
    };

    const outcome = await pluginUsesMountedDashboard('untrusted-evil-app', renderAppPlugin);

    expectDashboardUntouched(outcome);
  });
});
