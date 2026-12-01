import { render, screen, waitFor } from '@testing-library/react';

import { PluginType, type PluginMeta } from '@grafana/data';

import { assertCatalogTargetKeepsSession, GRAFANA_ORIGIN } from '../catalogSessionTarget';

import { PluginUsage } from './PluginUsage';

jest.mock('app/features/search/service/searcher', () => ({
  getGrafanaSearcher: () => ({
    search: () => Promise.resolve({ totalRows: 0 }),
  }),
}));

describe('PluginUsage', () => {
  it('keeps an org id in the plugin id out of the create-dashboard query', async () => {
    const plugin = {
      id: 'x&orgId=2',
      name: 'Charts',
      type: PluginType.panel,
    } as PluginMeta;

    render(<PluginUsage plugin={plugin} />);

    const link = await screen.findByRole('link', { name: /create dashboard/i });
    assertCatalogTargetKeepsSession(link.getAttribute('href') ?? '', {
      documentUrl: `${GRAFANA_ORIGIN}/plugins/myorg-safe-panel/`,
    });
  });

  it('still links a normal plugin id at the create-dashboard action', async () => {
    const plugin = {
      id: 'myorg-safe-panel',
      name: 'Charts',
      type: PluginType.panel,
    } as PluginMeta;

    render(<PluginUsage plugin={plugin} />);

    await waitFor(() => {
      expect(screen.getByRole('link', { name: /create dashboard/i })).toHaveAttribute(
        'href',
        'dashboard/new?panelType=myorg-safe-panel&editPanel=1'
      );
    });
  });
});
