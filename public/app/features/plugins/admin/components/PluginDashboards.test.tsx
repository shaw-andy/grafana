import { render, screen } from '@testing-library/react';

import { type PluginMeta } from '@grafana/data';

import {
  installRequestCapture,
  LOGOUT_PLUGIN_ID,
  ORG_SWITCH_GET_PLUGIN_ID,
  type RequestCapture,
  sessionRoutes,
} from '../mocks/requestCapture';

import { PluginDashboards } from './PluginDashboards';

describe('PluginDashboards', () => {
  let capture: RequestCapture;

  beforeEach(() => {
    capture = installRequestCapture();
  });

  afterEach(() => {
    capture.restore();
  });

  it('loads dashboards from the plugin dashboards route', async () => {
    render(<PluginDashboards plugin={{ id: 'myorg-app' } as PluginMeta} />);

    expect(await screen.findByText('No dashboards are included with this plugin')).toBeInTheDocument();
    expect(capture.captured).toEqual([
      { method: 'GET', credentials: 'same-origin', pathname: '/api/plugins/myorg-app/dashboards' },
    ]);
  });

  it.each([LOGOUT_PLUGIN_ID, ORG_SWITCH_GET_PLUGIN_ID])(
    'does not send the dashboards request for plugin id %s to a session route',
    async (pluginId) => {
      render(<PluginDashboards plugin={{ id: pluginId } as PluginMeta} />);

      expect(await screen.findByText('No dashboards are included with this plugin')).toBeInTheDocument();
      expect(sessionRoutes(capture.captured)).toEqual([]);
    }
  );
});
