import { render, screen, waitFor } from '@testing-library/react';
import { Provider } from 'react-redux';

import {
  installRequestCapture,
  LOGOUT_PLUGIN_ID,
  sessionRoutes,
} from 'app/features/plugins/admin/mocks/requestCapture';
import { RequestStatus } from 'app/features/plugins/admin/types';
import { configureStore } from 'app/store/configureStore';

import { getMockDashboard } from '../mocks/dataSourcesMocks';

import { DataSourceDashboards, DataSourceDashboardsView, type ViewProps } from './DataSourceDashboards';

const setup = ({
  dashboards = [],
  isLoading = false,
  onImportDashboard = jest.fn(),
  onRemoveDashboard = jest.fn(),
}: Partial<ViewProps>) => {
  const store = configureStore();

  return render(
    <Provider store={store}>
      <DataSourceDashboardsView
        isLoading={isLoading}
        dashboards={dashboards}
        onImportDashboard={onImportDashboard}
        onRemoveDashboard={onRemoveDashboard}
      />
    </Provider>
  );
};

describe('<DataSourceDashboards>', () => {
  it('should show a loading indicator while loading', () => {
    setup({ isLoading: true });

    expect(screen.queryByText(/loading/i)).toBeVisible();
  });

  it('should not show a loading indicator when loaded', () => {
    setup({ isLoading: false });

    expect(screen.queryByText(/loading/i)).not.toBeInTheDocument();
  });

  it('should show a list of dashboards once loaded', () => {
    setup({
      dashboards: [getMockDashboard({ title: 'My Dashboard 1' }), getMockDashboard({ title: 'My Dashboard 2' })],
    });

    expect(screen.queryByText('My Dashboard 1')).toBeVisible();
    expect(screen.queryByText('My Dashboard 2')).toBeVisible();
  });

  it('does not send the plugin dashboards request to logout when the datasource type contains parent-directory segments', async () => {
    const capture = installRequestCapture();
    const recordedFetch = global.fetch;
    global.fetch = jest.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const rawUrl = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      const pathname = new URL(rawUrl, document.baseURI).pathname;
      if (pathname.startsWith('/api/datasources/uid/')) {
        return new Response(
          JSON.stringify({
            id: 7,
            uid: 'ds-uid',
            name: 'Example',
            type: LOGOUT_PLUGIN_ID,
            access: 'proxy',
            orgId: 1,
            isDefault: false,
            jsonData: {},
            readOnly: false,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
      return recordedFetch(input, init);
    }) as typeof fetch;

    const store = configureStore();
    try {
      render(
        <Provider store={store}>
          <DataSourceDashboards uid="ds-uid" />
        </Provider>
      );
      await waitFor(() => {
        const dashboardsRequest = store.getState().plugins.requests['plugins/loadPluginDashboards'];
        const settled =
          dashboardsRequest?.status === RequestStatus.Fulfilled || dashboardsRequest?.status === RequestStatus.Rejected;
        expect(settled).toBe(true);
      });
      expect(sessionRoutes(capture.captured)).toEqual([]);
    } finally {
      capture.restore();
    }
  });
});
