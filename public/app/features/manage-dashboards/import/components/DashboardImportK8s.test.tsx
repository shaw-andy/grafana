import { render, screen, waitFor } from 'test/test-utils';

import { type BackendSrv, getBackendSrv, setBackendSrv } from '@grafana/runtime';
import { getRouteComponentProps } from 'app/core/navigation/mocks/routeProps';

import { DashboardImportK8s } from './DashboardImportK8s';

function renderWithGcomDashboardId(gcomDashboardId: string) {
  const props = getRouteComponentProps({
    queryParams: { gcomDashboardId },
    location: {
      pathname: '/dashboard/import',
      search: `?${new URLSearchParams({ gcomDashboardId }).toString()}`,
      hash: '',
      state: {},
    },
  });
  return render(<DashboardImportK8s {...props} />);
}

describe('DashboardImportK8s gcomDashboardId from the address', () => {
  let originalBackendSrv: BackendSrv;
  let get: jest.Mock;

  beforeEach(() => {
    originalBackendSrv = getBackendSrv();
    get = jest.fn().mockResolvedValue({ json: { title: 'Node exporter', panels: [] }, updatedAt: '', orgName: '' });
    setBackendSrv({ ...originalBackendSrv, get } as BackendSrv);
  });

  afterEach(() => {
    setBackendSrv(originalBackendSrv);
  });

  it('fetches a numeric catalog id from the Grafana.com dashboard proxy', async () => {
    renderWithGcomDashboardId('1860');

    await waitFor(() => expect(get).toHaveBeenCalled());
    expect(get).toHaveBeenCalledWith('/api/gnet/dashboards/1860', undefined, undefined, { validatePath: true });
  });

  it.each(['../../../../logout', '../../../../profile/switch-org/2', '..%2F..%2Flogout', '1860/../../logout'])(
    'sends no request for %j',
    async (gcomDashboardId) => {
      renderWithGcomDashboardId(gcomDashboardId);

      // The rejected id puts the page back on the import source form.
      expect(await screen.findByPlaceholderText('Grafana.com dashboard URL or ID')).toBeInTheDocument();
      expect(get).not.toHaveBeenCalled();
    }
  );
});
