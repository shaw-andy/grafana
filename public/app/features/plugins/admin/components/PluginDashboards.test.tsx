import { render, waitFor } from '@testing-library/react';

import { PluginType, type PluginMeta } from '@grafana/data';
import { getBackendSrv, setBackendSrv } from '@grafana/runtime';

import { GRAFANA_ORIGIN, backendFetchTarget } from '../catalogSessionTarget';

import { PluginDashboards } from './PluginDashboards';

describe('PluginDashboards', () => {
  const get = jest.fn().mockResolvedValue([]);

  beforeEach(() => {
    get.mockClear();
    setBackendSrv({
      ...getBackendSrv(),
      get,
    });
  });

  it('requests dashboards for a parent-directory plugin id without calling logout', async () => {
    const plugin = {
      id: '../../../../logout?',
      name: 'Charts',
      type: PluginType.app,
    } as PluginMeta;

    render(<PluginDashboards plugin={plugin} />);

    await waitFor(() => expect(get).toHaveBeenCalled());
    const url = String(get.mock.calls[0][0]);
    const target = backendFetchTarget(url, `${GRAFANA_ORIGIN}/plugins/myorg-safe-panel/`);
    const path = target.pathname.replace(/\/+$/, '') || '/';

    expect(target.origin).toBe(GRAFANA_ORIGIN);
    expect(path).not.toBe('/logout');
    expect(target.searchParams.has('orgId')).toBe(false);
  });
});
