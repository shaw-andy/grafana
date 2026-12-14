import {
  installGcomSessionRequestProbe,
  sessionBearingPathnames,
  stateChangingPathnames,
  type RecordedRequest,
} from 'test/helpers/gcomSessionRequestProbe';

import { locationService } from '@grafana/runtime';
import { DashboardRoutes } from 'app/types/dashboard';

import { DashboardScenePageStateManager } from './DashboardScenePageStateManager';

function gnetSearch(gnetId: string, extra: string): string {
  return `?gnetId=${encodeURIComponent(gnetId)}&${extra}`;
}

async function loadTemplate(search: string): Promise<RecordedRequest[]> {
  window.history.pushState({}, '', `/dashboard/template${search}`);
  const previousGetLocation = locationService.getLocation;
  locationService.getLocation = () =>
    ({
      pathname: '/dashboard/template',
      search,
      hash: '',
      state: null,
    }) as ReturnType<typeof locationService.getLocation>;

  const recorded = installGcomSessionRequestProbe();
  try {
    const manager = new DashboardScenePageStateManager({});
    await manager.fetchDashboard({ uid: '', route: DashboardRoutes.Template }).catch(() => undefined);
    return recorded;
  } finally {
    locationService.getLocation = previousGetLocation;
  }
}

describe('Dashboard template gnetId query', () => {
  it('requests a numeric gnetId on the gnet dashboard proxy', async () => {
    const recorded = await loadTemplate(gnetSearch('969', 'datasource=ds&pluginId=plugin'));

    expect(sessionBearingPathnames(recorded)).toContain('/api/gnet/dashboards/969');
    expect(stateChangingPathnames(sessionBearingPathnames(recorded))).toEqual([]);
  });

  it('does not send the session cookie to logout when gnetId walks out of the gnet proxy', async () => {
    const recorded = await loadTemplate(`?gnetId=%2e%2e%2f%2e%2e%2f%2e%2e%2flogout&datasource=ds&pluginId=plugin`);

    expect(stateChangingPathnames(sessionBearingPathnames(recorded))).toEqual([]);
  });

  it('does not switch organization when a community template gnetId walks to the org switch page', async () => {
    const search = `?gnetId=${encodeURIComponent('../../../profile/switch-org/2')}&mappings=${encodeURIComponent('[]')}`;
    const recorded = await loadTemplate(search);

    expect(stateChangingPathnames(sessionBearingPathnames(recorded))).toEqual([]);
  });
});
