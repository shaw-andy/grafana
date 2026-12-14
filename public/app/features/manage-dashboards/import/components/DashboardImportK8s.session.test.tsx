import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {
  installGcomSessionRequestProbe,
  sessionBearingPathnames,
  stateChangingPathnames,
  type RecordedRequest,
} from 'test/helpers/gcomSessionRequestProbe';
import { render, waitFor } from 'test/test-utils';

import { locationSearchToObject } from '@grafana/runtime';
import { getRouteComponentProps } from 'app/core/navigation/mocks/routeProps';

import { DashboardImportK8s } from './DashboardImportK8s';

function queryValue(search: string): string | undefined {
  const parsed = locationSearchToObject(search).gcomDashboardId;
  return typeof parsed === 'string' ? parsed : undefined;
}

async function openImport(search: string): Promise<RecordedRequest[]> {
  const recorded = installGcomSessionRequestProbe();
  const props = getRouteComponentProps({
    location: {
      hash: '',
      pathname: '/dashboard/import',
      search,
      state: {},
    },
    queryParams: { gcomDashboardId: queryValue(search) },
  });

  render(<DashboardImportK8s {...props} />);
  return recorded;
}

/**
 * Waits until the import page has either issued its gnet request or stayed on
 * the source form. A rejected id must be observable as "no session-changing
 * request", including when the page never calls the backend.
 */
async function settleImport(recorded: RecordedRequest[]) {
  await waitFor(() => {
    const formVisible = screen.queryByPlaceholderText('Grafana.com dashboard URL or ID') !== null;
    expect(formVisible || recorded.length > 0).toBe(true);
  });
}

describe('Dashboard import gcomDashboardId query', () => {
  it('requests a numeric Grafana.com id on the gnet dashboard proxy and does not change the session', async () => {
    const recorded = await openImport('?gcomDashboardId=1860');
    await settleImport(recorded);

    const pathnames = sessionBearingPathnames(recorded);
    expect(pathnames).toContain('/api/gnet/dashboards/1860');
    expect(stateChangingPathnames(pathnames)).toEqual([]);
  });

  it('does not send the session cookie to logout when gcomDashboardId is parent-directory segments', async () => {
    const search = `?gcomDashboardId=${encodeURIComponent('../../../logout')}`;
    const recorded = await openImport(search);
    await settleImport(recorded);

    expect(stateChangingPathnames(sessionBearingPathnames(recorded))).toEqual([]);
  });

  it('does not switch the active organization when gcomDashboardId walks to the org switch page', async () => {
    const search = `?gcomDashboardId=${encodeURIComponent('../../../profile/switch-org/2')}`;
    const recorded = await openImport(search);
    await settleImport(recorded);

    expect(stateChangingPathnames(sessionBearingPathnames(recorded))).toEqual([]);
  });

  it('does not follow a percent-encoded parent-directory id to logout', async () => {
    const recorded = await openImport('?gcomDashboardId=%2e%2e%2f%2e%2e%2f%2e%2e%2flogout');
    await settleImport(recorded);

    expect(stateChangingPathnames(sessionBearingPathnames(recorded))).toEqual([]);
  });

  it('keeps a typed non-numeric Grafana.com value off logout and org switch', async () => {
    const recorded = installGcomSessionRequestProbe();
    const props = getRouteComponentProps({
      queryParams: {},
      location: { hash: '', pathname: '/dashboard/import', search: '', state: {} },
    });
    render(<DashboardImportK8s {...props} />);

    const urlInput = screen.getByPlaceholderText('Grafana.com dashboard URL or ID');
    await userEvent.type(urlInput, '../../../profile/switch-org/2');
    const gcomForm = urlInput.closest('form');
    const loadButton = gcomForm?.querySelector('button[type="submit"]');
    expect(loadButton).not.toBeNull();
    await userEvent.click(loadButton!);

    expect(stateChangingPathnames(sessionBearingPathnames(recorded))).toEqual([]);
  });
});
