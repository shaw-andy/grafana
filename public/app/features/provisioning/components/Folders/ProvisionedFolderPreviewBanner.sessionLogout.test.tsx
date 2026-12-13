import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { TestProvider } from 'test/helpers/TestProvider';
import { anchorsRequestingSessionLogout, sameOriginLogout } from 'test/helpers/sessionLogoutHref';

import { config, locationService } from '@grafana/runtime';

import { ProvisionedFolderPreviewBanner } from './ProvisionedFolderPreviewBanner';

function setup() {
  return render(
    <TestProvider>
      <ProvisionedFolderPreviewBanner queryParams={{}} />
    </TestProvider>
  );
}

function openDashboards(params: Record<string, string>) {
  const search = new URLSearchParams(params);
  locationService.push(`/dashboards?${search.toString()}`);
}

describe('Provisioned folder preview banner does not request session logout', () => {
  const originalProvisioning = config.provisioningEnabled;

  beforeEach(() => {
    config.provisioningEnabled = true;
    jest.spyOn(console, 'error').mockImplementation(() => {});
    jest.spyOn(window, 'open').mockImplementation(() => null);
  });

  afterEach(() => {
    config.provisioningEnabled = originalProvisioning;
    locationService.push('/dashboards');
    jest.restoreAllMocks();
  });

  it.each([
    ['pull_request_url', 'pull_request_url'],
    ['new_pull_request_url', 'new_pull_request_url'],
    ['repo_url', 'repo_url'],
  ])('keeps banner links off logout when %s is a same-origin logout address', async (_label, param) => {
    openDashboards({ [param]: sameOriginLogout() });
    const { container } = setup();
    const user = userEvent.setup();

    const banner = screen.queryByRole('status');
    if (banner) {
      for (const link of banner.querySelectorAll('a')) {
        await user.click(link);
      }
    }

    expect(anchorsRequestingSessionLogout(container)).toEqual([]);
  });

  it('keeps banner links off logout when pull_request_url is a root-relative logout path', async () => {
    openDashboards({ pull_request_url: '/logout' });
    const { container } = setup();

    expect(anchorsRequestingSessionLogout(container)).toEqual([]);
  });
});
