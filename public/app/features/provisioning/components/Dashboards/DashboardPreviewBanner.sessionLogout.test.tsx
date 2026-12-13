import { render } from '@testing-library/react';
import { TestProvider } from 'test/helpers/TestProvider';
import { anchorsRequestingSessionLogout, sameOriginLogout } from 'test/helpers/sessionLogoutHref';

import { config, locationService } from '@grafana/runtime';
import { useGetRepositoryFilesWithPathQuery } from 'app/api/clients/provisioning/v0alpha1';
import { type DashboardScene } from 'app/features/dashboard-scene/scene/DashboardScene';
import { DashboardRoutes } from 'app/types/dashboard';

import { RepoViewStatus, useGetResourceRepositoryView } from '../../hooks/useGetResourceRepositoryView';

import { DashboardPreviewBanner } from './DashboardPreviewBanner';

jest.mock('app/api/clients/provisioning/v0alpha1', () => ({
  useGetRepositoryFilesWithPathQuery: jest.fn(),
}));

jest.mock('../../hooks/useGetResourceRepositoryView', () => {
  const actual = jest.requireActual('../../hooks/useGetResourceRepositoryView');
  return {
    ...actual,
    useGetResourceRepositoryView: jest.fn(),
  };
});

const mockFiles = jest.mocked(useGetRepositoryFilesWithPathQuery);
const mockRepositoryView = jest.mocked(useGetResourceRepositoryView);

const dashboard = {
  state: { isEditing: false, meta: { k8s: { annotations: {} } } },
} as unknown as DashboardScene;

describe('Dashboard preview banner does not request session logout', () => {
  const originalProvisioning = config.provisioningEnabled;

  beforeEach(() => {
    config.provisioningEnabled = true;
    jest.spyOn(console, 'error').mockImplementation(() => {});
    mockFiles.mockReturnValue({
      data: {
        ref: 'feature-branch',
        urls: {
          repositoryURL: 'https://github.com/org/repo',
          newPullRequestURL: 'https://github.com/org/repo/compare/main...feature-branch',
          compareURL: 'https://github.com/org/repo/compare/main...feature-branch',
        },
      },
      isLoading: false,
      isError: false,
      error: undefined,
      refetch: jest.fn(),
    } as unknown as ReturnType<typeof useGetRepositoryFilesWithPathQuery>);
    mockRepositoryView.mockReturnValue({
      repository: {
        branch: 'main',
        url: 'https://github.com/org/repo',
        name: 'my-repo',
        target: 'folder',
        title: 'Test Repo',
        type: 'github',
        workflows: ['branch'],
      },
      repoType: 'github',
      status: RepoViewStatus.Ready,
      isLoading: false,
      isInstanceManaged: false,
      isReadOnlyRepo: false,
      isMissingRepo: false,
    } as unknown as ReturnType<typeof useGetResourceRepositoryView>);
  });

  afterEach(() => {
    config.provisioningEnabled = originalProvisioning;
    locationService.push('/');
    jest.restoreAllMocks();
  });

  it('does not use a same-origin logout pull_request_url in place of the repository compare link', async () => {
    const search = new URLSearchParams({ pull_request_url: sameOriginLogout() });
    locationService.push(`/dashboard/provisioning/my-repo/preview/dashboards/foo.json?${search.toString()}`);

    const { container } = render(
      <TestProvider>
        <DashboardPreviewBanner
          queryParams={{}}
          route={DashboardRoutes.Provisioning}
          slug="my-repo"
          path="dashboards/foo.json"
          dashboard={dashboard}
        />
      </TestProvider>
    );

    expect(anchorsRequestingSessionLogout(container)).toEqual([]);
  });

  it('does not use a root-relative logout pull_request_url as the banner link', async () => {
    const search = new URLSearchParams({ pull_request_url: '/logout' });
    locationService.push(`/dashboard/provisioning/my-repo/preview/dashboards/foo.json?${search.toString()}`);

    const { container } = render(
      <TestProvider>
        <DashboardPreviewBanner
          queryParams={{}}
          route={DashboardRoutes.Provisioning}
          slug="my-repo"
          path="dashboards/foo.json"
          dashboard={dashboard}
        />
      </TestProvider>
    );

    expect(anchorsRequestingSessionLogout(container)).toEqual([]);
  });
});
