import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { of } from 'rxjs';
import { TestProvider } from 'test/helpers/TestProvider';
import {
  anchorsRequestingSessionLogout,
  hrefRequestsSessionLogout,
  sameOriginLogout,
} from 'test/helpers/sessionLogoutHref';

import { locationService } from '@grafana/runtime';

import { createFetchResponse } from '../../../test/helpers/createFetchResponse';
import { backendSrv } from '../../core/services/backend_srv';

import { PlaylistPage } from './PlaylistPage';

jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  getBackendSrv: () => backendSrv,
}));

function setup() {
  return render(
    <TestProvider>
      <PlaylistPage />
    </TestProvider>
  );
}

function openPlaylists(params: Record<string, string>) {
  const search = new URLSearchParams(params);
  locationService.push(`/playlists?${search.toString()}`);
}

describe('PlaylistPage pull-request banner does not request session logout', () => {
  beforeEach(() => {
    jest.spyOn(backendSrv, 'fetch').mockImplementation(() => of(createFetchResponse({})));
    jest.spyOn(console, 'error').mockImplementation(() => {});
    jest.spyOn(window, 'open').mockImplementation(() => null);
  });

  afterEach(() => {
    locationService.push('/playlists');
    jest.restoreAllMocks();
  });

  it.each([
    ['an absolute same-origin logout address', () => sameOriginLogout()],
    ['a root-relative logout path', () => '/logout'],
    ['a protocol-relative logout address', () => `//${window.location.host}/logout`],
    ['a parent-relative logout path', () => '../logout'],
    ['a same-origin logout address with a query', () => sameOriginLogout('?continue=1')],
    ['a same-origin logout address with a trailing slash', () => `${sameOriginLogout()}/`],
  ])('keeps banner links off logout when new_pull_request_url is %s', async (_label, buildUrl) => {
    openPlaylists({ new_pull_request_url: buildUrl() });
    const { container } = setup();
    const user = userEvent.setup();

    expect(await screen.findByText('There are no playlists created yet')).toBeInTheDocument();

    const banner = screen.queryByRole('status');
    if (banner) {
      for (const link of banner.querySelectorAll('a')) {
        await user.click(link);
      }
    }

    expect(anchorsRequestingSessionLogout(container)).toEqual([]);
    expect(jest.mocked(window.open).mock.calls.map(([url]) => String(url)).filter(hrefRequestsSessionLogout)).toEqual(
      []
    );
  });

  it('keeps banner links off logout when a pull-request title is appended to a same-origin logout address', async () => {
    openPlaylists({
      new_pull_request_url: sameOriginLogout(),
      pr_title: 'Sync playlists',
      repo_type: 'github',
    });
    const { container } = setup();

    expect(await screen.findByText('There are no playlists created yet')).toBeInTheDocument();
    expect(anchorsRequestingSessionLogout(container)).toEqual([]);
  });

  it('keeps branch links off logout when repo_url is this server and the banner is shown', async () => {
    openPlaylists({
      new_pull_request_url: 'https://github.com/org/repo/pull/1',
      repo_url: sameOriginLogout(),
      repo_type: 'git',
      ref: 'feature-branch',
      repo_branch: 'main',
    });
    const { container } = setup();

    expect(await screen.findByText('There are no playlists created yet')).toBeInTheDocument();
    expect(anchorsRequestingSessionLogout(container)).toEqual([]);
  });
});
