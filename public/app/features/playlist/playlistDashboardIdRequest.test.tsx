import { render, waitFor } from '@testing-library/react';
import { type ReactElement } from 'react';
import { TestProvider } from 'test/helpers/TestProvider';

import { locationService, setBackendSrv } from '@grafana/runtime';
import { backendSrv } from 'app/core/services/backend_srv';
import { configureStore } from 'app/store/configureStore';

import { PlaylistEditPage } from './PlaylistEditPage';
import { playlistSrv } from './PlaylistSrv';
import PlaylistStartPage from './PlaylistStartPage';

setBackendSrv(backendSrv);

jest.mock('app/core/components/TagFilter/TagFilter', () => ({
  TagFilter: () => <>mocked-tag-filter</>,
}));

jest.mock('app/features/provisioning/hooks/useResourceRepositorySelection', () => ({
  useResourceRepositorySelection: () => ({ isAvailable: false, repositories: [] }),
}));

jest.mock('app/features/search/service/searcher', () => ({
  getGrafanaSearcher: () => ({
    search: jest.fn().mockResolvedValue({ view: [] }),
    tags: jest.fn().mockResolvedValue([]),
  }),
}));

// Parent-directory segments under /api/dashboards/ids/ that resolve to the session endpoints
// once the document base is the origin root, matching public/views/index.html.
const LOGOUT_ID = '../../../logout';
const SWITCH_ORG_ID = '../../../profile/switch-org/2';

const playlistWithTraversalIds = {
  apiVersion: 'playlist.grafana.app/v1',
  kind: 'Playlist',
  metadata: { name: 'plist' },
  spec: {
    title: 'Traversal playlist',
    interval: '5m',
    items: [
      { type: 'dashboard_by_id', value: LOGOUT_ID },
      { type: 'dashboard_by_id', value: SWITCH_ORG_ID },
    ],
  },
};

interface RecordedRequest {
  pathname: string;
  credentials: RequestCredentials | undefined;
  method: string;
}

function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === 'string') {
    return input;
  }
  if (input instanceof URL) {
    return input.toString();
  }
  return input.url;
}

/**
 * Same resolution the browser applies to a fetch URL: parse it against document.baseURI,
 * which follows the <base> element. index.html sets that base to the application root.
 */
function resolvedPathname(input: RequestInfo | URL): string {
  return new URL(requestUrl(input), document.baseURI).pathname;
}

function sendsCookies(credentials: RequestCredentials | undefined): boolean {
  // Fetch defaults an omitted credentials mode to same-origin, which includes cookies.
  return credentials !== 'omit';
}

function isSessionChangingPath(pathname: string): boolean {
  return pathname === '/logout' || pathname.startsWith('/profile/switch-org/');
}

function installDocumentBase(): () => void {
  const base = document.createElement('base');
  base.href = '/';
  document.head.prepend(base);
  const path = new URL(document.baseURI).pathname;
  if (path !== '/') {
    base.remove();
    throw new Error(`document base path is ${path}, expected /`);
  }
  return () => base.remove();
}

describe('playlist dashboard_by_id loading', () => {
  let recorded: RecordedRequest[];
  let restoreBase: () => void;
  let restoreFetch: () => void;

  beforeEach(() => {
    recorded = [];
    restoreBase = installDocumentBase();
    const originalFetch = global.fetch;
    global.fetch = jest.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const pathname = resolvedPathname(input);
      const method = init?.method ?? 'GET';
      recorded.push({ pathname, credentials: init?.credentials, method });

      const body = pathname.includes('/playlists/') ? playlistWithTraversalIds : [];
      return new Response(JSON.stringify(body), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }) as typeof fetch;
    restoreFetch = () => {
      global.fetch = originalFetch;
    };
  });

  afterEach(() => {
    restoreFetch();
    restoreBase();
    playlistSrv.stop();
  });

  function sessionChangingRequests(): RecordedRequest[] {
    return recorded.filter((call) => sendsCookies(call.credentials) && isSessionChangingPath(call.pathname));
  }

  async function loadPage(path: string, page: ReactElement) {
    locationService.push(path);
    // Keep playlist startup from navigating; the request under test runs in the query first.
    jest.spyOn(playlistSrv, 'start').mockImplementation(() => undefined);
    const store = configureStore();
    render(<TestProvider store={store}>{page}</TestProvider>);

    await waitFor(() => {
      const queries = store.getState().playlistAPIv1?.queries ?? {};
      const playlistGets = Object.values(queries).filter(
        (entry) => entry && typeof entry === 'object' && 'endpointName' in entry && entry.endpointName === 'getPlaylist'
      );
      expect(playlistGets.length).toBeGreaterThan(0);
      expect(playlistGets.every((entry) => entry?.status === 'fulfilled' || entry?.status === 'rejected')).toBe(true);
    });

    expect(recorded.some((call) => call.pathname.includes('/playlists/'))).toBe(true);
    expect(sessionChangingRequests()).toEqual([]);
  }

  it('does not send the signed-in session to logout or organization switch when the edit page loads a playlist', async () => {
    await loadPage('/playlists/edit/plist', <PlaylistEditPage />);
  });

  it('does not send the signed-in session to logout or organization switch when the play page loads a playlist', async () => {
    await loadPage('/playlists/play/plist', <PlaylistStartPage />);
  });
});
