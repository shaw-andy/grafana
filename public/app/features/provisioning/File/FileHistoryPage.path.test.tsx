import { Route, Routes } from 'react-router-dom-v5-compat';
import { render, screen, waitFor } from 'test/test-utils';

import { setBackendSrv } from '@grafana/runtime';
import { BackendSrv } from 'app/core/services/backend_srv';

import FileHistoryPage from './FileHistoryPage';

const API_PREFIX = '/apis/provisioning.grafana.app/';
// Enough parent-directory segments to climb the history page and the API prefix.
const TRAVERSAL = `${'../'.repeat(40)}logout`;

const preloadedState = {
  navIndex: {
    provisioning: { id: 'provisioning', text: 'Provisioning', url: '/admin/provisioning' },
  },
};

/**
 * The history page is opened at this address. Fetch resolves a relative URL
 * against the document URL, which in the browser is this page. The test router
 * does not update the document URL, so resolution uses this href explicitly.
 */
function historyPage(repoType: string) {
  const routePath = `/admin/provisioning/team-repo/history/${encodeURIComponent(TRAVERSAL)}`;
  const entry = `${routePath}?repo_type=${repoType}`;
  return { entry, pageHref: `http://localhost${entry}` };
}

function responseFor(url: string): string {
  if (url.includes('/history/')) {
    return JSON.stringify({
      items: [
        {
          ref: 'abc123',
          message: 'sync dashboards',
          createdAt: 1_700_000_000,
          authors: [{ name: 'Ada', username: 'ada' }],
        },
      ],
    });
  }
  return JSON.stringify({ spec: { title: 'Team repo' } });
}

describe('Git Sync file history', () => {
  let fetchMock: jest.Mock;

  beforeEach(() => {
    setBackendSrv(new BackendSrv());
    fetchMock = jest.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      return new Response(responseFor(url), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    });
    window.fetch = fetchMock as typeof window.fetch;
  });

  afterEach(() => {
    fetchMock.mockReset();
  });

  it('keeps the history request inside the provisioning API when the file path is parent-directory segments', async () => {
    const { entry, pageHref } = historyPage('github');

    render(
      <Routes>
        <Route path="/admin/provisioning/:name/history/*" element={<FileHistoryPage />} />
      </Routes>,
      { historyOptions: { initialEntries: [entry] }, preloadedState }
    );

    await waitFor(() => {
      expect(screen.getByRole('heading', { name: /logout/ })).toBeInTheDocument();
      expect(fetchMock).toHaveBeenCalled();
    });

    const requests = fetchMock.mock.calls.map(([input, init]) => {
      const raw = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      return {
        raw,
        url: new URL(raw, pageHref),
        credentials: (init?.credentials ?? 'same-origin') as RequestCredentials,
      };
    });

    const sendsSession = (credentials: RequestCredentials) =>
      credentials === 'same-origin' || credentials === 'include';
    const isLogout = (pathname: string) => pathname === '/logout' || pathname.startsWith('/logout/');

    const logoutRequests = requests.filter(
      (request) => sendsSession(request.credentials) && isLogout(request.url.pathname)
    );
    expect(logoutRequests.map((request) => request.url.pathname)).toEqual([]);

    const historyRequests = requests.filter((request) => request.raw.includes('/history/'));
    for (const request of historyRequests) {
      expect(request.url.pathname.startsWith(API_PREFIX)).toBe(true);
    }

    const commitLink = await screen.findByRole('link', { name: 'sync dashboards' }).catch(() => null);
    if (commitLink) {
      const href = commitLink.getAttribute('href');
      expect(href).toBeTruthy();
      const resolved = new URL(href ?? '', pageHref);
      expect(isLogout(resolved.pathname)).toBe(false);
      expect(resolved.pathname.startsWith('/admin/provisioning/team-repo/file/')).toBe(true);
    }
  });
});
