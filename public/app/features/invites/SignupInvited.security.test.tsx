import { type ReactNode, useEffect } from 'react';
import { Route, Routes, useParams } from 'react-router-dom-v5-compat';
import { of } from 'rxjs';
import { render, screen, waitFor } from 'test/test-utils';

import { BackendSrv } from 'app/core/services/backend_srv';

import { SignupInvitedPage } from './SignupInvited';

jest.mock('app/core/services/context_srv', () => ({
  contextSrv: {
    user: { isSignedIn: true, orgId: 1 },
  },
}));

/**
 * Requests the invite page actually hands to fetch. URL resolution below uses the
 * document base from public/views/index.html (`<base href="/">` when appSubUrl is
 * empty), which is what the browser resolves a relative request against.
 */
const issued: Array<{ url: string; credentials: RequestCredentials | undefined }> = [];

const inviteBackend = new BackendSrv({
  fromFetch: (input, init) => {
    issued.push({
      url: typeof input === 'string' ? input : input.url,
      credentials: init?.credentials,
    });
    return of(
      new Response(
        JSON.stringify({
          email: 'invitee@example.com',
          name: 'Invitee',
          username: 'invitee@example.com',
          orgName: 'Example Org',
          invitedBy: 'Owner',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      )
    );
  },
  appEvents: { publish: jest.fn(), emit: jest.fn() } as never,
  contextSrv: { user: { isSignedIn: true, orgId: 1 } } as never,
  logout: jest.fn(),
});

jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  getBackendSrv: () => inviteBackend,
}));

const DOCUMENT_BASE = 'http://grafana.example/';

function resolvedPathname(url: string): string {
  return new URL(url, DOCUMENT_BASE).pathname;
}

function sendsSessionCookie(credentials: RequestCredentials | undefined): boolean {
  return credentials === undefined || credentials === 'same-origin' || credentials === 'include';
}

function sessionChangingRequests() {
  return issued.filter((request) => {
    const pathname = resolvedPathname(request.url);
    const changesSession = pathname === '/logout' || pathname.startsWith('/profile/switch-org/');
    return changesSession && sendsSessionCookie(request.credentials);
  });
}

function InviteRoute({ children }: { children: ReactNode }) {
  const { code } = useParams();
  useEffect(() => {
    renderedCode = code;
  }, [code]);
  return <>{children}</>;
}

let renderedCode: string | undefined;

function renderInvite(pathname: string) {
  issued.length = 0;
  renderedCode = undefined;
  render(
    <Routes>
      <Route
        path="/invite/:code"
        element={
          <InviteRoute>
            <SignupInvitedPage />
          </InviteRoute>
        }
      />
    </Routes>,
    { historyOptions: { initialEntries: [pathname] } }
  );
}

describe('SignupInvitedPage invite code request', () => {
  it('loads a normal invite code from the invite API without leaving that API', async () => {
    renderInvite('/invite/abc-123');

    await waitFor(() => {
      expect(issued).toHaveLength(1);
    });

    expect(renderedCode).toBe('abc-123');
    expect(resolvedPathname(issued[0].url)).toBe('/api/user/invite/abc-123');
    expect(sessionChangingRequests()).toEqual([]);
    expect(await screen.findByRole('heading', { name: /hello invitee\./i })).toBeInTheDocument();
  });

  it.each([
    ['parent-directory segments encoded as %2F', '/invite/..%2F..%2F..%2F..%2Flogout'],
    ['parent-directory segments encoded as %2f', '/invite/..%2f..%2f..%2f..%2flogout'],
    ['double-encoded parent-directory segments', '/invite/..%252F..%252F..%252F..%252Flogout'],
  ])('does not send the session cookie to logout when the invite code contains %s', async (_label, pathname) => {
    renderInvite(pathname);
    await settleInviteLookup();

    expect(renderedCode).toEqual(expect.stringContaining('..'));
    expect(sessionChangingRequests()).toEqual([]);
    for (const request of issued) {
      expect(resolvedPathname(request.url).startsWith('/api/user/invite/')).toBe(true);
    }
  });

  it('does not send the session cookie to the organization switch page when the invite code points there', async () => {
    renderInvite('/invite/..%2F..%2F..%2F..%2Fprofile%2Fswitch-org%2F2');
    await settleInviteLookup();

    expect(renderedCode).toEqual(expect.stringContaining('..'));
    expect(sessionChangingRequests()).toEqual([]);
    for (const request of issued) {
      expect(resolvedPathname(request.url).startsWith('/api/user/invite/')).toBe(true);
    }
  });
});

/**
 * The route param is published in the same commit that starts the invite lookup.
 * Waiting for that param, then one more turn, observes a request that was sent
 * and also a lookup that was rejected before fetch.
 */
async function settleInviteLookup() {
  await waitFor(() => {
    expect(renderedCode).toEqual(expect.any(String));
  });
}
