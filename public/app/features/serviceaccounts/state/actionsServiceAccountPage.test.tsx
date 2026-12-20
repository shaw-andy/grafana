import { type ReactElement, useEffect, useRef } from 'react';
import { useDispatch } from 'react-redux';
import { Route, Routes, useParams } from 'react-router-dom-v5-compat';
import { render, waitFor } from 'test/test-utils';

import { setBackendSrv } from '@grafana/runtime';
import { backendSrv } from 'app/core/services/backend_srv';
import { type ServiceAccountDTO } from 'app/types/serviceaccount';

import ServiceAccountPage from '../ServiceAccountPage';

import {
  createServiceAccountToken,
  deleteServiceAccount,
  deleteServiceAccountToken,
  loadServiceAccount,
  loadServiceAccountTokens,
  updateServiceAccount,
} from './actionsServiceAccountPage';

// Default index template: <base href="[[.AppSubUrl]]/" /> when the subpath is empty.
const DOCUMENT_BASE = '/';

// One router segment. Percent-encoded slashes decode to parent-directory segments.
const LOGOUT_PATH = '/org/serviceaccounts/..%2F..%2Flogout';
const SWITCH_ORG_PATH = '/org/serviceaccounts/..%2F..%2Fprofile%2Fswitch-org%2F2';

interface CapturedRequest {
  pathname: string;
  method: string;
  credentials: RequestCredentials;
}

const captured: CapturedRequest[] = [];
let settled = false;
let seenId = '';

function resolveRequest(input: RequestInfo | URL, init?: RequestInit): CapturedRequest {
  const request = input instanceof Request ? input : undefined;
  const raw = request ? request.url : input instanceof URL ? input.toString() : String(input);
  const url = new URL(raw, document.baseURI);
  const method = (init?.method || request?.method || 'GET').toUpperCase();
  const credentials = init?.credentials || request?.credentials || 'same-origin';
  return { pathname: url.pathname, method, credentials };
}

// Logout and organization switch are the handlers the unencoded id retargets onto,
// including the token suffix that remains after the parent segments are resolved.
function sessionOrOrgSwitchRequests(): CapturedRequest[] {
  return captured.filter((call) => {
    if (call.credentials === 'omit') {
      return false;
    }
    return (
      call.pathname === '/logout' ||
      call.pathname.startsWith('/logout/') ||
      call.pathname === '/profile/switch-org' ||
      call.pathname.startsWith('/profile/switch-org/')
    );
  });
}

function renderAt(path: string, element: ReactElement) {
  return render(
    <Routes>
      <Route path="/org/serviceaccounts/:id" element={element} />
    </Routes>,
    { historyOptions: { initialEntries: [path] } }
  );
}

function DispatchOnMount({ run }: { run: (id: string) => unknown }) {
  const dispatch = useDispatch();
  const { id = '' } = useParams();
  seenId = id;
  const runRef = useRef(run);
  runRef.current = run;

  useEffect(() => {
    const result = dispatch(runRef.current(id) as never) as Promise<unknown> | undefined;
    Promise.resolve(result).finally(() => {
      settled = true;
    });
  }, [dispatch, id]);

  return <div>service-account-route</div>;
}

function OpenServiceAccountPage() {
  const dispatch = useDispatch();
  const { id = '' } = useParams();
  seenId = id;

  useEffect(() => {
    const loads = Promise.all([
      Promise.resolve(dispatch(loadServiceAccount(id))),
      Promise.resolve(dispatch(loadServiceAccountTokens(id))),
    ]);
    loads.finally(() => {
      settled = true;
    });
  }, [dispatch, id]);

  return <ServiceAccountPage />;
}

describe('service account id taken from the address', () => {
  beforeEach(() => {
    captured.length = 0;
    settled = false;
    seenId = '';
    setBackendSrv(backendSrv);
    document.head.querySelectorAll('base').forEach((node) => node.remove());
    const base = document.createElement('base');
    base.href = DOCUMENT_BASE;
    document.head.appendChild(base);

    global.fetch = jest.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const resolved = resolveRequest(input, init);
      captured.push(resolved);
      const body = resolved.pathname.includes('/tokens')
        ? []
        : {
            id: 1,
            uid: 'sa',
            name: 'sa',
            login: 'sa',
            orgId: 1,
            isDisabled: false,
            isExternal: false,
            teams: [],
            tokens: 0,
            key: '',
          };
      return new Response(JSON.stringify(body), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }) as typeof fetch;
  });

  afterEach(() => {
    document.head.querySelectorAll('base').forEach((node) => node.remove());
    jest.restoreAllMocks();
  });

  it.each([
    ['logout', LOGOUT_PATH],
    ['organization switch', SWITCH_ORG_PATH],
  ])('does not send the session cookie to %s when the service account page opens', async (_label, path) => {
    renderAt(path, <OpenServiceAccountPage />);

    await waitFor(() => {
      expect(settled).toBe(true);
    });
    expect(seenId).toEqual(expect.stringContaining('..'));
    expect(sessionOrOrgSwitchRequests()).toEqual([]);
  });

  it.each([
    ['load', LOGOUT_PATH, (id: string) => loadServiceAccount(id)],
    ['load tokens', LOGOUT_PATH, (id: string) => loadServiceAccountTokens(id)],
    ['update', LOGOUT_PATH, (id: string) => updateServiceAccount({ uid: id } as ServiceAccountDTO)],
    ['delete', LOGOUT_PATH, (id: string) => deleteServiceAccount(id)],
    ['create token', LOGOUT_PATH, (id: string) => createServiceAccountToken(id, { name: 'token' }, () => undefined)],
    ['delete token', LOGOUT_PATH, (id: string) => deleteServiceAccountToken(id, 1)],
    ['load', SWITCH_ORG_PATH, (id: string) => loadServiceAccount(id)],
    ['load tokens', SWITCH_ORG_PATH, (id: string) => loadServiceAccountTokens(id)],
    ['update', SWITCH_ORG_PATH, (id: string) => updateServiceAccount({ uid: id } as ServiceAccountDTO)],
    ['delete', SWITCH_ORG_PATH, (id: string) => deleteServiceAccount(id)],
    [
      'create token',
      SWITCH_ORG_PATH,
      (id: string) => createServiceAccountToken(id, { name: 'token' }, () => undefined),
    ],
    ['delete token', SWITCH_ORG_PATH, (id: string) => deleteServiceAccountToken(id, 1)],
  ])('does not retarget %s onto another endpoint (%s)', async (_label, path, run) => {
    renderAt(path, <DispatchOnMount run={run} />);

    await waitFor(() => {
      expect(settled).toBe(true);
    });
    expect(seenId).toEqual(expect.stringContaining('..'));
    expect(sessionOrOrgSwitchRequests()).toEqual([]);
  });
});
