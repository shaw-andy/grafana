import { Route, Routes } from 'react-router-dom-v5-compat';
import { of } from 'rxjs';
import { render, screen, waitFor } from 'test/test-utils';

import { setBackendSrv } from '@grafana/runtime';
import { appEvents } from 'app/core/app_events';
import { BackendSrv, type BackendSrvDependencies } from 'app/core/services/backend_srv';
import { contextSrv } from 'app/core/services/context_srv';

import { ProviderConfigPage } from './ProviderConfigPage';

function setupBackend() {
  const requestedPaths: string[] = [];
  const fromFetch: BackendSrvDependencies['fromFetch'] = (input) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    // Resolve the way the browser does, against the document base URL.
    requestedPaths.push(new URL(url, document.baseURI).pathname);
    return of(new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }));
  };
  setBackendSrv(new BackendSrv({ fromFetch, appEvents, contextSrv, logout: jest.fn() }));
  return requestedPaths;
}

function renderProviderPage(path: string) {
  return render(
    <Routes>
      <Route path="/admin/authentication/:provider" element={<ProviderConfigPage />} />
    </Routes>,
    { historyOptions: { initialEntries: [path] } }
  );
}

describe('ProviderConfigPage', () => {
  it('loads the SSO settings of a known provider', async () => {
    const requestedPaths = setupBackend();
    renderProviderPage('/admin/authentication/github');

    await waitFor(() => expect(requestedPaths).toEqual(['/api/v1/sso-settings/github']));
  });

  it.each([
    '..%2F..%2F..%2Flogout',
    '..%2F..%2F..%2Fprofile%2Fswitch-org%2F2',
    'github%2F..%2F..%2F..%2Flogout',
    '%252e%252e%252F%252e%252e%252F%252e%252e%252Flogout',
    '..',
    'constructor',
    '__proto__',
  ])('does not request anything for unknown provider id %s', async (provider) => {
    const requestedPaths = setupBackend();
    renderProviderPage(`/admin/authentication/${provider}`);

    expect(await screen.findByText(/page not found/i)).toBeInTheDocument();
    expect(requestedPaths).toEqual([]);
  });
});
