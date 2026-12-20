import { Route, Routes } from 'react-router-dom-v5-compat';
import { render, screen, waitFor } from 'test/test-utils';

import { OrgRole } from '@grafana/data';
import { config, setBackendSrv, setGrafanaLiveSrv } from '@grafana/runtime';
import {
  useGetConnectionRepositoriesQuery,
  useGetRepositoryFilesWithPathQuery,
} from 'app/api/clients/provisioning/v0alpha1';
import { GrafanaRouteWrapper } from 'app/core/navigation/GrafanaRoute';
import { backendSrv } from 'app/core/services/backend_srv';
import { contextSrv } from 'app/core/services/context_srv';
import { AccessControlAction } from 'app/types/accessControl';

import { CONNECTIONS_URL } from '../constants';
import { MockGrafanaLiveSrv } from '../mocks/server';
import { getProvisioningRoutes } from '../utils/routes';

const issued: string[] = [];
const realFetch = window.fetch.bind(window);

function resolvedPath(url: string) {
  return new URL(url, document.baseURI).pathname;
}

function renderEditor(nameSegment: string) {
  const route = getProvisioningRoutes().find((r) => r.path === `${CONNECTIONS_URL}/:name/edit`);
  if (!route) {
    throw new Error('connection edit route is not registered');
  }
  return render(
    <Routes>
      <Route path={route.path} element={<GrafanaRouteWrapper route={route} />} />
    </Routes>,
    { historyOptions: { initialEntries: [`${CONNECTIONS_URL}/${nameSegment}/edit`] } }
  );
}

function ConnectionRepositories({ name }: { name: string }) {
  const { isError, isSuccess } = useGetConnectionRepositoriesQuery({ name });
  return <output data-testid="state">{isError ? 'error' : isSuccess ? 'success' : 'pending'}</output>;
}

function RepositoryFile({ path }: { path: string }) {
  const { isError, isSuccess } = useGetRepositoryFilesWithPathQuery({ name: 'repo', path });
  return <output data-testid="state">{isError ? 'error' : isSuccess ? 'success' : 'pending'}</output>;
}

describe('provisioning connection names from the page URL', () => {
  let base: HTMLBaseElement;
  const originalProvisioningEnabled = config.provisioningEnabled;
  const originalNamespace = config.namespace;

  beforeEach(() => {
    issued.length = 0;
    config.provisioningEnabled = true;
    config.namespace = 'default';
    contextSrv.user.isSignedIn = true;
    contextSrv.isSignedIn = true;
    contextSrv.user.orgId = 1;
    contextSrv.user.orgRole = OrgRole.Admin;
    contextSrv.user.permissions = {
      ...(contextSrv.user.permissions ?? {}),
      [AccessControlAction.ProvisioningConnectionsWrite]: true,
    };
    setBackendSrv(backendSrv);
    setGrafanaLiveSrv(new MockGrafanaLiveSrv());

    base = document.createElement('base');
    base.href = '/';
    document.head.appendChild(base);

    window.fetch = async (input: RequestInfo | URL) => {
      issued.push(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
      return new Response(JSON.stringify({ items: [] }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };
  });

  afterEach(() => {
    window.fetch = realFetch;
    base.remove();
    config.provisioningEnabled = originalProvisioningEnabled;
    config.namespace = originalNamespace;
  });

  it('loads the repository list for a valid connection name', async () => {
    renderEditor('github-prod');

    await waitFor(() => {
      expect(issued.map(resolvedPath)).toContain(
        '/apis/provisioning.grafana.app/v0alpha1/namespaces/default/connections/github-prod/repositories'
      );
    });
  });

  it.each([
    '%2F..%2F..%2F..%2F..%2F..%2F..%2F..%2F..%2Flogout%3F',
    '..%2F..%2F..%2F..%2F..%2F..%2F..%2F..%2Flogout%3F',
    '%252F..%252F..%252F..%252F..%252F..%252F..%252F..%252F..%252Flogout%253F',
    '%5C..%5C..%5C..%5C..%5C..%5C..%5C..%5C..%5Clogout%3F',
    'logout%3F',
    'Github-Prod',
  ])('shows "not found" and sends no request for the name segment %s', async (segment) => {
    renderEditor(segment);

    expect(await screen.findByText('Connection not found')).toBeInTheDocument();
    expect(issued).toEqual([]);
  });

  it('encodes the connection name in the repositories path', async () => {
    render(<ConnectionRepositories name="logout?x" />);

    await waitFor(() => expect(screen.getByTestId('state')).toHaveTextContent('success'));
    expect(issued.map(resolvedPath)).toEqual([
      '/apis/provisioning.grafana.app/v0alpha1/namespaces/default/connections/logout%3Fx/repositories',
    ]);
  });

  it('refuses to send a connection request whose name contains parent-directory segments', async () => {
    render(<ConnectionRepositories name="/../../../../../../../../logout?" />);

    await waitFor(() => expect(screen.getByTestId('state')).toHaveTextContent('error'));
    expect(issued).toEqual([]);
  });

  it('refuses to send a provisioning request whose path contains parent-directory segments', async () => {
    render(<RepositoryFile path="../../../../../../../../logout?" />);

    await waitFor(() => expect(screen.getByTestId('state')).toHaveTextContent('error'));
    expect(issued).toEqual([]);
  });
});
