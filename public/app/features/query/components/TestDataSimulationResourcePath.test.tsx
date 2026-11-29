import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fromFetch } from 'rxjs/fetch';

import { type DataSourceInstanceSettings } from '@grafana/data';
import { setBackendSrv } from '@grafana/runtime';

import { BackendSrv } from 'app/core/services/backend_srv';
import { type ContextSrv } from 'app/core/services/context_srv';
import { v1Migrator } from 'app/features/explore/hooks/useStateSync/migrators/v1';
import { QueryEditor } from 'app/plugins/datasource/grafana-testdata-datasource/QueryEditor';
import {
  TestDataQueryType,
  type TestDataDataQuery,
} from 'app/plugins/datasource/grafana-testdata-datasource/dataquery';
import { TestDataDataSource } from 'app/plugins/datasource/grafana-testdata-datasource/datasource';

const DATASOURCE_UID = 'testdata';
const RESOURCE_PREFIX = `/api/datasources/uid/${DATASOURCE_UID}/resources/`;

// Eight parent segments cancel api/datasources/uid/<uid>/resources/sim/<type>/<tick>hz.
const EIGHT_PARENTS = '../'.repeat(8);

interface CapturedRequest {
  input: string;
  method: string;
  credentials: RequestCredentials | undefined;
  resolvedPath: string;
}

const captured: CapturedRequest[] = [];
let restoreFetch: (() => void) | undefined;

function resolveAgainstDocumentBase(input: string): string {
  // Native fetch parses the request URL with the document base URL (the <base href> in index.html).
  // rxjs fromFetch forwards the string unchanged, so this is the path the browser requests.
  return new URL(input, document.baseURI).pathname;
}

function installSiteRootDocument() {
  document.head.querySelectorAll('base').forEach((node) => node.remove());
  const base = document.createElement('base');
  base.href = '/';
  document.head.appendChild(base);
  window.history.pushState({}, '', '/d/abc/my-dashboard');
}

function installFetchRecorder() {
  const original = window.fetch;
  window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const raw = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase();
    const credentials = init?.credentials ?? (input instanceof Request ? input.credentials : undefined);
    captured.push({
      input: raw,
      method,
      credentials,
      resolvedPath: resolveAgainstDocumentBase(raw),
    });

    const path = resolveAgainstDocumentBase(raw);
    let body: unknown = method === 'POST' ? { config: { speed: '9' } } : { config: { value: { speed: '1' } } };
    if (path.endsWith('/resources/scenarios')) {
      body = [{ id: 'simulation', name: 'Simulation' }];
    } else if (path.endsWith('/resources/sims')) {
      body = [
        {
          type: 'flight',
          name: 'Flight',
          description: '',
          forward: false,
          config: { schema: { fields: [{ name: 'speed', type: 'string' }] } },
        },
      ];
    }

    return new Response(JSON.stringify(body), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };
  restoreFetch = () => {
    window.fetch = original;
  };
}

function editorRequests(): CapturedRequest[] {
  return captured.filter(
    (call) =>
      call.input.includes('/resources/') ||
      call.input.includes('resources/') ||
      call.resolvedPath === '/logout' ||
      call.resolvedPath.startsWith('/profile/switch-org/')
  );
}

function expectRequestsStayInsideDatasourceResources() {
  const requests = editorRequests();
  const sessionChanging = requests.filter(
    (call) => call.resolvedPath === '/logout' || call.resolvedPath.startsWith('/profile/switch-org/')
  );
  const outsideResources = requests.filter((call) => !call.resolvedPath.startsWith(RESOURCE_PREFIX));

  expect(sessionChanging).toEqual([]);
  expect(outsideResources).toEqual([]);
  expect(requests.length).toBeGreaterThan(0);
  expect(requests.every((call) => call.credentials === 'same-origin')).toBe(true);
}

function savedSimulationQuery(key: { type: string; tick: number; uid?: string }): TestDataDataQuery {
  return {
    refId: 'A',
    scenarioId: TestDataQueryType.Simulation,
    sim: {
      key,
      stream: false,
    },
  };
}

function queryFromExploreLink(query: TestDataDataQuery): TestDataDataQuery {
  const parsed = v1Migrator.parse({
    panes: JSON.stringify({
      abc: {
        datasource: DATASOURCE_UID,
        queries: [query],
        range: { from: 'now-1h', to: 'now' },
      },
    }),
  });
  const pane = Object.values(parsed.to.panes)[0];
  return pane.queries[0] as TestDataDataQuery;
}

function queryFromDashboardPanel(query: TestDataDataQuery): TestDataDataQuery {
  const stored = JSON.parse(
    JSON.stringify({
      panels: [{ targets: [query] }],
    })
  ) as { panels: Array<{ targets: TestDataDataQuery[] }> };
  return stored.panels[0].targets[0];
}

function createDatasource() {
  const settings = {
    id: 1,
    uid: DATASOURCE_UID,
    type: 'grafana-testdata-datasource',
    name: 'TestData',
    jsonData: {},
    access: 'proxy',
    readOnly: true,
    meta: { id: 'grafana-testdata-datasource', name: 'TestData', type: 'datasource', info: { version: '1.0.0' } },
  } as DataSourceInstanceSettings;
  return new TestDataDataSource(settings);
}

async function openQueryEditor(query: TestDataDataQuery) {
  render(<QueryEditor datasource={createDatasource()} query={query} onChange={jest.fn()} onRunQuery={jest.fn()} />);
  expect(await screen.findByPlaceholderText('optional')).toBeInTheDocument();
  await waitFor(() => {
    expect(editorRequests().some((call) => call.input.includes('resources/sims'))).toBe(true);
  });
}

describe('TestData simulation resource paths', () => {
  beforeEach(() => {
    captured.length = 0;
    installSiteRootDocument();
    installFetchRecorder();
    setBackendSrv(
      new BackendSrv({
        fromFetch,
        appEvents: { publish: jest.fn(), emit: jest.fn() } as never,
        contextSrv: { user: { orgId: 1, isSignedIn: true } } as ContextSrv,
        logout: jest.fn(),
      })
    );
    expect(new URL(document.baseURI).pathname).toBe('/');
    expect(window.location.pathname).toBe('/d/abc/my-dashboard');
  });

  afterEach(() => {
    restoreFetch?.();
  });

  it('does not log the viewer out when an Explore link stores eight parent segments in the simulation uid', async () => {
    const query = queryFromExploreLink(
      savedSimulationQuery({ type: 'flight', tick: 1, uid: `${EIGHT_PARENTS}logout` })
    );

    await openQueryEditor(query);

    expectRequestsStayInsideDatasourceResources();
  });

  it('does not switch the viewer organization when an Explore link stores a switch-org uid', async () => {
    const query = queryFromExploreLink(
      savedSimulationQuery({ type: 'flight', tick: 1, uid: `${EIGHT_PARENTS}profile/switch-org/2` })
    );

    await openQueryEditor(query);

    expectRequestsStayInsideDatasourceResources();
  });

  it('does not log the viewer out when a saved panel target puts parent segments in the simulation type', async () => {
    const query = queryFromDashboardPanel(
      savedSimulationQuery({
        type: `${'../'.repeat(32)}logout?`,
        tick: 1,
      })
    );

    await openQueryEditor(query);

    expectRequestsStayInsideDatasourceResources();
  });

  it('does not log the viewer out when a saved panel target puts parent segments in the simulation tick', async () => {
    const query = queryFromDashboardPanel(
      savedSimulationQuery({
        type: 'flight',
        tick: `${'../'.repeat(32)}logout?` as unknown as number,
      })
    );

    await openQueryEditor(query);

    expectRequestsStayInsideDatasourceResources();
  });

  it('does not post outside the datasource resources when the simulation config form is edited', async () => {
    const query = queryFromDashboardPanel(
      savedSimulationQuery({ type: 'flight', tick: 1, uid: `${EIGHT_PARENTS}logout` })
    );

    await openQueryEditor(query);
    const speed = await screen.findByRole('textbox', { name: 'speed' });
    await userEvent.type(speed, '9');
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 50));
    });
    expectRequestsStayInsideDatasourceResources();
  });
});
