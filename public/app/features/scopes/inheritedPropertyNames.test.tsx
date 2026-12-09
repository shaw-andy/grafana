import { useMemo } from 'react';
import { act } from '@testing-library/react';
import { BehaviorSubject } from 'rxjs';

import { type Scope, type ScopeNode } from '@grafana/data';
import { type LocationService, config } from '@grafana/runtime';
import { ScopesVariable } from '@grafana/scenes';
import { ErrorBoundaryAlert } from '@grafana/ui';
import { render, screen } from 'test/test-utils';

import { type ScopesApiClient } from './ScopesApiClient';
import { ScopesContextProvider } from './ScopesContextProvider';
import { ScopesService } from './ScopesService';
import { type ScopesDashboardsService } from './dashboards/ScopesDashboardsService';
import { ScopesInput, ScopesTooltip } from './selector/ScopesInput';
import { ScopesSelector } from './selector/ScopesSelector';
import { ScopesSelectorService } from './selector/ScopesSelectorService';
import { getPathOfNode } from './selector/scopesTreeUtils';
import { type NodesMap } from './selector/types';

/**
 * Names that ordinary objects already inherit. A scope id or parent name equal to one of
 * these must not be treated as a loaded scope or scope node.
 */
const INHERITED_NAMES = ['constructor', 'toString', '__proto__'] as const;

function leaf(parentName: string): ScopeNode {
  return {
    metadata: { name: 'leaf' },
    spec: {
      title: 'Leaf',
      nodeType: 'leaf',
      linkType: 'scope',
      linkId: 'leaf-scope',
      parentName,
    },
  };
}

function scopeRecord(name: string, title: string, defaultPath?: string[]): Scope {
  return {
    metadata: { name },
    spec: { title, defaultPath },
  };
}

function expectNullPrototypeMap(record: object) {
  expect(Object.getPrototypeOf(record)).toBeNull();
}

function createLocation(search: string) {
  const subject = new BehaviorSubject({ pathname: '/d/abc', search, hash: '', state: undefined });
  const service = {
    getLocation: () => subject.getValue(),
    getLocationObservable: () => subject.asObservable(),
    partial: jest.fn(),
    push: jest.fn(),
    replace: jest.fn(),
  } as unknown as LocationService;
  return { subject, service };
}

function createApiClient() {
  return {
    fetchScope: jest.fn().mockResolvedValue(undefined),
    fetchMultipleScopes: jest.fn().mockResolvedValue([]),
    fetchScopeNode: jest.fn().mockResolvedValue(undefined),
    fetchMultipleScopeNodes: jest.fn().mockResolvedValue([]),
    fetchNodes: jest.fn().mockResolvedValue([]),
    fetchDashboards: jest.fn().mockResolvedValue([]),
    fetchScopeNavigations: jest.fn().mockResolvedValue([]),
    fetchDefaultScope: jest.fn().mockResolvedValue(undefined),
  } as unknown as jest.Mocked<ScopesApiClient>;
}

function createDashboardsService() {
  return {
    fetchDashboards: jest.fn().mockResolvedValue(undefined),
    setNavigationScope: jest.fn(),
    setNavScopePath: jest.fn(),
    state: {
      navigationScope: undefined,
      navScopePath: undefined,
      drawerOpened: false,
      scopeNavigations: [],
    },
    stateObservable: new BehaviorSubject({ drawerOpened: false }),
    subscribeToState: jest.fn(() => ({ unsubscribe: jest.fn() })),
  } as unknown as ScopesDashboardsService;
}

function createServices(search: string, apiClient = createApiClient()) {
  const location = createLocation(search);
  const dashboardsService = createDashboardsService();
  const scopesSelectorService = new ScopesSelectorService(apiClient, dashboardsService);
  const scopesService = new ScopesService(scopesSelectorService, dashboardsService, location.service, apiClient);
  return { apiClient, location, dashboardsService, scopesSelectorService, scopesService };
}

async function flush() {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 20));
  });
}

function AttackShell({
  services,
}: {
  services: {
    scopesService: ScopesService;
    scopesSelectorService: ScopesSelectorService;
    scopesDashboardsService: ScopesDashboardsService;
  };
}) {
  const variable = useMemo(() => new ScopesVariable({ enable: true }), []);
  return (
    <ErrorBoundaryAlert boundaryName="app-wrapper" style="page">
      <ScopesContextProvider services={services}>
        <variable.Component model={variable} />
        <ScopesSelector />
      </ScopesContextProvider>
    </ErrorBoundaryAlert>
  );
}

describe('inherited property names in the scope selector', () => {
  beforeEach(() => {
    config.featureToggles.scopeFilters = true;
    config.dashboardPerformanceMetrics = [];
  });

  afterEach(() => {
    config.featureToggles.scopeFilters = false;
  });

  describe('scope and scope-node caches', () => {
    it.each(INHERITED_NAMES)('does not treat %s as a cached scope node', async (name) => {
      const { scopesSelectorService: selector, apiClient } = createServices('');
      apiClient.fetchScopeNode.mockImplementation(async (id: string) => (id === 'leaf' ? leaf('') : undefined));
      apiClient.fetchMultipleScopeNodes.mockResolvedValue([]);

      // A real fetch replaces the cache object. The replacement must not inherit built-ins either.
      await selector.getScopeNode('leaf');
      expectNullPrototypeMap(selector.state.nodes);
      expect(selector.state.nodes.leaf.spec.title).toBe('Leaf');

      await expect(selector.getScopeNode(name)).resolves.toBeUndefined();
      await expect(selector.resolvePathToRoot(name, selector.state.tree, name)).resolves.toMatchObject({
        path: [],
      });

      const nodes = await selector.getScopeNodes([name, 'leaf']);
      expect(nodes.map((node) => node.metadata.name)).toEqual(['leaf']);
    });

    it.each(INHERITED_NAMES)(
      'selects a second scope node whose parentName is %s without reading that parent as a node',
      async (name) => {
        const { scopesSelectorService: selector, apiClient } = createServices('');
        const node = (id: string): ScopeNode => ({
          metadata: { name: id },
          spec: {
            title: id,
            nodeType: 'leaf',
            linkType: 'scope',
            linkId: `${id}-scope`,
            parentName: name,
          },
        });
        apiClient.fetchScopeNode.mockImplementation(async (id: string) =>
          id === 'leaf' || id === 'other' ? node(id) : undefined
        );
        apiClient.fetchScope.mockResolvedValue(undefined);

        await selector.getScopeNode('leaf');
        await selector.getScopeNode('other');
        // The first selection skips the parent read. The second one is in the same category and reads it.
        await selector.selectScope('leaf');
        await selector.selectScope('other');

        expect(selector.state.selectedScopes).toEqual([
          { scopeId: 'leaf-scope', scopeNodeId: 'leaf' },
          { scopeId: 'other-scope', scopeNodeId: 'other' },
        ]);
      }
    );

    it.each(INHERITED_NAMES)('does not treat %s as a selected node when deselecting', async (name) => {
      const { scopesSelectorService: selector, apiClient } = createServices('');
      apiClient.fetchScopeNode.mockResolvedValue(leaf(''));
      apiClient.fetchScope.mockResolvedValue(undefined);

      await selector.getScopeNode('leaf');
      await selector.selectScope('leaf');
      await selector.deselectScope(name);

      expect(selector.state.selectedScopes).toEqual([{ scopeId: 'leaf-scope', scopeNodeId: 'leaf' }]);
    });

    it.each(INHERITED_NAMES)('walks parentName %s as a missing node', (name) => {
      const nodes: NodesMap = { leaf: leaf(name) };
      expect(getPathOfNode('leaf', nodes)).toEqual(['', name, 'leaf']);
    });

    it.each(INHERITED_NAMES)(
      'resolves a real scope whose defaultPath contains %s without reading that name as a node',
      async (name) => {
        const { scopesSelectorService: selector, apiClient } = createServices('');
        apiClient.fetchMultipleScopes.mockResolvedValue([scopeRecord('team', 'Team', [name])]);
        apiClient.fetchMultipleScopeNodes.mockResolvedValue([]);

        await selector.changeScopes(['team']);

        expect(selector.state.scopes.team.spec.title).toBe('Team');
        expectNullPrototypeMap(selector.state.scopes);
        await expect(selector.resolvePathToRoot(name, selector.state.tree, 'team')).resolves.toMatchObject({
          path: [],
        });
      }
    );
  });

  describe('scopes query parameter', () => {
    it.each(INHERITED_NAMES)('does not apply scopes=%s from the address on startup', async (name) => {
      const { scopesService, scopesSelectorService } = createServices(`?scopes=${encodeURIComponent(name)}`);
      await flush();

      expect(scopesSelectorService.state.appliedScopes).toEqual([]);
      expect(scopesService.state.value).toEqual([]);
      expectNullPrototypeMap(scopesSelectorService.state.scopes);

      scopesService.setEnabled(true);
      expect(scopesService.state.enabled).toBe(true);
      expect(scopesService.state.value).toEqual([]);
      scopesService.cleanUp();
    });

    it.each(INHERITED_NAMES)(
      'does not apply scopes=%s when the address changes after scopes are enabled',
      async (name) => {
        const { scopesService, scopesSelectorService, location } = createServices('');
        await flush();
        scopesService.setEnabled(true);

        location.subject.next({
          pathname: '/d/abc',
          search: `?scopes=${encodeURIComponent(name)}`,
          hash: '',
          state: undefined,
        });
        await flush();

        expect(scopesSelectorService.state.appliedScopes).toEqual([]);
        expect(scopesService.state.value).toEqual([]);
        scopesService.cleanUp();
      }
    );

    it('keeps an ordinary scope id and drops an inherited one in the same parameter list', async () => {
      const apiClient = createApiClient();
      apiClient.fetchMultipleScopes.mockImplementation(async (ids: string[]) =>
        ids.filter((id) => id === 'grafana').map((id) => scopeRecord(id, 'Grafana'))
      );
      const { scopesService, scopesSelectorService } = createServices('?scopes=grafana&scopes=constructor', apiClient);
      await flush();

      expect(scopesSelectorService.state.appliedScopes.map((scope) => scope.scopeId)).toEqual(['grafana']);
      expect(scopesService.state.value.map((scope) => scope.metadata.name)).toEqual(['grafana']);
      expect(scopesService.state.value[0].spec.title).toBe('Grafana');
      scopesService.cleanUp();
    });

    it.each(INHERITED_NAMES)('does not keep scope_node=%s on an ordinary scope', async (name) => {
      const apiClient = createApiClient();
      apiClient.fetchMultipleScopes.mockResolvedValue([scopeRecord('grafana', 'Grafana')]);
      const { scopesSelectorService, scopesService } = createServices(
        `?scopes=grafana&scope_node=${encodeURIComponent(name)}`,
        apiClient
      );
      await flush();

      expect(scopesSelectorService.state.appliedScopes).toEqual([
        { scopeId: 'grafana', scopeNodeId: undefined, parentNodeId: undefined },
      ]);
      scopesService.cleanUp();
    });
  });

  describe('rendering', () => {
    it.each(INHERITED_NAMES)('shows an already applied %s scope id instead of the page error', (name) => {
      render(
        <ErrorBoundaryAlert boundaryName="app-wrapper" style="page">
          <ScopesInput
            nodes={{}}
            scopes={{}}
            appliedScopes={[{ scopeId: name }]}
            disabled={false}
            loading={false}
            onInputClick={() => undefined}
            onRemoveAllClick={() => undefined}
          />
        </ErrorBoundaryAlert>
      );

      expect(screen.getByTestId('scopes-selector-input')).toHaveAttribute('data-value', name);
      expect(screen.queryByRole('heading', { name: 'An unexpected error happened' })).not.toBeInTheDocument();
    });

    it.each(INHERITED_NAMES)('shows the scope title when parentName is %s', (name) => {
      render(
        <ScopesTooltip
          nodes={{ leaf: leaf(name) }}
          scopes={{ 'leaf-scope': scopeRecord('leaf-scope', 'Leaf scope') }}
          appliedScopes={[{ scopeId: 'leaf-scope', scopeNodeId: 'leaf' }]}
          onRemoveAllClick={() => undefined}
        />
      );

      expect(screen.getByText('Leaf')).toBeInTheDocument();
    });

    it.each(INHERITED_NAMES)(
      'keeps the top-bar selector mounted when the address scopes parameter is %s',
      async (name) => {
        const { scopesService, scopesSelectorService, dashboardsService } = createServices(
          `?scopes=${encodeURIComponent(name)}`
        );
        render(
          <AttackShell
            services={{
              scopesService,
              scopesSelectorService,
              scopesDashboardsService: dashboardsService,
            }}
          />
        );

        const input = await screen.findByTestId('scopes-selector-input');
        expect(input).toHaveAttribute('data-value', '');
        expect(input).toHaveTextContent('No scopes');
        expect(screen.queryByRole('heading', { name: 'An unexpected error happened' })).not.toBeInTheDocument();
        expect(screen.queryByText(/reading 'defaultPath'/)).not.toBeInTheDocument();
        scopesService.cleanUp();
      }
    );

    it.each(INHERITED_NAMES)('keeps the selector mounted when a loaded scope defaultPath contains %s', async (name) => {
      const apiClient = createApiClient();
      apiClient.fetchMultipleScopes.mockResolvedValue([scopeRecord('team', 'Team', [name])]);
      const { scopesService, scopesSelectorService, dashboardsService } = createServices('', apiClient);
      await scopesSelectorService.changeScopes(['team']);

      render(
        <ErrorBoundaryAlert boundaryName="app-wrapper" style="page">
          <ScopesContextProvider
            services={{
              scopesService,
              scopesSelectorService,
              scopesDashboardsService: dashboardsService,
            }}
          >
            <ScopesInput
              nodes={scopesSelectorService.state.nodes}
              scopes={scopesSelectorService.state.scopes}
              appliedScopes={scopesSelectorService.state.appliedScopes}
              disabled={false}
              loading={false}
              onInputClick={() => undefined}
              onRemoveAllClick={() => undefined}
            />
          </ScopesContextProvider>
        </ErrorBoundaryAlert>
      );

      // useScopeNode loads defaultPath after the first paint. The following paint must not throw.
      await flush();

      expect(screen.getByTestId('scopes-selector-input')).toHaveAttribute('data-value', 'Team');
      expect(screen.queryByRole('heading', { name: 'An unexpected error happened' })).not.toBeInTheDocument();
      scopesService.cleanUp();
    });
  });
});
