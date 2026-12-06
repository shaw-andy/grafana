import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { render } from 'test/test-utils';

import { type Scope, type ScopeNode, type Store } from '@grafana/data';

import { type ScopesApiClient } from '../ScopesApiClient';
import { type ScopesDashboardsService } from '../dashboards/ScopesDashboardsService';

import { ScopesInput, ScopesTooltip } from './ScopesInput';
import { ScopesSelectorService } from './ScopesSelectorService';
import { getPathOfNode } from './scopesTreeUtils';
import { type NodesMap } from './types';

/**
 * A parent walk that never records nodes it has already seen reads parentName
 * without bound and never returns, so the test runner cannot report a failure.
 * This ceiling is high enough for every terminating walk in these tests, including
 * a tooltip that renders more than once, and low enough that a cycle throws while
 * the assertion still has the call stack.
 */
const PARENT_NAME_READ_LIMIT = 256;

class ParentWalkDidNotStopError extends Error {
  constructor(nodeId: string, reads: number) {
    super(`parent walk did not stop after reading ${nodeId}.spec.parentName ${reads} times`);
    this.name = 'ParentWalkDidNotStopError';
  }
}

function limitParentNameReads(nodes: NodesMap): NodesMap {
  const reads = new Map<string, number>();
  return new Proxy(nodes, {
    get(target, prop, receiver) {
      if (typeof prop !== 'string' || !Object.prototype.hasOwnProperty.call(target, prop)) {
        return Reflect.get(target, prop, receiver);
      }
      const node = target[prop];
      return new Proxy(node, {
        get(nodeTarget, nodeProp, nodeReceiver) {
          if (nodeProp !== 'spec') {
            return Reflect.get(nodeTarget, nodeProp, nodeReceiver);
          }
          return new Proxy(nodeTarget.spec, {
            get(specTarget, specProp, specReceiver) {
              if (specProp === 'parentName') {
                const next = (reads.get(prop) ?? 0) + 1;
                reads.set(prop, next);
                if (next > PARENT_NAME_READ_LIMIT) {
                  throw new ParentWalkDidNotStopError(prop, next);
                }
              }
              return Reflect.get(specTarget, specProp, specReceiver);
            },
          });
        },
      });
    },
  });
}

function scopeNode(
  name: string,
  parentName: string,
  title: string,
  nodeType: ScopeNode['spec']['nodeType'] = 'container'
): ScopeNode {
  return {
    metadata: { name },
    spec: {
      nodeType,
      title,
      parentName,
      linkId: 'linked-scope',
      linkType: 'scope',
    },
  };
}

function scopeResource(name: string, title: string, defaultPath?: string[]): Scope {
  return {
    metadata: { name },
    spec: {
      title,
      defaultPath,
      filters: [],
    },
  };
}

describe('getPathOfNode stops when a parent name repeats', () => {
  it('returns the full path for a parent chain that ends at an empty parent name', () => {
    const nodes: NodesMap = {
      root: scopeNode('root', '', 'Root'),
      child: scopeNode('child', 'root', 'Child'),
      grandchild: scopeNode('grandchild', 'child', 'Grandchild'),
    };

    expect(getPathOfNode('grandchild', limitParentNameReads(nodes))).toEqual(['', 'root', 'child', 'grandchild']);
  });

  it('returns the path collected so far when a node is its own parent', () => {
    const nodes: NodesMap = {
      'loop-node': scopeNode('loop-node', 'loop-node', 'Loop node'),
    };

    expect(getPathOfNode('loop-node', limitParentNameReads(nodes))).toEqual(['', 'loop-node']);
  });

  it('returns the path collected so far when two nodes name each other as parent', () => {
    const nodes: NodesMap = {
      'node-a': scopeNode('node-a', 'node-b', 'Alpha'),
      'node-b': scopeNode('node-b', 'node-a', 'Beta'),
    };

    expect(getPathOfNode('node-b', limitParentNameReads(nodes))).toEqual(['', 'node-a', 'node-b']);
  });

  it('returns the path collected so far when a longer parent chain loops back', () => {
    const nodes: NodesMap = {
      'node-a': scopeNode('node-a', 'node-c', 'Alpha'),
      'node-b': scopeNode('node-b', 'node-a', 'Beta'),
      'node-c': scopeNode('node-c', 'node-b', 'Gamma'),
    };

    expect(getPathOfNode('node-c', limitParentNameReads(nodes))).toEqual(['', 'node-a', 'node-b', 'node-c']);
  });
});

describe('scope selector UI walks of cyclic parent names', () => {
  let service: ScopesSelectorService;
  let nodesByName: NodesMap;
  let scopesByName: Record<string, Scope>;

  beforeEach(() => {
    nodesByName = {};
    scopesByName = {};

    const apiClient = {
      fetchScope: jest.fn(async (name: string) => scopesByName[name]),
      fetchMultipleScopes: jest.fn(async (names: string[]) => names.map((name) => scopesByName[name]).filter(Boolean)),
      fetchScopeNode: jest.fn(async (name: string) => nodesByName[name]),
      fetchMultipleScopeNodes: jest.fn(async (names: string[]) =>
        names.map((name) => nodesByName[name]).filter((node): node is ScopeNode => node !== undefined)
      ),
      fetchNodes: jest.fn(async () => []),
      fetchDashboards: jest.fn(async () => []),
      fetchScopeNavigations: jest.fn(async () => []),
    } as unknown as jest.Mocked<ScopesApiClient>;

    const dashboardsService = {
      fetchDashboards: jest.fn(async () => undefined),
      setNavigationScope: jest.fn(),
      state: {
        navigationScope: undefined,
        scopeNavigations: [],
      },
    } as unknown as jest.Mocked<ScopesDashboardsService>;

    const storeValue: Record<string, unknown> = {};
    const store = {
      get: (key: string) => storeValue[key],
      set: (key: string, value: string) => {
        storeValue[key] = value;
      },
    } as unknown as Store;

    service = new ScopesSelectorService(apiClient, dashboardsService, store);
  });

  function remember(node: ScopeNode) {
    nodesByName[node.metadata.name] = node;
  }

  async function applyFromLink(scope: Scope, scopeNodeId: string) {
    scopesByName[scope.metadata.name] = scope;
    // Same arguments ScopesService.changeScopes uses for ?scopes=&scope_node= on load.
    await service.changeScopes([scope.metadata.name], undefined, scopeNodeId, false);
  }

  function armParentWalkLimit() {
    (service as unknown as { updateState: (state: { nodes: NodesMap }) => void }).updateState({
      nodes: limitParentNameReads(service.state.nodes),
    });
  }

  it('shows a finite toolbar tooltip for a scope whose only default-path node is its own parent', async () => {
    const loopNode = scopeNode('loop-node', 'loop-node', 'Loop node');
    remember(loopNode);
    await applyFromLink(scopeResource('loop-scope', 'Loop scope', ['loop-node']), 'loop-node');

    expect(service.state.appliedScopes[0]).toEqual({
      scopeId: 'loop-scope',
      scopeNodeId: 'loop-node',
      parentNodeId: undefined,
    });
    expect(service.state.nodes['loop-node'].spec.parentName).toBe('loop-node');

    const user = userEvent.setup();
    render(
      <ScopesInput
        nodes={limitParentNameReads(service.state.nodes)}
        scopes={service.state.scopes}
        appliedScopes={service.state.appliedScopes}
        disabled={false}
        loading={false}
        onInputClick={jest.fn()}
        onRemoveAllClick={jest.fn()}
      />
    );

    await user.hover(screen.getByTestId('scopes-selector-input'));

    expect(await screen.findByRole('tooltip')).toHaveTextContent('Loop node');
  });

  it('renders the tooltip path for a self-parent node when the tooltip content is shown', () => {
    const nodes = limitParentNameReads({
      'loop-node': scopeNode('loop-node', 'loop-node', 'Loop node'),
    });
    const scopes = {
      'loop-scope': scopeResource('loop-scope', 'Loop scope', ['loop-node']),
    };

    render(
      <ScopesTooltip
        nodes={nodes}
        scopes={scopes}
        appliedScopes={[{ scopeId: 'loop-scope', scopeNodeId: 'loop-node' }]}
      />
    );

    expect(screen.getByText('Loop node')).toBeInTheDocument();
  });

  it('expands a self-parent container that was cached from the scope default path', async () => {
    const loopNode = scopeNode('loop-node', 'loop-node', 'Loop node');
    remember(loopNode);
    await applyFromLink(scopeResource('loop-scope', 'Loop scope', ['loop-node']), 'loop-node');
    await service.open();

    expect(service.state.tree.children?.['loop-node']?.scopeNodeId).toBe('loop-node');
    armParentWalkLimit();

    await service.toggleExpandedNode('loop-node');

    expect(service.state.tree.children?.['loop-node']?.expanded).toBe(true);
  });

  it('filters a self-parent container that was cached from the scope default path', async () => {
    const loopNode = scopeNode('loop-node', 'loop-node', 'Loop node');
    remember(loopNode);
    await applyFromLink(scopeResource('loop-scope', 'Loop scope', ['loop-node']), 'loop-node');
    await service.open();
    armParentWalkLimit();

    await service.filterNode('loop-node', 'east');

    const filtered = service.state.tree.children?.['loop-node'];
    expect(filtered?.expanded).toBe(true);
    expect(filtered?.query).toBe('east');
  });

  it('expands a node whose parent names it back, even when the scope default path is longer than one', async () => {
    remember(scopeNode('node-a', 'node-b', 'Alpha'));
    remember(scopeNode('node-b', 'node-a', 'Beta'));
    await applyFromLink(scopeResource('pair-scope', 'Pair scope', ['node-a', 'node-b']), 'node-b');

    expect(service.state.nodes['node-a'].spec.parentName).toBe('node-b');
    expect(service.state.nodes['node-b'].spec.parentName).toBe('node-a');
    expect(service.state.appliedScopes[0].scopeNodeId).toBe('node-b');

    await service.open();
    armParentWalkLimit();

    await service.toggleExpandedNode('node-b');

    expect(service.state.tree.children?.['node-a']?.children?.['node-b']?.expanded).toBe(true);
  });

  it('filters a node whose parent names it back, even when the scope default path is longer than one', async () => {
    remember(scopeNode('node-a', 'node-b', 'Alpha'));
    remember(scopeNode('node-b', 'node-a', 'Beta'));
    await applyFromLink(scopeResource('pair-scope', 'Pair scope', ['node-a', 'node-b']), 'node-b');
    await service.open();
    armParentWalkLimit();

    await service.filterNode('node-b', 'east');

    const filtered = service.state.tree.children?.['node-a']?.children?.['node-b'];
    expect(filtered?.expanded).toBe(true);
    expect(filtered?.query).toBe('east');
  });

  it('shows the default-path titles in the tooltip for a two-node cycle with a longer default path', () => {
    const nodes = limitParentNameReads({
      'node-a': scopeNode('node-a', 'node-b', 'Alpha'),
      'node-b': scopeNode('node-b', 'node-a', 'Beta'),
    });

    render(
      <ScopesTooltip
        nodes={nodes}
        scopes={{ 'pair-scope': scopeResource('pair-scope', 'Pair scope', ['node-a', 'node-b']) }}
        appliedScopes={[{ scopeId: 'pair-scope', scopeNodeId: 'node-b' }]}
      />
    );

    expect(screen.getByText('Alpha > Beta')).toBeInTheDocument();
  });
});
