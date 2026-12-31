import { TestVariable } from '@grafana/scenes';
import { type Dashboard } from '@grafana/schema';
import { variableAdapters } from 'app/features/variables/adapters';
import { createCustomVariableAdapter } from 'app/features/variables/custom/adapter';
import { createDataSourceVariableAdapter } from 'app/features/variables/datasource/adapter';
import { MAX_USAGE_TREE_NODES } from 'app/features/variables/inspect/utils';
import { createQueryVariableAdapter } from 'app/features/variables/query/adapter';

import {
  createDependencyEdges,
  getVariableName,
  createDependencyNodes,
  createUsagesNetwork,
  getVariableUsages,
  transformUsagesToNetwork,
} from './utils';

variableAdapters.setInit(() => [
  createDataSourceVariableAdapter(),
  createCustomVariableAdapter(),
  createQueryVariableAdapter(),
]);

const dashboardMock: Dashboard = {
  panels: [
    {
      datasource: {
        type: 'prometheus',
        uid: 'gdev-prometheus',
      },
      targets: [
        {
          datasource: {
            type: 'prometheus',
            uid: 'gdev-prometheus',
          },
          disableTextWrap: false,
          editorMode: 'code',
          expr: 'go_gc_duration_seconds{job=$query0)',
          fullMetaSearch: false,
          includeNullMetadata: true,
          instant: false,
          legendFormat: '__auto',
          range: true,
          refId: 'A',
          useBackend: false,
        },
        {
          datasource: {
            type: 'prometheus',
            uid: 'gdev-prometheus',
          },
          disableTextWrap: false,
          editorMode: 'code',
          expr: 'go_gc_duration_seconds{job=$query1)',
          fullMetaSearch: false,
          includeNullMetadata: true,
          instant: false,
          legendFormat: '__auto',
          range: true,
          refId: 'A',
          useBackend: false,
        },
      ],
      title: 'Panel Title',
      type: 'timeseries',
    },
  ],
  schemaVersion: 40,
};

describe('createDependencyNodes', () => {
  it('should create node for each variable', () => {
    const variables = [
      new TestVariable({ name: 'A', query: 'A.*', value: '', text: '', options: [] }),
      new TestVariable({ name: 'B', query: 'B.*', value: '', text: '', options: [] }),
      new TestVariable({ name: 'C', query: 'C.*', value: '', text: '', options: [] }),
    ];
    const graphNodes = createDependencyNodes(variables);
    expect(graphNodes[0].id).toBe('A');
    expect(graphNodes[1].id).toBe('B');
    expect(graphNodes[2].id).toBe('C');
  });
});

describe('createDependencyEdges', () => {
  it('should create edges for variable dependencies', () => {
    const variables = [
      new TestVariable({ name: 'A', query: 'A.*', value: '', text: '', options: [] }),
      new TestVariable({ name: 'B', query: '${A}.*', value: '', text: '', options: [] }),
      new TestVariable({ name: 'C', query: '${B}.*', value: '', text: '', options: [] }),
    ];
    const graphEdges = createDependencyEdges(variables);
    expect(graphEdges).toContainEqual({ from: 'B', to: 'A' });
    expect(graphEdges).toContainEqual({ from: 'C', to: 'B' });
  });
});

describe('createUsagesNetwork', () => {
  it('should create usage network for variables', () => {
    const variables = [
      new TestVariable({
        type: 'query',
        name: 'query0',
        loading: false,
        error: null,
      }),
      new TestVariable({
        type: 'query',
        name: 'query1',
        loading: false,
        error: null,
      }),
    ];

    const usagesNetwork = createUsagesNetwork(variables, dashboardMock);
    expect(usagesNetwork).toHaveLength(2);
    expect(usagesNetwork[0].variable.state.name).toBe('query0');
    expect(usagesNetwork[1].variable.state.name).toBe('query1');
  });

  it('should not create usage network for variables that are not part of the dashboard', () => {
    const variables = [
      new TestVariable({
        type: 'query',
        name: 'query3',
        loading: false,
        error: null,
      }),
    ];

    const usagesNetwork = createUsagesNetwork(variables, dashboardMock);
    expect(usagesNetwork).toHaveLength(0);
  });
});

describe('transformUsagesToNetwork', () => {
  it('should transform usages to network', () => {
    const variables = [
      new TestVariable({ name: 'A', query: 'A.*', value: '', text: '', options: [] }),
      new TestVariable({ name: 'B', query: 'B.*', value: '', text: '', options: [] }),
    ];
    const usages = [
      { variable: variables[0], tree: { key: 'value' } },
      { variable: variables[1], tree: { key: 'value' } },
    ];

    const network = transformUsagesToNetwork(usages);
    expect(network).toHaveLength(2);
    expect(network[0].nodes).toContainEqual({ id: 'dashboard', label: 'dashboard' });
    expect(network[0].edges).toHaveLength(2);
  });
});

function nestedReference(depth: number): unknown {
  let value: unknown = '$query0';
  for (let index = 0; index < depth; index++) {
    value = { level: value };
  }
  return value;
}

describe('usage tree limits', () => {
  const variable = new TestVariable({ name: 'query0', query: 'A.*', value: '', text: '', options: [] });

  it('counts each leaf of a small usage tree', () => {
    const count = getVariableUsages('query0', [
      { variable, tree: { title: '$query0', description: 'uses $query0', nested: { expr: '$query0' } } },
    ]);

    expect(count).toBe(3);
  });

  it('counts leaves of a deeply nested usage tree without exhausting the call stack', () => {
    const count = getVariableUsages('query0', [{ variable, tree: nestedReference(10000) }]);

    expect(Number.isFinite(count)).toBe(true);
    expect(count).toBeGreaterThanOrEqual(0);
  });

  it('builds a usage network for a deeply nested tree without exhausting the call stack', () => {
    const network = transformUsagesToNetwork([{ variable, tree: nestedReference(10000) }]);

    expect(network).toHaveLength(1);
    expect(network[0].nodes[0]).toEqual({ id: 'dashboard', label: 'dashboard' });
    expect(network[0].nodes.length).toBeGreaterThan(0);
    expect(network[0].edges.length).toBeLessThan(network[0].nodes.length);
  });

  it('caps the usage network and leaf count for a very wide tree', () => {
    const tree: Record<string, string> = {};
    for (let index = 0; index < MAX_USAGE_TREE_NODES + 100; index++) {
      tree[`field${index}`] = '$query0';
    }

    const network = transformUsagesToNetwork([{ variable, tree }]);

    expect(network[0].nodes).toHaveLength(MAX_USAGE_TREE_NODES);
    expect(getVariableUsages('query0', [{ variable, tree }])).toBe(MAX_USAGE_TREE_NODES);
  });
});

describe('getVariableName', () => {
  it('should return undefined if no match is found', () => {
    expect(getVariableName('no variable here')).toBeUndefined();
  });

  it('should return undefined if variable matches inherited object prop names', () => {
    expect(getVariableName('${toString}')).toBeUndefined();
  });

  it('should return the variable name if it exists and does not match inherited object prop names', () => {
    expect(getVariableName('${myVariable}')).toBe('myVariable');
  });
});
