import { type ScopedVars } from '@grafana/data';
import { locationService } from '@grafana/runtime';
import {
  CustomVariable,
  EmbeddedScene,
  SceneCanvasText,
  SceneVariableSet,
  SafeSerializableSceneObject,
  TextBoxVariable,
  UrlSyncManager,
} from '@grafana/scenes';

import { TemplateSrv } from 'app/features/templating/template_srv';
import AzureMonitorMetricsDatasource from 'app/plugins/datasource/azuremonitor/azure_monitor/azure_monitor_datasource';
import createMockQuery from 'app/plugins/datasource/azuremonitor/mocks/query';
import { type AzureMonitorDataSourceInstanceSettings } from 'app/plugins/datasource/azuremonitor/types/types';

// One Azure metrics query may expand at most this many dimension-filter values
// (including the cartesian product of every multi-value variable in one filter
// expression, and the sum across every dimension filter on the query) and at
// most this many resource combinations. A larger product must be rejected
// before the expanded list is built or posted.
const maxExpandedValues = 100;

function commaSeparated(prefix: string, count: number): string {
  const parts: string[] = [];
  for (let i = 0; i < count; i++) {
    parts.push(`${prefix}${i}`);
  }
  return parts.join(',');
}

function metricsDatasource(): AzureMonitorMetricsDatasource {
  const instanceSettings = {
    name: 'test',
    uid: 'azure-monitor-test',
    type: 'grafana-azure-monitor-datasource',
    id: 1,
    jsonData: { subscriptionId: 'mock-subscription-id', cloudName: 'azuremonitor' },
    meta: {},
    readOnly: false,
    access: 'proxy',
  } as unknown as AzureMonitorDataSourceInstanceSettings;
  return new AzureMonitorMetricsDatasource(instanceSettings, new TemplateSrv());
}

function scopedVarsFor(scene: EmbeddedScene): ScopedVars {
  return { __sceneObject: new SafeSerializableSceneObject(scene) };
}

function sceneWith(variables: Array<CustomVariable | TextBoxVariable>): EmbeddedScene {
  return new EmbeddedScene({
    $variables: new SceneVariableSet({ variables }),
    body: new SceneCanvasText({ text: 'panel' }),
  });
}

// Mirrors a viewer opening the dashboard: URL sync runs before the variable
// set is activated, which is when a value that is not one of the options is
// kept for the first query.
function applyUrlBeforeActivation(scene: EmbeddedScene, search: string): () => void {
  locationService.replace({ search });
  const urlSync = new UrlSyncManager();
  urlSync.initSync(scene);
  const deactivate = scene.activate();
  return () => {
    deactivate();
    urlSync.cleanUp(scene);
    locationService.replace({ search: '' });
  };
}

describe('Azure Monitor dimension filter expansion limit', () => {
  afterEach(() => {
    locationService.replace({ search: '' });
  });

  it('expands a dashboard URL value that is not one of the variable options', () => {
    const region = new CustomVariable({
      name: 'region',
      query: 'eu,us',
      value: 'eu',
      text: 'eu',
      isMulti: false,
    });
    const scene = sceneWith([region]);
    const cleanup = applyUrlBeforeActivation(scene, '?var-region=alpha,beta,gamma');

    try {
      expect(region.state.value).toBe('alpha,beta,gamma');
      const templated = metricsDatasource().applyTemplateVariables(
        createMockQuery({
          azureMonitor: {
            dimensionFilters: [{ dimension: 'EntityName', operator: 'eq', filters: ['$region'] }],
          },
        }),
        scopedVarsFor(scene)
      );
      expect(templated.azureMonitor?.dimensionFilters).toEqual([
        { dimension: 'EntityName', operator: 'eq', filters: ['alpha', 'beta', 'gamma'] },
      ]);
    } finally {
      cleanup();
    }
  });

  it('expands a multi-value URL entry that is not in the option list', () => {
    const region = new CustomVariable({
      name: 'region',
      query: 'eu,us',
      value: 'eu',
      text: 'eu',
      isMulti: true,
    });
    const scene = sceneWith([region]);
    const cleanup = applyUrlBeforeActivation(scene, '?var-region=alpha,beta');

    try {
      const templated = metricsDatasource().applyTemplateVariables(
        createMockQuery({
          azureMonitor: {
            dimensionFilters: [{ dimension: 'EntityName', operator: 'eq', filters: ['$region'] }],
          },
        }),
        scopedVarsFor(scene)
      );
      expect(templated.azureMonitor?.dimensionFilters).toEqual([
        { dimension: 'EntityName', operator: 'eq', filters: ['alpha', 'beta'] },
      ]);
    } finally {
      cleanup();
    }
  });

  it('expands a text box URL value on commas', () => {
    const note = new TextBoxVariable({ name: 'note', value: 'kept' });
    const scene = sceneWith([note]);
    const cleanup = applyUrlBeforeActivation(scene, '?var-note=alpha,beta');

    try {
      expect(note.state.value).toBe('alpha,beta');
      const templated = metricsDatasource().applyTemplateVariables(
        createMockQuery({
          azureMonitor: {
            dimensionFilters: [{ dimension: 'EntityName', operator: 'eq', filters: ['$note'] }],
          },
        }),
        scopedVarsFor(scene)
      );
      expect(templated.azureMonitor?.dimensionFilters).toEqual([
        { dimension: 'EntityName', operator: 'eq', filters: ['alpha', 'beta'] },
      ]);
    } finally {
      cleanup();
    }
  });

  it('expands a product of two multi-value variables that stays within the limit', () => {
    const region = new CustomVariable({
      name: 'region',
      query: 'eu,us',
      value: ['eu', 'us'],
      text: ['eu', 'us'],
      isMulti: true,
    });
    const env = new CustomVariable({
      name: 'env',
      query: 'dev,prod',
      value: ['dev', 'prod'],
      text: ['dev', 'prod'],
      isMulti: true,
    });
    const scene = sceneWith([region, env]);
    const templated = metricsDatasource().applyTemplateVariables(
      createMockQuery({
        azureMonitor: {
          dimensionFilters: [{ dimension: 'EntityName', operator: 'eq', filters: ['$region-$env'] }],
        },
      }),
      scopedVarsFor(scene)
    );
    expect(templated.azureMonitor?.dimensionFilters).toEqual([
      {
        dimension: 'EntityName',
        operator: 'eq',
        filters: ['eu-dev', 'eu-prod', 'us-dev', 'us-prod'],
      },
    ]);
  });

  it('rejects a cartesian product of dimension filter values above the limit before returning it', () => {
    const region = new CustomVariable({
      name: 'region',
      query: 'eu,us',
      value: commaSeparated('r', 10).split(','),
      text: commaSeparated('r', 10).split(','),
      isMulti: true,
    });
    const env = new CustomVariable({
      name: 'env',
      query: 'dev,prod',
      value: commaSeparated('e', 11).split(','),
      text: commaSeparated('e', 11).split(','),
      isMulti: true,
    });
    const scene = sceneWith([region, env]);
    const query = createMockQuery({
      azureMonitor: {
        dimensionFilters: [{ dimension: 'EntityName', operator: 'eq', filters: ['$region-$env'] }],
      },
    });

    expect(() => metricsDatasource().applyTemplateVariables(query, scopedVarsFor(scene))).toThrow(
      /exceeds the maximum of 100/
    );
  });

  it('rejects one dimension filter variable that expands past the limit', () => {
    const region = new CustomVariable({
      name: 'region',
      query: 'eu,us',
      value: commaSeparated('v', maxExpandedValues + 1),
      text: commaSeparated('v', maxExpandedValues + 1),
      isMulti: false,
    });
    const scene = sceneWith([region]);
    const query = createMockQuery({
      azureMonitor: {
        dimensionFilters: [{ dimension: 'EntityName', operator: 'eq', filters: ['$region'] }],
      },
    });

    expect(() => metricsDatasource().applyTemplateVariables(query, scopedVarsFor(scene))).toThrow(
      /exceeds the maximum of 100/
    );
  });

  it('rejects the sum of expanded values across dimension filters', () => {
    const left = new CustomVariable({
      name: 'left',
      query: 'eu,us',
      value: commaSeparated('l', 60).split(','),
      text: commaSeparated('l', 60).split(','),
      isMulti: true,
    });
    const right = new CustomVariable({
      name: 'right',
      query: 'dev,prod',
      value: commaSeparated('r', 60).split(','),
      text: commaSeparated('r', 60).split(','),
      isMulti: true,
    });
    const scene = sceneWith([left, right]);
    const query = createMockQuery({
      azureMonitor: {
        dimensionFilters: [
          { dimension: 'EntityName', operator: 'eq', filters: ['$left'] },
          { dimension: 'Status', operator: 'eq', filters: ['$right'] },
        ],
      },
    });

    expect(() => metricsDatasource().applyTemplateVariables(query, scopedVarsFor(scene))).toThrow(
      /exceeds the maximum of 100/
    );
  });

  it('rejects a URL value, absent from the options, whose expansion exceeds the limit', () => {
    const region = new CustomVariable({
      name: 'region',
      query: 'eu,us',
      value: 'eu',
      text: 'eu',
      isMulti: false,
    });
    const scene = sceneWith([region]);
    const cleanup = applyUrlBeforeActivation(scene, `?var-region=${commaSeparated('v', maxExpandedValues + 1)}`);

    try {
      const query = createMockQuery({
        azureMonitor: {
          dimensionFilters: [{ dimension: 'EntityName', operator: 'eq', filters: ['$region'] }],
        },
      });
      expect(() => metricsDatasource().applyTemplateVariables(query, scopedVarsFor(scene))).toThrow(
        /exceeds the maximum of 100/
      );
    } finally {
      cleanup();
    }
  });

  it('rejects a resource-name cartesian product above the same limit', () => {
    const rg = new CustomVariable({
      name: 'rg',
      query: 'a,b',
      value: commaSeparated('g', 10).split(','),
      text: commaSeparated('g', 10).split(','),
      isMulti: true,
    });
    const rn = new CustomVariable({
      name: 'rn',
      query: 'a,b',
      value: commaSeparated('n', 11).split(','),
      text: commaSeparated('n', 11).split(','),
      isMulti: true,
    });
    const scene = sceneWith([rg, rn]);
    const query = createMockQuery({
      azureMonitor: {
        resources: [{ resourceGroup: '$rg', resourceName: '$rn' }],
      },
    });

    expect(() => metricsDatasource().applyTemplateVariables(query, scopedVarsFor(scene))).toThrow(
      /exceeds the maximum of 100/
    );
  });

  it('still expands a resource pair that stays within the limit', () => {
    const rg = new CustomVariable({
      name: 'rg',
      query: 'a,b',
      value: ['g0', 'g1'],
      text: ['g0', 'g1'],
      isMulti: true,
    });
    const rn = new CustomVariable({
      name: 'rn',
      query: 'a,b',
      value: ['n0', 'n1'],
      text: ['n0', 'n1'],
      isMulti: true,
    });
    const scene = sceneWith([rg, rn]);
    const templated = metricsDatasource().applyTemplateVariables(
      createMockQuery({
        azureMonitor: {
          resources: [{ resourceGroup: '$rg', resourceName: '$rn' }],
        },
      }),
      scopedVarsFor(scene)
    );
    expect(templated.azureMonitor?.resources).toEqual([
      { resourceGroup: 'g0', resourceName: 'n0' },
      { resourceGroup: 'g1', resourceName: 'n0' },
      { resourceGroup: 'g0', resourceName: 'n1' },
      { resourceGroup: 'g1', resourceName: 'n1' },
    ]);
  });
});
