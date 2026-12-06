import { type DataQueryRequest, VariableRefresh } from '@grafana/data';
import { getTemplateSrv, setTemplateSrv, type TemplateSrv, type VariableInterpolation } from '@grafana/runtime';
import {
  EmbeddedScene,
  QueryVariable,
  SceneCanvasText,
  SceneVariableSet,
  sceneGraph,
  sceneUtils,
  type SceneObject,
} from '@grafana/scenes';
import { of, lastValueFrom } from 'rxjs';

import { AzureQueryType } from './dataquery.gen';
import Datasource from './datasource';
import { createMockInstanceSetttings } from './mocks/instanceSettings';
import createMockQuery from './mocks/query';
import { type AzureMonitorQuery } from './types/query';

/**
 * A dashboard variable expansion must not turn one query into an unbounded
 * number of Azure calls. 20 is the cap this datasource already uses when it
 * discovers resources for Grafana SQL (azureMonitorSQLMaxResourcesPerQuery).
 * Calls that do run must share a small concurrency limit rather than all
 * starting at once.
 */
const MAX_AZURE_CALLS_PER_EXPANSION = 20;
const MAX_CONCURRENT_AZURE_CALLS = 5;
const OVER_LIMIT = 25;

function values(prefix: string, count: number): string[] {
  return Array.from({ length: count }, (_, index) => `${prefix}${index}`);
}

function sceneTemplateSrv(scene: SceneObject): TemplateSrv {
  return {
    getVariables: () => [],
    updateTimeRange: () => {},
    containsTemplate: (target) => Boolean(target && target.includes('$')),
    // Same delegation as TemplateSrv.replace when a dashboard scene is active:
    // public/app/features/templating/template_srv.ts forwards to sceneGraph.interpolate,
    // which formats with the scenes raw formatter (String(value), so arrays join on commas).
    replace: (target, scopedVars, format, interpolations) =>
      sceneGraph.interpolate(
        scene,
        target,
        scopedVars,
        format as string | undefined,
        interpolations as VariableInterpolation[] | undefined
      ),
  };
}

function resourceVariable(name: string, option: string, allowCustomValue: boolean): QueryVariable {
  const variable = new QueryVariable({
    name,
    label: name,
    value: option,
    text: option,
    options: [{ label: option, value: option }],
    query: 'SubscriptionsQuery',
    datasource: { type: 'grafana-azure-monitor-datasource', uid: 'abc' },
    refresh: VariableRefresh.onDashboardLoad,
    isMulti: true,
    includeAll: false,
    allowCustomValue,
  });
  variable.getValueOptions = () => of([{ label: option, value: option }]);
  return variable;
}

function dashboardScene(variables: QueryVariable[]): EmbeddedScene {
  return new EmbeddedScene({
    $variables: new SceneVariableSet({ variables }),
    body: new SceneCanvasText({ text: 'azure' }),
  });
}

describe('Azure Monitor comma expansion limits', () => {
  const previousTemplateSrv = getTemplateSrv();
  let deactivate: (() => void) | undefined;

  afterEach(() => {
    deactivate?.();
    deactivate = undefined;
    setTemplateSrv(previousTemplateSrv);
    delete window.__grafanaSceneContext;
  });

  async function openDashboard(variables: QueryVariable[], search: string): Promise<EmbeddedScene> {
    const scene = dashboardScene(variables);
    sceneUtils.syncStateFromSearchParams(scene, new URLSearchParams(search));
    deactivate = scene.activate();
    window.__grafanaSceneContext = scene;
    setTemplateSrv(sceneTemplateSrv(scene));
    await Promise.resolve();
    return scene;
  }

  function trackResourceGraphCalls(ds: Datasource) {
    let inFlight = 0;
    let maxInFlight = 0;
    ds.azureResourceGraphDatasource.postResource = jest.fn(() => {
      inFlight += 1;
      maxInFlight = Math.max(maxInFlight, inFlight);
      return Promise.resolve({ data: [] }).finally(() => {
        inFlight -= 1;
      });
    }) as typeof ds.azureResourceGraphDatasource.postResource;

    return {
      calls: () => (ds.azureResourceGraphDatasource.postResource as jest.Mock).mock.calls.length,
      maxInFlight: () => maxInFlight,
    };
  }

  it('drops a URL value that is not a variable option when custom values are disabled', async () => {
    const subscription = resourceVariable('subscription', 'kept-sub', false);
    const attacker = values('sub-', OVER_LIMIT).join(',');
    await openDashboard([subscription], `var-subscription=${encodeURIComponent(attacker)}`);

    expect(subscription.state.value).toEqual(['kept-sub']);
  });

  it('limits Resource Graph calls from a Resource Names variable fed by URL comma lists', async () => {
    const subscription = resourceVariable('subscription', 'kept-sub', true);
    const resourceGroup = resourceVariable('resourceGroup', 'kept-rg', true);
    const subs = values('sub-', OVER_LIMIT);
    const groups = values('rg-', OVER_LIMIT);
    const search = new URLSearchParams();
    subs.forEach((value) => search.append('var-subscription', value));
    groups.forEach((value) => search.append('var-resourceGroup', value));

    await openDashboard([subscription, resourceGroup], search.toString());
    const ds = new Datasource(createMockInstanceSetttings());
    const tracker = trackResourceGraphCalls(ds);
    await lastValueFrom(
      ds.variables.query({
        targets: [
          {
            refId: 'A',
            queryType: AzureQueryType.ResourceNamesQuery,
            subscription: '$subscription',
            resourceGroup: '$resourceGroup',
            namespace: 'Microsoft.Compute/virtualMachines',
            region: 'eastus',
          } as AzureMonitorQuery,
        ],
      } as DataQueryRequest<AzureMonitorQuery>)
    );

    expect(tracker.maxInFlight()).toBeLessThanOrEqual(MAX_CONCURRENT_AZURE_CALLS);
    expect(tracker.calls()).toBeLessThanOrEqual(MAX_AZURE_CALLS_PER_EXPANSION);
    expect(tracker.calls()).toBeGreaterThan(1);
  });

  it('limits Resource Graph calls when two multi-value fields are expanded together', async () => {
    const subscription = resourceVariable('subscription', 'kept-sub', true);
    const resourceGroup = resourceVariable('resourceGroup', 'kept-rg', true);
    await openDashboard([subscription, resourceGroup], '');
    subscription.changeValueTo(values('sub-', OVER_LIMIT), values('sub-', OVER_LIMIT));
    resourceGroup.changeValueTo(values('rg-', OVER_LIMIT), values('rg-', OVER_LIMIT));

    const ds = new Datasource(createMockInstanceSetttings());
    const tracker = trackResourceGraphCalls(ds);
    await ds.azureResourceGraphDatasource.getResourceNames({
      subscriptionId: '$subscription',
      resourceGroup: '$resourceGroup',
      metricNamespace: 'Microsoft.Compute/virtualMachines',
      region: 'eastus',
    });

    expect(tracker.maxInFlight()).toBeLessThanOrEqual(MAX_CONCURRENT_AZURE_CALLS);
    expect(tracker.calls()).toBeLessThanOrEqual(MAX_AZURE_CALLS_PER_EXPANSION);
  });

  it('limits Resource Graph calls when a metric namespace variable expands', async () => {
    const subscription = resourceVariable('subscription', 'kept-sub', true);
    await openDashboard([subscription], '');
    subscription.changeValueTo(values('sub-', OVER_LIMIT), values('sub-', OVER_LIMIT));

    const ds = new Datasource(createMockInstanceSetttings());
    const tracker = trackResourceGraphCalls(ds);
    await ds.azureResourceGraphDatasource.getMetricNamespaces('/subscriptions/$subscription');

    expect(tracker.maxInFlight()).toBeLessThanOrEqual(MAX_CONCURRENT_AZURE_CALLS);
    expect(tracker.calls()).toBeLessThanOrEqual(MAX_AZURE_CALLS_PER_EXPANSION);
  });

  it('still issues one Resource Graph call per combination when that product is within the cap', async () => {
    const subscription = resourceVariable('subscription', 'sub-0', true);
    const resourceGroup = resourceVariable('resourceGroup', 'rg-0', true);
    await openDashboard([subscription, resourceGroup], '');
    subscription.changeValueTo(['sub-0', 'sub-1'], ['sub-0', 'sub-1']);
    resourceGroup.changeValueTo(['rg-0', 'rg-1'], ['rg-0', 'rg-1']);

    const ds = new Datasource(createMockInstanceSetttings());
    const tracker = trackResourceGraphCalls(ds);
    await ds.azureResourceGraphDatasource.getResourceNames({
      subscriptionId: '$subscription',
      resourceGroup: '$resourceGroup',
      metricNamespace: 'Microsoft.Compute/virtualMachines',
    });

    expect(tracker.calls()).toBe(4);
    expect(tracker.maxInFlight()).toBeLessThanOrEqual(MAX_CONCURRENT_AZURE_CALLS);
  });

  it('limits expanded resources on a custom-namespace metrics query', async () => {
    const resourceGroup = resourceVariable('resourceGroup', 'rg-0', true);
    const resourceName = resourceVariable('resourceName', 'vm-0', true);
    const dimension = resourceVariable('dimension', 'dim-0', true);
    await openDashboard([resourceGroup, resourceName, dimension], '');
    resourceGroup.changeValueTo(values('rg-', OVER_LIMIT), values('rg-', OVER_LIMIT));
    resourceName.changeValueTo(values('vm-', OVER_LIMIT), values('vm-', OVER_LIMIT));
    dimension.changeValueTo(values('dim-', OVER_LIMIT), values('dim-', OVER_LIMIT));

    const ds = new Datasource(createMockInstanceSetttings());
    const templated = ds.azureMonitorDatasource.applyTemplateVariables(
      createMockQuery({
        azureMonitor: {
          customNamespace: 'custom/namespace',
          metricNamespace: 'Microsoft.Compute/virtualMachines',
          metricName: 'Requests',
          aggregation: 'Average',
          resources: [{ resourceGroup: '$resourceGroup', resourceName: '$resourceName' }],
          dimensionFilters: [{ dimension: 'EntityName', operator: 'eq', filters: ['$dimension'] }],
        },
      }),
      {}
    );

    expect(templated.azureMonitor?.resources?.length ?? 0).toBeLessThanOrEqual(MAX_AZURE_CALLS_PER_EXPANSION);
    expect(templated.azureMonitor?.resources?.length ?? 0).toBeGreaterThan(0);
  });

  it('limits dimension-filter values expanded from one multi-value variable', async () => {
    const dimension = resourceVariable('dimension', 'dim-0', true);
    await openDashboard([dimension], '');
    dimension.changeValueTo(values('dim-', OVER_LIMIT), values('dim-', OVER_LIMIT));

    const ds = new Datasource(createMockInstanceSetttings());
    const templated = ds.azureMonitorDatasource.applyTemplateVariables(
      createMockQuery({
        azureMonitor: {
          dimensionFilters: [{ dimension: 'EntityName', operator: 'eq', filters: ['$dimension'] }],
        },
      }),
      {}
    );

    const filters = templated.azureMonitor?.dimensionFilters?.[0]?.filters ?? [];
    expect(filters.length).toBeLessThanOrEqual(MAX_AZURE_CALLS_PER_EXPANSION);
    expect(filters.length).toBeGreaterThan(0);
  });

  it('keeps a two-by-two resource expansion that is inside the cap', async () => {
    const resourceGroup = resourceVariable('resourceGroup', 'rg-0', true);
    const resourceName = resourceVariable('resourceName', 'vm-0', true);
    await openDashboard([resourceGroup, resourceName], '');
    resourceGroup.changeValueTo(['rg-0', 'rg-1'], ['rg-0', 'rg-1']);
    resourceName.changeValueTo(['vm-0', 'vm-1'], ['vm-0', 'vm-1']);

    const ds = new Datasource(createMockInstanceSetttings());
    const templated = ds.azureMonitorDatasource.applyTemplateVariables(
      createMockQuery({
        azureMonitor: {
          customNamespace: 'custom/namespace',
          resources: [{ resourceGroup: '$resourceGroup', resourceName: '$resourceName' }],
        },
      }),
      {}
    );

    expect(templated.azureMonitor?.resources).toEqual([
      { resourceGroup: 'rg-0', resourceName: 'vm-0' },
      { resourceGroup: 'rg-1', resourceName: 'vm-0' },
      { resourceGroup: 'rg-0', resourceName: 'vm-1' },
      { resourceGroup: 'rg-1', resourceName: 'vm-1' },
    ]);
  });
});
