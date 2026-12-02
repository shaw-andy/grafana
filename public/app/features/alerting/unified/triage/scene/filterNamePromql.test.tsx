import { of } from 'rxjs';

import {
  DataSourceApi,
  type DataQueryRequest,
  type DataQueryResponse,
  type DataSourceInstanceSettings,
  type TestDataSourceResponse,
} from '@grafana/data';
import { type DataSourceSrv, config, setDataSourceSrv, setRunRequest } from '@grafana/runtime';
import {
  type AdHocFiltersVariable,
  EmbeddedScene,
  SceneQueryRunner,
  SceneReactObject,
  SceneTimeRange,
  SceneVariableSet,
} from '@grafana/scenes';
import { EmbeddedSceneWithContext } from '@grafana/scenes-react';
import { render, waitFor } from '@testing-library/react';

import { prometheusExpressionBuilder } from './expressionBuilder';

const DATASOURCE_UID = 'state-history-prom';

// constants.ts reads the state-history datasource at import time. Set it before the dynamic imports below.
config.unifiedAlerting = {
  ...config.unifiedAlerting,
  stateHistory: {
    ...config.unifiedAlerting?.stateHistory,
    prometheusTargetDatasourceUID: DATASOURCE_UID,
    prometheusMetricName: 'GRAFANA_ALERTS',
  },
};

const metadataRequest = jest.fn(async () => ({ data: { data: [] } }));
const runRequest = jest.fn().mockReturnValue(of({ data: [], state: 'Done', series: [], timeRange: {} }));

class FakePrometheusDatasource extends DataSourceApi {
  metadataRequest = metadataRequest;

  constructor() {
    super({
      name: 'state-history',
      type: 'prometheus',
      uid: DATASOURCE_UID,
      jsonData: {},
    } as DataSourceInstanceSettings);
  }

  query(_request: DataQueryRequest): Promise<DataQueryResponse> {
    return Promise.resolve({ data: [] });
  }

  testDatasource(): Promise<TestDataSourceResponse> {
    return Promise.resolve({ status: 'success', message: 'ok' });
  }
}

const fakeDatasource = new FakePrometheusDatasource();

setRunRequest(runRequest);
setDataSourceSrv({
  get: async () => fakeDatasource,
  getInstanceSettings: () => ({ uid: DATASOURCE_UID, type: 'prometheus', name: 'state-history' }),
} as unknown as DataSourceSrv);

const SAFE_WITH_ALERTNAME = 'GRAFANA_ALERTS{alertname="HighCPU"}';
const SAFE_UNIQUE =
  'last_over_time(GRAFANA_ALERTS{alertname="HighCPU",alertstate="firing"}[$__range]) or ' +
  '(last_over_time(GRAFANA_ALERTS{alertname="HighCPU",alertstate="pending"}[$__range]) ' +
  'unless ignoring(alertstate, grafana_alertstate) ' +
  'last_over_time(GRAFANA_ALERTS{alertname="HighCPU",alertstate="firing"}[$__range]))';
const SAFE_COUNT_BY = 'alertname,grafana_folder,grafana_rule_uid,alertstate';

/**
 * The activity page stores each filter as `key|operator|value` in `var-filters`.
 * Round-trip through URLSearchParams the way scenes reads `location.search`.
 */
function applyActivityFilterUrl(variable: AdHocFiltersVariable, rawValues: string[]) {
  const params = new URLSearchParams();
  for (const value of rawValues) {
    params.append('var-filters', value);
  }
  const urlSync = variable.urlSync;
  if (!urlSync) {
    throw new Error('filters variable has no URL sync handler');
  }
  urlSync.updateFromUrl({ 'var-filters': params.getAll('var-filters') });
}

async function loadActivityFiltersVariable(): Promise<AdHocFiltersVariable> {
  const { triageScene } = await import('./TriageScene');
  const variable = triageScene.state.$variables?.getByName('filters')?.clone();
  if (!variable) {
    throw new Error('triage scene has no filters variable');
  }
  return variable as AdHocFiltersVariable;
}

describe('alert activity filter names', () => {
  beforeEach(() => {
    metadataRequest.mockClear();
    runRequest.mockClear();
  });

  it('keeps a crafted filter name inside the alert-history selector on every query the page runs', async () => {
    const {
      alertRuleInstancesQuery,
      getWorkbenchQueries,
      summaryChartQuery,
      summaryInstanceCountQuery,
      uniqueAlertInstancesQuery,
    } = await import('./queries');
    const { cleanAlertStateFilter } = await import('./utils');
    const { DEFAULT_FIELDS } = await import('../constants');
    const { isGroupByFilter } = await import('@grafana/scenes');

    const variable = await loadActivityFiltersVariable();
    // Label name closes the alert selector and opens `up{job="node"}`. A second filter is a real label.
    // The group-by entry closes `count by (` and selects `up` on its own.
    applyActivityFilterUrl(variable, ['} or up{job|=|node', 'alertname|=|HighCPU', 'x) (up) or count by (y|groupBy']);

    const filter = String(variable.getValue() ?? '');
    expect(prometheusExpressionBuilder(variable.state.filters.filter((f) => f.operator !== 'groupBy'))).toBe(filter);

    const groupByKeys = variable.state.filters
      .filter((f) => isGroupByFilter(f) && !f.dismissedGroupBy)
      .map((f) => f.key);
    const countBy = [...DEFAULT_FIELDS, ...groupByKeys].join(',');
    const [rangeQuery, instantQuery] = getWorkbenchQueries(countBy, filter);

    const scene = new EmbeddedScene({
      $timeRange: new SceneTimeRange({ from: 'now-15m', to: 'now' }),
      body: new SceneQueryRunner({
        datasource: { type: 'prometheus', uid: DATASOURCE_UID },
        queries: [rangeQuery],
      }),
    });
    scene.activate();
    scene.state.body?.activate();
    await new Promise((resolve) => setTimeout(resolve, 0));

    const request = runRequest.mock.calls.at(-1)?.[1];
    expect(request?.targets?.[0]?.expr).toBe(`count by (${SAFE_COUNT_BY}) (${SAFE_WITH_ALERTNAME})`);
    expect(request?.targets?.[0]?.datasource).toEqual({ type: 'prometheus', uid: DATASOURCE_UID });

    const chartFilter = cleanAlertStateFilter(filter);
    expect(summaryChartQuery(chartFilter).expr).toBe(`count by (alertstate) (${SAFE_WITH_ALERTNAME})`);

    expect(rangeQuery.expr).toBe(`count by (${SAFE_COUNT_BY}) (${SAFE_WITH_ALERTNAME})`);
    expect(rangeQuery.datasource).toEqual({ type: 'prometheus', uid: DATASOURCE_UID });
    expect(instantQuery.expr).toBe(`count by (${SAFE_COUNT_BY}) (${SAFE_UNIQUE})`);
    expect(summaryInstanceCountQuery(chartFilter).expr).toBe(`count by (alertstate) (${SAFE_UNIQUE})`);
    expect(uniqueAlertInstancesQuery(filter).expr).toBe(SAFE_UNIQUE);
    expect(alertRuleInstancesQuery('rule-1', filter, { 'x) (up) or count by (y': '1' }).expr).toBe(
      'count without (alertname, grafana_alertstate, grafana_folder, grafana_rule_uid) ' +
        '(GRAFANA_ALERTS{alertname="HighCPU",grafana_rule_uid="rule-1"})'
    );
  });

  it('drops a selector-breaking label name when the filter string is parsed again', async () => {
    const { summaryChartQuery } = await import('./queries');

    // This is the string the expression builder emits for the URL above. Quoting that name
    // does not help: the parser unquotes it and the selector writes it in front of the operator.
    const filter = '} or up{job="node",alertname="HighCPU"';

    expect(summaryChartQuery(filter).expr).toBe(`count by (alertstate) (${SAFE_WITH_ALERTNAME})`);
  });

  it('does not pass a selector-breaking filter name to the series API', async () => {
    const { useLabelsBreakdown } = await import('./useLabelsBreakdown');

    const variable = await loadActivityFiltersVariable();
    applyActivityFilterUrl(variable, ['} or up{job|=|node', 'alertname|=|HighCPU']);

    function SeriesProbe() {
      useLabelsBreakdown();
      return null;
    }

    const scene = new EmbeddedSceneWithContext({
      $timeRange: new SceneTimeRange({ from: 'now-15m', to: 'now' }),
      $variables: new SceneVariableSet({ variables: [variable] }),
      body: new SceneReactObject({ component: SeriesProbe }),
    });

    render(<scene.Component model={scene} />);

    await waitFor(() => {
      expect(metadataRequest).toHaveBeenCalled();
    });

    const selectors = metadataRequest.mock.calls.map((call) => call[1]?.['match[]']);
    expect(selectors.length).toBeGreaterThan(0);
    expect(selectors).toEqual(selectors.map(() => 'GRAFANA_ALERTS{alertstate=~"firing|pending",alertname="HighCPU"}'));
  });
});
