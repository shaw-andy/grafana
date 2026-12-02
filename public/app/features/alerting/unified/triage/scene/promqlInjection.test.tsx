import { of } from 'rxjs';

import { type DataSourceApi, type DataSourceRef, FieldType, LoadingState } from '@grafana/data';
import { getPanelPlugin } from '@grafana/data/test';
import { type DataSourceSrv, config, setDataSourceSrv, setPluginImportUtils, setRunRequest } from '@grafana/runtime';
import { UrlSyncContextProvider } from '@grafana/scenes';

import { render, screen, waitFor } from '../../../../../../test/test-utils';

const DATASOURCE_UID = 'state-history-prom';

// constants.ts reads the state-history datasource at module load. Set it before the dynamic import below.
config.unifiedAlerting = {
  ...config.unifiedAlerting,
  stateHistory: {
    ...config.unifiedAlerting?.stateHistory,
    prometheusTargetDatasourceUID: DATASOURCE_UID,
    prometheusMetricName: 'GRAFANA_ALERTS',
  },
};

// The summary chart mounts a real panel. The queries under test are issued before that panel draws.
jest.mock('@grafana/scenes-react', () => ({
  ...jest.requireActual('@grafana/scenes-react'),
  VizPanel: () => null,
}));

setPluginImportUtils({
  importPanelPlugin: () => Promise.resolve(getPanelPlugin({})),
  getPanelPluginFromCache: () => undefined,
});

const runRequest = jest.fn();

function badgeFrame() {
  return {
    refId: 'B',
    length: 1,
    fields: [
      { name: 'Time', type: FieldType.time, values: [1_700_000_000_000], config: {} },
      { name: 'alertname', type: FieldType.string, values: ['HighCPU'], config: {} },
      { name: 'grafana_folder', type: FieldType.string, values: ['Folder'], config: {} },
      { name: 'grafana_rule_uid', type: FieldType.string, values: ['rule-1'], config: {} },
      { name: 'alertstate', type: FieldType.string, values: ['firing'], config: {} },
      { name: 'team', type: FieldType.string, values: ['prod'], config: {} },
      { name: 'Value', type: FieldType.number, values: [1], config: {} },
    ],
  };
}

setRunRequest(runRequest);
setDataSourceSrv({
  get: async () =>
    ({
      uid: DATASOURCE_UID,
      type: 'prometheus',
      name: 'state-history',
      interval: '1m',
      meta: {},
      getRef: () => ({ type: 'prometheus', uid: DATASOURCE_UID }),
    }) as unknown as DataSourceApi,
  getInstanceSettings: () => ({ uid: DATASOURCE_UID }),
} as unknown as DataSourceSrv);

function issuedExpressions(): string[] {
  return runRequest.mock.calls.flatMap((call) => {
    const request = call[1] as { targets?: Array<{ expr?: string }> } | undefined;
    return (request?.targets ?? []).map((target) => target.expr ?? '');
  });
}

function uniqueExpressions(): string[] {
  return [...new Set(issuedExpressions())].sort();
}

function issuedDatasourceUids(): Array<string | undefined> {
  return runRequest.mock.calls.flatMap((call) => {
    const request = call[1] as { targets?: Array<{ datasource?: DataSourceRef }> } | undefined;
    return (request?.targets ?? []).map((target) => target.datasource?.uid);
  });
}

const SAFE_COUNT_BY = 'alertname,grafana_folder,grafana_rule_uid,alertstate';

const UNIQUE_ALERTS =
  'last_over_time(GRAFANA_ALERTS{alertstate="firing"}[$__range]) or ' +
  '(last_over_time(GRAFANA_ALERTS{alertstate="pending"}[$__range]) ' +
  'unless ignoring(alertstate, grafana_alertstate) ' +
  'last_over_time(GRAFANA_ALERTS{alertstate="firing"}[$__range]))';

const UNIQUE_ENVIRONMENT_ALERTS =
  'last_over_time(GRAFANA_ALERTS{environment="stg",alertstate="firing"}[$__range]) or ' +
  '(last_over_time(GRAFANA_ALERTS{environment="stg",alertstate="pending"}[$__range]) ' +
  'unless ignoring(alertstate, grafana_alertstate) ' +
  'last_over_time(GRAFANA_ALERTS{environment="stg",alertstate="firing"}[$__range]))';

function alertsPageSearch(filters: string[]): string {
  const params = new URLSearchParams();
  for (const filter of filters) {
    params.append('var-filters', filter);
  }
  return `/alerting/alerts?${params.toString()}`;
}

function collapsedGroupToggles(): HTMLElement[] {
  return screen
    .getAllByRole('button', { name: 'Toggle group' })
    .filter((button) => button.querySelector('[data-testid="icon-angle-right"]'));
}

async function renderAlertsPage(filters: string[]) {
  const { triageScene } = await import('./TriageScene');
  const scene = triageScene.clone();
  const view = render(
    <UrlSyncContextProvider scene={scene} updateUrlOnInit={true} createBrowserHistorySteps={true}>
      <scene.Component model={scene} />
    </UrlSyncContextProvider>,
    { historyOptions: { initialEntries: [alertsPageSearch(filters)] } }
  );
  return view;
}

describe('alert activity PromQL built from the page address', () => {
  beforeEach(() => {
    runRequest.mockClear();
    runRequest.mockImplementation(() =>
      of({
        state: LoadingState.Done,
        series: [badgeFrame()],
        timeRange: { from: 0, to: 1, raw: { from: 'now-15m', to: 'now' } },
      })
    );
  });

  it('groups by label names from the address and ignores every other group-by key', async () => {
    // foo) (count(up)) ... closes count-by and aggregates `up`.
    // foo)__gfc__up is unescaped to foo),up before it is interpolated.
    // foo__gfp__bar is unescaped to foo|bar. service:name is a metric name, not a label name.
    await renderAlertsPage([
      'foo) (count(up)) or count by (bar|groupBy',
      'foo)__gfc__up|groupBy',
      'foo__gfp__bar|groupBy',
      'service:name|groupBy',
      'team|groupBy',
    ]);

    const range = `count by (${SAFE_COUNT_BY},team) (GRAFANA_ALERTS{})`;
    const instant = `count by (${SAFE_COUNT_BY},team) (${UNIQUE_ALERTS})`;
    const summary = 'count by (alertstate) (GRAFANA_ALERTS{})';
    const summaryInstances = `count by (alertstate) (${UNIQUE_ALERTS})`;

    await waitFor(() => {
      expect(uniqueExpressions()).toEqual([summary, summaryInstances, range, instant].sort());
    });

    expect(issuedDatasourceUids()).toEqual(issuedExpressions().map(() => DATASOURCE_UID));
  });

  it('keeps a label-name filter from the address and ignores a filter key that breaks out of the selector', async () => {
    await renderAlertsPage(['} or up or GRAFANA_ALERTS{alertname|=|x', 'environment|=|stg']);

    const range = `count by (${SAFE_COUNT_BY}) (GRAFANA_ALERTS{environment="stg"})`;
    const instant = `count by (${SAFE_COUNT_BY}) (${UNIQUE_ENVIRONMENT_ALERTS})`;
    const summary = 'count by (alertstate) (GRAFANA_ALERTS{environment="stg"})';
    const summaryInstances = `count by (alertstate) (${UNIQUE_ENVIRONMENT_ALERTS})`;

    await waitFor(() => {
      expect(uniqueExpressions()).toEqual([summary, summaryInstances, range, instant].sort());
    });

    expect(issuedDatasourceUids()).toEqual(issuedExpressions().map(() => DATASOURCE_UID));
  });

  it('does not copy a non-label group-by key into the instance query for an expanded row', async () => {
    const { user } = await renderAlertsPage(['foo) (count(up)) or count by (bar|groupBy', 'team|groupBy']);

    await waitFor(() => {
      expect(collapsedGroupToggles().length).toBeGreaterThan(0);
    });

    for (let step = 0; step < 6; step++) {
      const next = collapsedGroupToggles()[0];
      if (!next) {
        break;
      }
      await user.click(next);
    }

    const instance =
      'count without (alertname, grafana_alertstate, grafana_folder, grafana_rule_uid) ' +
      '(GRAFANA_ALERTS{grafana_rule_uid="rule-1",team="prod"})';

    await waitFor(() => {
      expect(issuedExpressions().some((expr) => expr.includes('count without'))).toBe(true);
    });

    expect(issuedExpressions().filter((expr) => expr.includes('count without'))).toEqual([instance]);
  });
});
