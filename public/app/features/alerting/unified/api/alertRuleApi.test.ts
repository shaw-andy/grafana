import { configureStore } from '@reduxjs/toolkit';
import { waitFor } from '@testing-library/react';
import { of } from 'rxjs';
import { createFetchResponse } from 'test/helpers/createFetchResponse';

import { PromAlertingRuleState, type PromRuleGroupDTO, PromRuleType } from 'app/types/unified-alerting-dto';

import { mockDataSource } from '../mocks';
import { setupDataSources } from '../testSetup/datasources';
import { DataSourceType, GRAFANA_RULES_SOURCE_NAME } from '../utils/datasource';

import { PrometheusAPIFilters, alertRuleApi } from './alertRuleApi';
import { GRAFANA_RULER_CONFIG } from './featureDiscoveryApi';

const fetchMock = jest.fn();

jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  getBackendSrv: () => ({
    fetch: fetchMock,
  }),
}));

const createTestStore = () =>
  configureStore({
    reducer: {
      [alertRuleApi.reducerPath]: alertRuleApi.reducer,
    },
    middleware: (getDefaultMiddleware) => getDefaultMiddleware().concat(alertRuleApi.middleware),
  });

async function executePrometheusRuleNamespacesQuery(
  args: Partial<Parameters<typeof alertRuleApi.endpoints.prometheusRuleNamespaces.initiate>[0]> = {}
) {
  const store = createTestStore();
  await store.dispatch(
    alertRuleApi.endpoints.prometheusRuleNamespaces.initiate({
      ruleSourceName: GRAFANA_RULES_SOURCE_NAME,
      ...args,
    })
  );

  const [request] = fetchMock.mock.calls[fetchMock.mock.calls.length - 1] ?? [];
  return request;
}

describe('alertRuleApi', () => {
  describe('prometheusRuleNamespaces query parameters', () => {
    beforeEach(() => {
      fetchMock.mockReset();
      fetchMock.mockImplementation(() => of(createFetchResponse({ data: { groups: [] } })));
    });

    afterEach(() => {
      fetchMock.mockReset();
    });

    it('includes limit_alerts when value is zero', async () => {
      const request = await executePrometheusRuleNamespacesQuery({ limitAlerts: 0 });

      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(request.params?.[PrometheusAPIFilters.LimitAlerts]).toBe('0');
    });

    it('omits limit_alerts when value is undefined', async () => {
      const request = await executePrometheusRuleNamespacesQuery();

      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(request.params?.[PrometheusAPIFilters.LimitAlerts]).toBeUndefined();
    });

    it('includes limit_limit value', async () => {
      const request = await executePrometheusRuleNamespacesQuery({ limitAlerts: 25 });

      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(request.params?.[PrometheusAPIFilters.LimitAlerts]).toBe('25');
    });
  });

  describe('upsertRuleGroupForNamespace cache invalidation', () => {
    beforeEach(() => {
      fetchMock.mockReset();
      fetchMock.mockImplementation(() => of(createFetchResponse({ data: { groups: [] } })));
    });

    afterEach(() => {
      fetchMock.mockReset();
    });

    // Combined rule views (e.g. the panel alerts list) read through prometheusRuleNamespaces, which
    // provides CombinedAlertRule. Saving a group must invalidate that tag or the list stays stale
    // until the next poll — the create-from-panel drawer bug in the flag-off path.
    it('refetches combined rule queries after a group is saved', async () => {
      const store = createTestStore();

      // Count only the combined-rule GET requests. Counting *all* fetches would make this pass on the
      // mutation's own POST alone, so the test would still be green with the invalidation removed.
      const combinedRuleRequestCount = () =>
        fetchMock.mock.calls.filter(([request]) =>
          String(request?.url).includes(`api/prometheus/${GRAFANA_RULES_SOURCE_NAME}/api/v1/rules`)
        ).length;

      // Keep a combined-rule-backed query subscribed so invalidation can trigger a refetch.
      const querySubscription = store.dispatch(
        alertRuleApi.endpoints.prometheusRuleNamespaces.initiate({ ruleSourceName: GRAFANA_RULES_SOURCE_NAME })
      );
      await querySubscription;
      expect(combinedRuleRequestCount()).toBe(1);

      await store.dispatch(
        alertRuleApi.endpoints.upsertRuleGroupForNamespace.initiate({
          rulerConfig: GRAFANA_RULER_CONFIG,
          namespace: 'test-folder',
          payload: { name: 'test-group', rules: [] },
        })
      );

      await waitFor(() => {
        expect(combinedRuleRequestCount()).toBe(2);
      });

      // Unsubscribe before afterEach clears the mock implementation, so a late refetch can't fire
      // against a fetch mock that no longer returns an observable.
      querySubscription.unsubscribe();
    });
  });

  describe('grouping rule groups by file', () => {
    function ruleGroup(file: string, name: string): PromRuleGroupDTO {
      return {
        name,
        file,
        interval: 60,
        rules: [
          {
            name: `${name}-rule`,
            query: 'up == 0',
            health: 'ok',
            state: PromAlertingRuleState.Inactive,
            type: PromRuleType.Alerting,
            labels: {},
            annotations: {},
          },
        ],
      };
    }

    beforeEach(() => {
      setupDataSources(mockDataSource({ name: 'prometheus', uid: 'prometheus', type: DataSourceType.Prometheus }));
      fetchMock.mockReset();
    });

    afterEach(() => {
      fetchMock.mockReset();
    });

    it.each(['constructor', 'toString', '__proto__'])(
      'prometheusRulesByNamespace groups Grafana rules in folder %s',
      async (file) => {
        fetchMock.mockImplementation(() =>
          of(
            createFetchResponse({
              data: {
                groups: [ruleGroup('cpu-alerts', 'cpu'), ruleGroup(file, 'primary'), ruleGroup(file, 'secondary')],
              },
            })
          )
        );

        const store = createTestStore();
        const subscription = store.dispatch(alertRuleApi.endpoints.prometheusRulesByNamespace.initiate({}));
        const { data, isError } = await subscription;
        subscription.unsubscribe();

        expect(isError).toBe(false);
        expect(
          data?.map(({ name, dataSourceName, groups }) => [name, dataSourceName, groups.map((g) => g.name)])
        ).toEqual([
          ['cpu-alerts', GRAFANA_RULES_SOURCE_NAME, ['cpu']],
          [file, GRAFANA_RULES_SOURCE_NAME, ['primary', 'secondary']],
        ]);
      }
    );

    it.each(['constructor', 'toString', '__proto__'])(
      'prometheusRuleNamespaces groups data source rules in file %s',
      async (file) => {
        fetchMock.mockImplementation(() =>
          of(
            createFetchResponse({
              data: {
                groups: [ruleGroup('cpu-alerts', 'cpu'), ruleGroup(file, 'primary'), ruleGroup(file, 'secondary')],
              },
            })
          )
        );

        const store = createTestStore();
        const subscription = store.dispatch(
          alertRuleApi.endpoints.prometheusRuleNamespaces.initiate({ ruleSourceName: 'prometheus' })
        );
        const { data, isError } = await subscription;
        subscription.unsubscribe();

        expect(isError).toBe(false);
        expect(
          data?.map(({ name, dataSourceName, groups }) => [name, dataSourceName, groups.map((g) => g.name)])
        ).toEqual([
          ['cpu-alerts', 'prometheus', ['cpu']],
          [file, 'prometheus', ['primary', 'secondary']],
        ]);
      }
    );
  });
});
