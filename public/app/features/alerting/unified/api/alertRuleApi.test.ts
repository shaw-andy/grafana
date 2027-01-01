import { configureStore } from '@reduxjs/toolkit';
import { waitFor } from '@testing-library/react';
import { of } from 'rxjs';
import { createFetchResponse } from 'test/helpers/createFetchResponse';

import { GRAFANA_RULES_SOURCE_NAME } from '../utils/datasource';

import { PrometheusAPIFilters, alertRuleApi } from './alertRuleApi';
import { GRAFANA_RULER_CONFIG } from './featureDiscoveryApi';
import { MAX_GRAFANA_ALERTS_PER_RULE } from './prometheus';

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

async function executePrometheusRulesByNamespaceQuery(
  args: Partial<Parameters<typeof alertRuleApi.endpoints.prometheusRulesByNamespace.initiate>[0]> = {}
) {
  const store = createTestStore();
  await store.dispatch(alertRuleApi.endpoints.prometheusRulesByNamespace.initiate(args));

  const [request] = fetchMock.mock.calls[fetchMock.mock.calls.length - 1] ?? [];
  return request;
}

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

  describe('prometheusRulesByNamespace', () => {
    beforeEach(() => {
      fetchMock.mockReset();
      fetchMock.mockImplementation(() => of(createFetchResponse({ data: { groups: [] } })));
    });

    afterEach(() => {
      fetchMock.mockReset();
    });

    it.each([
      [undefined, String(MAX_GRAFANA_ALERTS_PER_RULE)],
      [0, '0'],
      [15, '15'],
    ])('sends limit_alerts=%s as %s', async (limitAlerts, expected) => {
      const request = await executePrometheusRulesByNamespaceQuery({ limitAlerts });

      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(request.params?.[PrometheusAPIFilters.LimitAlerts]).toBe(expected);
    });

    it('follows groupNextToken until every group is fetched', async () => {
      fetchMock
        .mockImplementationOnce(() =>
          of(
            createFetchResponse({
              data: { groups: [{ name: 'group-1', file: 'folder', rules: [] }], groupNextToken: 'next' },
            })
          )
        )
        .mockImplementationOnce(() =>
          of(createFetchResponse({ data: { groups: [{ name: 'group-2', file: 'folder', rules: [] }] } }))
        );

      const store = createTestStore();
      const result = await store.dispatch(alertRuleApi.endpoints.prometheusRulesByNamespace.initiate({}));

      expect(fetchMock).toHaveBeenCalledTimes(2);
      expect(fetchMock.mock.calls[1][0].params.group_next_token).toBe('next');
      expect(result.data?.[0].groups.map((group) => group.name)).toEqual(['group-1', 'group-2']);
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
});
