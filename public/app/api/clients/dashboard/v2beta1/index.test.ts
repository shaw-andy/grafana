import { configureStore } from '@reduxjs/toolkit';
import { http, HttpResponse } from 'msw';

import { setBackendSrv } from '@grafana/runtime';
import server, { setupMockServer } from '@grafana/test-utils/server';
import { backendSrv } from 'app/core/services/backend_srv';

import { type UpdateVariableApiArg, type Variable, dashboardAPIv2beta1 } from './index';

setBackendSrv(backendSrv);
setupMockServer();

const createTestStore = () =>
  configureStore({
    reducer: {
      [dashboardAPIv2beta1.reducerPath]: dashboardAPIv2beta1.reducer,
    },
    // Same checks as the app store (app/store/configureStore), which stores request errors as Error instances.
    middleware: (getDefaultMiddleware) =>
      getDefaultMiddleware({ serializableCheck: false, immutableCheck: false }).concat(dashboardAPIv2beta1.middleware),
  });

describe('dashboardAPIv2beta1 variable cache invalidation', () => {
  it('does not refetch an active getVariable subscription after deleting that variable', async () => {
    const store = createTestStore();
    const variableQueryArg = { name: 'region' };

    const getVariableSpy = jest.fn();
    const deleteVariableSpy = jest.fn();
    server.use(
      http.get('/apis/dashboard.grafana.app/v2beta1/namespaces/:namespace/variables/region', () => {
        getVariableSpy();
        return HttpResponse.json({ metadata: { name: 'region' } });
      }),
      http.delete('/apis/dashboard.grafana.app/v2beta1/namespaces/:namespace/variables/region', () => {
        deleteVariableSpy();
        return HttpResponse.json({});
      })
    );

    const subscription = store.dispatch(dashboardAPIv2beta1.endpoints.getVariable.initiate(variableQueryArg));
    await subscription;
    await store.dispatch(dashboardAPIv2beta1.endpoints.deleteVariable.initiate({ name: 'region' }));

    expect(getVariableSpy).toHaveBeenCalledTimes(1);
    expect(deleteVariableSpy).toHaveBeenCalledTimes(1);

    subscription.unsubscribe();
  });
});

describe('dashboardAPIv2beta1 variable name in the request path', () => {
  const variablesPath = '/apis/dashboard.grafana.app/v2beta1/namespaces/default/variables';
  const operations = ['get', 'replace', 'delete', 'update'] as const;
  let requestedPaths: string[] = [];
  const onRequest = ({ request }: { request: Request }) => {
    requestedPaths.push(new URL(request.url).pathname);
  };

  beforeEach(() => {
    requestedPaths = [];
    server.events.on('request:start', onRequest);
    server.use(
      http.all('/apis/dashboard.grafana.app/v2beta1/namespaces/:namespace/variables/:name', () =>
        HttpResponse.json({ metadata: {} })
      )
    );
  });

  afterEach(() => {
    server.events.removeListener('request:start', onRequest);
  });

  async function requestVariable(operation: (typeof operations)[number], name: string) {
    const store = createTestStore();
    const variable: Variable = { metadata: {}, spec: {} };
    const patch: UpdateVariableApiArg['patch'] = {};
    const action =
      operation === 'get'
        ? dashboardAPIv2beta1.endpoints.getVariable.initiate({ name })
        : operation === 'replace'
          ? dashboardAPIv2beta1.endpoints.replaceVariable.initiate({ name, variable })
          : operation === 'delete'
            ? dashboardAPIv2beta1.endpoints.deleteVariable.initiate({ name })
            : dashboardAPIv2beta1.endpoints.updateVariable.initiate({ name, patch });
    const request = store.dispatch(action);
    const result = await request;
    if ('unsubscribe' in request) {
      request.unsubscribe();
    }
    return result;
  }

  it.each(operations)('keeps a name containing "/" in a single path segment for %s', async (operation) => {
    await requestVariable(operation, 'region--team/a');

    expect(requestedPaths).toEqual([`${variablesPath}/region--team%2Fa`]);
  });

  it.each(operations)('does not send a %s request for a name with parent-directory segments', async (operation) => {
    const result = await requestVariable(operation, `query0--${'../'.repeat(12)}logout`);
    await requestVariable(operation, '..');

    expect(result.error).toBeDefined();
    expect(requestedPaths).toEqual([]);
  });
});
