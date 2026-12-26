import { http, HttpResponse } from 'msw';
import { getWrapper, renderHook, waitFor } from 'test/test-utils';

import { setBackendSrv } from '@grafana/runtime';
import server, { setupMockServer } from '@grafana/test-utils/server';
import { backendSrv } from 'app/core/services/backend_srv';

import { evaluateVariableNameCollision, useVariableNameCollisionCheck } from './useVariableNameCollisionCheck';
import { deriveVariableMetadataName } from './utils';

setBackendSrv(backendSrv);
setupMockServer();

describe('deriveVariableMetadataName', () => {
  it('returns the logical name for global scope', () => {
    expect(deriveVariableMetadataName('region')).toBe('region');
    expect(deriveVariableMetadataName('region', '')).toBe('region');
  });

  it('appends --folderUid for folder scope', () => {
    expect(deriveVariableMetadataName('region', 'folder-a')).toBe('region--folder-a');
  });
});

describe('evaluateVariableNameCollision', () => {
  it('reports nameTaken when getVariable returns a resource', () => {
    expect(
      evaluateVariableNameCollision({
        shouldQuery: true,
        isFetching: false,
        isDebouncing: false,
        data: { metadata: { name: 'region' } },
        error: undefined,
      })
    ).toEqual({ isChecking: false, nameTaken: true });
  });

  it('does not treat a 404 as taken', () => {
    expect(
      evaluateVariableNameCollision({
        shouldQuery: true,
        isFetching: false,
        isDebouncing: false,
        data: undefined,
        error: { status: 404 },
      })
    ).toEqual({ isChecking: false, nameTaken: false });
  });

  it('fails open on non-404 errors', () => {
    expect(
      evaluateVariableNameCollision({
        shouldQuery: true,
        isFetching: false,
        isDebouncing: false,
        data: undefined,
        error: { status: 500 },
      })
    ).toEqual({ isChecking: false, nameTaken: false });
  });

  it('is checking while the query is in flight', () => {
    expect(
      evaluateVariableNameCollision({
        shouldQuery: true,
        isFetching: true,
        isDebouncing: false,
        data: undefined,
        error: undefined,
      })
    ).toEqual({ isChecking: true, nameTaken: false });
  });

  it('is checking while the name is debouncing', () => {
    expect(
      evaluateVariableNameCollision({
        shouldQuery: false,
        isFetching: false,
        isDebouncing: true,
        data: undefined,
        error: undefined,
      })
    ).toEqual({ isChecking: true, nameTaken: false });
  });

  it('does not report taken when the query was skipped', () => {
    expect(
      evaluateVariableNameCollision({
        shouldQuery: false,
        isFetching: false,
        isDebouncing: false,
        data: { metadata: { name: 'region' } },
        error: undefined,
      })
    ).toEqual({ isChecking: false, nameTaken: false });
  });
});

describe('useVariableNameCollisionCheck', () => {
  let requestedPaths: string[] = [];
  const onRequest = ({ request }: { request: Request }) => {
    requestedPaths.push(new URL(request.url).pathname);
  };

  beforeEach(() => {
    requestedPaths = [];
    server.events.on('request:start', onRequest);
    server.use(
      http.get('/apis/dashboard.grafana.app/v2beta1/namespaces/:namespace/variables/:name', () =>
        HttpResponse.json({ message: 'not found' }, { status: 404 })
      )
    );
  });

  afterEach(() => {
    server.events.removeListener('request:start', onRequest);
  });

  it('only looks up names scoped to a valid folder UID', async () => {
    const wrapper = getWrapper({});
    const invalidScope = renderHook(() => useVariableNameCollisionCheck('query0', '../../logout'), { wrapper });
    renderHook(() => useVariableNameCollisionCheck('query0', 'folder-a'), { wrapper });

    await waitFor(() =>
      expect(requestedPaths).toEqual([
        '/apis/dashboard.grafana.app/v2beta1/namespaces/default/variables/query0--folder-a',
      ])
    );
    expect(invalidScope.result.current).toEqual({ isChecking: false, collisionError: undefined });
  });
});
