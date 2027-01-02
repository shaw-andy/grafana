import { fromFetch } from 'rxjs/fetch';

import { type BackendSrv, setBackendSrv } from '@grafana/runtime';
import { type appEvents } from 'app/core/app_events';
import { BackendSrv as BackendSrvImpl, backendSrv } from 'app/core/services/backend_srv';
import { type ContextSrv } from 'app/core/services/context_srv';

// Session-changing routes registered in pkg/api/api.go.
const SESSION_ROUTE = /^\/logout$|^\/profile\/switch-org\/\d+$|^\/api\/user\/using\/\d+$/;

export const ORG_SWITCH_POST_PLUGIN_ID = '../user/using/2?';
export const LOGOUT_PLUGIN_ID = '../../logout?';
export const ORG_SWITCH_GET_PLUGIN_ID = '../../profile/switch-org/2?';
export const GNET_LOGOUT_PLUGIN_ID = '../../../logout?';

export interface CapturedRequest {
  method: string;
  credentials: RequestCredentials;
  pathname: string;
}

export interface RequestCapture {
  captured: CapturedRequest[];
  restore: () => void;
}

/**
 * Installs the real BackendSrv and records the path each fetch resolves to,
 * the same way the browser resolves relative URLs against the document base.
 */
export function installRequestCapture(): RequestCapture {
  const captured: CapturedRequest[] = [];
  const previousFetch = global.fetch;

  global.fetch = jest.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const rawUrl = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const method = (
      init?.method ?? (typeof input !== 'string' && !(input instanceof URL) ? input.method : 'GET')
    ).toUpperCase();
    captured.push({
      method,
      credentials: init?.credentials ?? 'same-origin',
      pathname: new URL(rawUrl, document.baseURI).pathname,
    });
    return new Response(JSON.stringify([]), { status: 200, headers: { 'content-type': 'application/json' } });
  }) as typeof fetch;

  const events = { emit: jest.fn(), publish: jest.fn() } as unknown as typeof appEvents;
  setBackendSrv(
    new BackendSrvImpl({
      fromFetch,
      appEvents: events,
      contextSrv: { user: { isSignedIn: true, orgId: 1 } } as ContextSrv,
      logout: jest.fn(),
    }) as unknown as BackendSrv
  );

  return {
    captured,
    restore() {
      global.fetch = previousFetch;
      setBackendSrv(backendSrv);
    },
  };
}

export function sessionRoutes(captured: CapturedRequest[]): string[] {
  return captured
    .filter((request) => SESSION_ROUTE.test(request.pathname))
    .map((request) => `${request.method} ${request.pathname}`);
}
