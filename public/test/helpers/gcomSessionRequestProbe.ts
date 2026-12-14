import { fromFetch } from 'rxjs/fetch';

import { setBackendSrv } from '@grafana/runtime';
import { appEvents } from 'app/core/app_events';
import { BackendSrv } from 'app/core/services/backend_srv';
import { contextSrv } from 'app/core/services/context_srv';

/**
 * Default Grafana document base: [server] root_url has an empty app sub URL,
 * and index.html sets <base href="/">. Relative API paths are resolved against
 * that base by the browser before the request is sent.
 */
export const GRAFANA_ROOT_BASE = 'http://localhost:3000/';

export type RecordedRequest = {
  input: string;
  credentials: RequestCredentials | undefined;
  pathname: string;
};

/**
 * Install the real BackendSrv fetch pipeline and record the URL the browser
 * would request. Network IO is stopped at fetch(); resolution uses the same
 * URL parser the browser uses for a relative request against the site root.
 */
export function installGcomSessionRequestProbe(): RecordedRequest[] {
  const recorded: RecordedRequest[] = [];

  const base = document.createElement('base');
  base.href = '/';
  document.head.appendChild(base);

  const fetchImpl = async (input: RequestInfo | URL, init?: RequestInit) => {
    const raw = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const pathname = new URL(raw, GRAFANA_ROOT_BASE).pathname;
    recorded.push({ input: raw, credentials: init?.credentials, pathname });

    const body = JSON.stringify({
      json: { title: 'Imported', schemaVersion: 39, panels: [], templating: { list: [] } },
      updatedAt: '2020-01-01T00:00:00Z',
      orgName: 'Example',
    });
    return new Response(body, {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };

  global.fetch = fetchImpl as typeof fetch;
  window.fetch = fetchImpl as typeof fetch;

  setBackendSrv(
    new BackendSrv({
      fromFetch,
      appEvents,
      contextSrv,
      logout: () => undefined,
    })
  );

  return recorded;
}

export function sessionBearingPathnames(recorded: RecordedRequest[]): string[] {
  return recorded
    .filter((request) => request.credentials === 'same-origin' || request.credentials === 'include')
    .map((request) => request.pathname);
}

/** Logout and active-organization changes performed by a same-origin GET. */
export function stateChangingPathnames(pathnames: string[]): string[] {
  return pathnames.filter((pathname) => pathname === '/logout' || pathname.startsWith('/profile/switch-org/'));
}
