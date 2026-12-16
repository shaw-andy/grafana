import { Route, Routes } from 'react-router-dom-v5-compat';
import { render, waitFor } from 'test/test-utils';

import { setBackendSrv } from '@grafana/runtime';
import { backendSrv } from 'app/core/services/backend_srv';
import { configureStore } from 'app/store/configureStore';
import { AccessControlAction } from 'app/types/accessControl';

import SilenceViewPage from '../components/silences/SilenceViewPage';
import ExistingSilenceEditorPage from '../components/silences/SilencesEditor';
import { grantUserPermissions, mockDataSource } from '../mocks';
import { setupDataSources } from '../testSetup/datasources';
import { DataSourceType, GRAFANA_RULES_SOURCE_NAME } from '../utils/datasource';

import { alertSilencesApi } from './alertSilencesApi';

/**
 * Parent-directory segments the silence pages place in the alertmanager path.
 * Six `..` segments walk from `/api/alertmanager/grafana/api/v2/silence/` back to the site root.
 */
const TRAVERSAL_SILENCE_ID = `${'../'.repeat(6)}logout`;
/** Same id as it appears in the address bar: one path segment, slashes percent-encoded. */
const TRAVERSAL_SILENCE_SEGMENT = TRAVERSAL_SILENCE_ID.replace(/\//g, '%2F');

interface CapturedRequest {
  raw: string;
  pathname: string;
  method: string;
  credentials: RequestCredentials | undefined;
}

function rawRequestURL(input: RequestInfo | URL): string {
  if (input instanceof Request) {
    return input.url;
  }
  if (input instanceof URL) {
    return input.href;
  }
  return String(input);
}

function requestMethod(input: RequestInfo | URL, init?: RequestInit): string {
  if (init?.method) {
    return init.method.toUpperCase();
  }
  if (input instanceof Request) {
    return input.method.toUpperCase();
  }
  return 'GET';
}

function requestCredentials(input: RequestInfo | URL, init?: RequestInit): RequestCredentials | undefined {
  if (init?.credentials) {
    return init.credentials;
  }
  if (input instanceof Request) {
    return input.credentials;
  }
  return undefined;
}

/**
 * Records the URL the browser would request. Grafana's client hands fetch a relative
 * path, and the document base (`<base href="/">` in the app shell) is the resolution base.
 */
function installFetchRecorder() {
  const base = document.createElement('base');
  base.href = '/';
  document.head.appendChild(base);

  const captured: CapturedRequest[] = [];
  const previousFetch = globalThis.fetch;
  globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const raw = rawRequestURL(input);
    const resolved = new URL(raw, document.baseURI);
    captured.push({
      raw,
      pathname: resolved.pathname,
      method: requestMethod(input, init),
      credentials: requestCredentials(input, init),
    });
    return new Response(JSON.stringify({ message: 'not found' }), {
      status: 404,
      headers: { 'content-type': 'application/json' },
    });
  };

  return {
    captured,
    restore() {
      globalThis.fetch = previousFetch;
      base.remove();
    },
  };
}

/**
 * Credentialed silence requests whose resolved path is outside the alertmanager API.
 * A parent-directory id resolves to `/logout`, which is the session-ending request.
 */
function requestsThatLeaveAlertmanager(captured: CapturedRequest[]): CapturedRequest[] {
  return captured.filter((request) => {
    const sendsSessionCookie = request.credentials === 'same-origin' || request.credentials === 'include';
    if (!sendsSessionCookie) {
      return false;
    }
    const isLogout = request.pathname === '/logout' || request.pathname.startsWith('/logout/');
    const isSilenceRequest = request.raw.includes('/v2/silence');
    const staysInAlertmanagerApi = request.pathname.startsWith('/api/alertmanager/');
    return isLogout || (isSilenceRequest && !staysInAlertmanagerApi);
  });
}

describe('silence id path traversal', () => {
  let recorder: ReturnType<typeof installFetchRecorder>;

  beforeEach(() => {
    setBackendSrv(backendSrv);
    recorder = installFetchRecorder();
    setupDataSources(
      mockDataSource({
        name: GRAFANA_RULES_SOURCE_NAME,
        type: DataSourceType.Alertmanager,
        uid: GRAFANA_RULES_SOURCE_NAME,
      })
    );
    // Built-in Viewer role includes alerting instances read, which is enough to open the view route.
    grantUserPermissions([AccessControlAction.AlertingInstanceRead]);
  });

  afterEach(() => {
    recorder.restore();
  });

  it('does not request logout when the edit page opens a silence id with parent-directory segments', async () => {
    render(
      <Routes>
        <Route path="/alerting/silence/:id/edit" element={<ExistingSilenceEditorPage />} />
      </Routes>,
      { historyOptions: { initialEntries: [`/alerting/silence/${TRAVERSAL_SILENCE_SEGMENT}/edit`] } }
    );

    await waitForSilenceRequestOrTerminalUi(recorder.captured);

    expect(requestsThatLeaveAlertmanager(recorder.captured)).toEqual([]);
  });

  it('does not request logout when the view page opens a silence id with parent-directory segments', async () => {
    render(
      <Routes>
        <Route path="/alerting/silence/:id/view" element={<SilenceViewPage />} />
      </Routes>,
      { historyOptions: { initialEntries: [`/alerting/silence/${TRAVERSAL_SILENCE_SEGMENT}/view`] } }
    );

    await waitForSilenceRequestOrTerminalUi(recorder.captured);

    expect(requestsThatLeaveAlertmanager(recorder.captured)).toEqual([]);
  });

  it('does not let getSilence turn a parent-directory id into a credentialed request outside the alertmanager API', async () => {
    const store = configureStore();
    await store.dispatch(
      alertSilencesApi.endpoints.getSilence.initiate({
        datasourceUid: GRAFANA_RULES_SOURCE_NAME,
        id: TRAVERSAL_SILENCE_ID,
        ruleMetadata: true,
        accessControl: true,
      })
    );

    expect(requestsThatLeaveAlertmanager(recorder.captured)).toEqual([]);
  });

  it('does not let expireSilence turn a parent-directory id into a credentialed request outside the alertmanager API', async () => {
    const store = configureStore();
    await store.dispatch(
      alertSilencesApi.endpoints.expireSilence.initiate({
        datasourceUid: GRAFANA_RULES_SOURCE_NAME,
        silenceId: TRAVERSAL_SILENCE_ID,
      })
    );

    expect(requestsThatLeaveAlertmanager(recorder.captured)).toEqual([]);
  });
});

async function waitForSilenceRequestOrTerminalUi(captured: CapturedRequest[]) {
  await waitFor(() => {
    const sawSilenceRequest = captured.some((request) => request.raw.includes('/v2/silence'));
    const text = document.body.textContent ?? '';
    const sawTerminalUi = document.querySelector('[role="alert"]') != null || /not found|permission|invalid/i.test(text);
    expect(sawSilenceRequest || sawTerminalUi).toBe(true);
  });
}
