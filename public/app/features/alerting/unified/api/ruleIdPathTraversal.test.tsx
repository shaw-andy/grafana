import { Route, Routes } from 'react-router-dom-v5-compat';
import { render, screen, waitFor } from 'test/test-utils';

import { OrgRole } from '@grafana/data';
import { setBackendSrv } from '@grafana/runtime';
import { backendSrv } from 'app/core/services/backend_srv';
import { contextSrv } from 'app/core/services/context_srv';
import { getAlertingRoutes } from 'app/features/alerting/routes';
import GrafanaModifyExport from 'app/features/alerting/unified/components/export/GrafanaModifyExport';
import { configureStore } from 'app/store/configureStore';
import { AccessControlAction } from 'app/types/accessControl';
import { type PostableRulerRuleGroupDTO } from 'app/types/unified-alerting-dto';

import { alertRuleApi } from './alertRuleApi';

jest.mock('app/core/components/AppChrome/AppChromeUpdate', () => ({
  AppChromeUpdate: ({ actions }: { actions: React.ReactNode }) => <div>{actions}</div>,
}));

/**
 * Parent-directory segments as they appear in the link the victim opens.
 * The route param keeps them percent-encoded until the router substitutes a slash.
 */
const encodedTraversalId = `${'..%2F'.repeat(10)}logout`;

/** The same id after the router turns each %2F into a slash. */
const decodedTraversalId = `${'../'.repeat(10)}logout`;

type CapturedRequest = {
  target: string;
  credentials: RequestCredentials | undefined;
};

const captured: CapturedRequest[] = [];
const originalFetch = globalThis.fetch;

function requestTarget(input: RequestInfo | URL): string {
  if (typeof input === 'string') {
    return input;
  }
  if (input instanceof URL) {
    return input.href;
  }
  return input.url;
}

function installDocumentBase() {
  document.head.querySelectorAll('base[data-rule-id-traversal]').forEach((node) => node.remove());
  const base = document.createElement('base');
  base.href = '/';
  base.setAttribute('data-rule-id-traversal', 'true');
  document.head.appendChild(base);
}

function credentialedLogoutRequests(): CapturedRequest[] {
  return captured.filter((request) => {
    if (request.credentials === 'omit') {
      return false;
    }
    let pathname: string;
    try {
      pathname = new URL(request.target, document.baseURI).pathname;
    } catch {
      return false;
    }
    return pathname === '/logout' || pathname.startsWith('/logout/');
  });
}

function signInAsViewerWithRuleRead() {
  contextSrv.user.isSignedIn = true;
  contextSrv.user.orgRole = OrgRole.Viewer;
  contextSrv.user.orgId = 1;
  contextSrv.user.permissions = {
    [AccessControlAction.AlertingRuleRead]: true,
  };
  contextSrv.isSignedIn = true;
}

beforeEach(() => {
  installDocumentBase();
  setBackendSrv(backendSrv);
  captured.length = 0;
  globalThis.fetch = jest.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    captured.push({
      target: requestTarget(input),
      credentials: init?.credentials,
    });
    return new Response(JSON.stringify({ message: 'not found' }), {
      status: 404,
      headers: { 'content-type': 'application/json' },
    });
  }) as typeof fetch;
});

afterEach(() => {
  globalThis.fetch = originalFetch;
  document.head.querySelectorAll('base[data-rule-id-traversal]').forEach((node) => node.remove());
});

describe('rule id path traversal', () => {
  it('does not end the session when a viewer opens modify-export for a parent-directory rule id', async () => {
    signInAsViewerWithRuleRead();

    const route = getAlertingRoutes().find((candidate) => candidate.path === '/alerting/:id/modify-export');
    expect(route?.roles).toBeDefined();
    // Viewer is granted alert rule read, so the route guard lets the page render.
    expect(route!.roles!()).toEqual([]);

    render(
      <Routes>
        <Route path="/alerting/:id/modify-export" element={<GrafanaModifyExport />} />
      </Routes>,
      { historyOptions: { initialEntries: [`/alerting/${encodedTraversalId}/modify-export`] } }
    );

    await waitFor(() => {
      const settled =
        screen.queryByText(/Invalid rule ID/i) ||
        screen.queryByText(/Cannot load/i) ||
        screen.queryByText(/does not exist/i) ||
        screen.queryByText(/Unknown error/i) ||
        credentialedLogoutRequests().length > 0 ||
        captured.some((request) => request.target.includes('/api/ruler/'));
      expect(settled).toBeTruthy();
    });

    expect(credentialedLogoutRequests().map((request) => request.target)).toEqual([]);
  });

  it.each([
    {
      name: 'rule lookup',
      run: (store: ReturnType<typeof configureStore>) =>
        store.dispatch(alertRuleApi.endpoints.getAlertRule.initiate({ uid: decodedTraversalId })),
    },
    {
      name: 'version history',
      run: (store: ReturnType<typeof configureStore>) =>
        store.dispatch(alertRuleApi.endpoints.getAlertVersionHistory.initiate({ uid: decodedTraversalId })),
    },
    {
      name: 'modified group export',
      run: (store: ReturnType<typeof configureStore>) => {
        const payload: PostableRulerRuleGroupDTO = { name: 'group', rules: [] };
        return store.dispatch(
          alertRuleApi.endpoints.exportModifiedRuleGroup.initiate({
            payload,
            format: 'yaml',
            nameSpaceUID: decodedTraversalId,
          })
        );
      },
    },
    {
      name: 'mute timing export',
      run: (store: ReturnType<typeof configureStore>) =>
        store.dispatch(
          alertRuleApi.endpoints.exportMuteTiming.initiate({ format: 'yaml', muteTiming: decodedTraversalId })
        ),
    },
    {
      name: 'permanent rule delete',
      run: (store: ReturnType<typeof configureStore>) =>
        store.dispatch(alertRuleApi.endpoints.permanentlyDeleteRule.initiate({ guid: decodedTraversalId })),
    },
  ])('does not send a credentialed logout request from the $name path', async ({ run }) => {
    const store = configureStore();
    const request = run(store);
    try {
      await request;
    } finally {
      if (typeof request.unsubscribe === 'function') {
        request.unsubscribe();
      }
    }

    expect(credentialedLogoutRequests().map((request) => request.target)).toEqual([]);
  });
});
