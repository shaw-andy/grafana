import { Route, Routes } from 'react-router-dom-v5-compat';
import { type Props } from 'react-virtualized-auto-sizer';
import { render, waitFor } from 'test/test-utils';

import { notificationsAPIv1beta1 } from '@grafana/alerting/unstable';
import { type CodeEditor } from '@grafana/ui';
import { getBackendSrv } from 'app/core/services/backend_srv';
import { configureStore } from 'app/store/configureStore';
import { AccessControlAction } from 'app/types/accessControl';

import Templates from '../../Templates';
import { setupMswServer } from '../../mockApi';
import { grantUserPermissions } from '../../mocks';
import { GRAFANA_RULES_SOURCE_NAME } from '../../utils/datasource';

type CodeEditorProps = React.ComponentProps<typeof CodeEditor>;

jest.mock('app/core/components/AppChrome/AppChromeUpdate', () => ({
  AppChromeUpdate: ({ actions }: { actions: React.ReactNode }) => <div>{actions}</div>,
}));

jest.mock(
  'react-virtualized-auto-sizer',
  () =>
    ({ children }: Props) =>
      children({ width: 1000, height: 1000, scaledWidth: 1, scaledHeight: 1 })
);

jest.mock('@grafana/ui', () => ({
  ...jest.requireActual('@grafana/ui'),
  CodeEditor: ({ value, onChange }: CodeEditorProps) => (
    <textarea data-testid="code-editor" value={value} onChange={(e) => onChange?.(e.target.value)} />
  ),
}));

// Enough parent-directory segments to climb out of both the template editor
// document URL and the notification template-group API path.
const TRAVERSAL_NAME = `${'../'.repeat(16)}logout`;

const templateContent = '{{ define "traversal" }}ok{{ end }}';

interface CapturedRequest {
  url: string;
  method: string;
  credentials: RequestCredentials | undefined;
}

setupMswServer();

beforeEach(() => {
  grantUserPermissions([AccessControlAction.AlertingTemplatesRead]);
});

function editorAddress(action: 'edit' | 'duplicate'): string {
  return `/alerting/notifications/templates/${encodeURIComponent(TRAVERSAL_NAME)}/${action}?alertmanager=${GRAFANA_RULES_SOURCE_NAME}`;
}

function renderTemplates(action: 'edit' | 'duplicate') {
  return render(
    <Routes>
      <Route path="/alerting/notifications/templates/*" element={<Templates />} />
    </Routes>,
    { historyOptions: { initialEntries: [editorAddress(action)] } }
  );
}

function openEditorAddress(action: 'edit' | 'duplicate'): string {
  const address = editorAddress(action);
  window.history.replaceState({}, '', address);
  return window.location.href;
}

function installFetchCapture() {
  const captured: CapturedRequest[] = [];
  const originalFetch = window.fetch.bind(window);
  window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    let url: string;
    if (typeof input === 'string') {
      url = input;
    } else if (input instanceof URL) {
      url = input.href;
    } else {
      url = input.url;
    }
    captured.push({
      url,
      method: init?.method ?? 'GET',
      credentials: init?.credentials,
    });
    return new Response(JSON.stringify({ message: 'not found' }), {
      status: 404,
      headers: { 'content-type': 'application/json' },
    });
  };

  return {
    captured,
    restore() {
      window.fetch = originalFetch;
    },
  };
}

function isCredentialedSessionLogout(request: CapturedRequest, documentUrl: string): boolean {
  let resolved: URL;
  try {
    resolved = new URL(request.url, documentUrl);
  } catch {
    return false;
  }

  const document = new URL(documentUrl);
  if (resolved.origin !== document.origin || resolved.pathname !== '/logout') {
    return false;
  }

  const method = request.method.toUpperCase();
  if (method !== 'GET' && method !== 'PUT' && method !== 'PATCH' && method !== 'DELETE') {
    return false;
  }

  const credentials = request.credentials ?? 'same-origin';
  return credentials === 'same-origin' || credentials === 'include';
}

function expectNoSessionLogout(captured: CapturedRequest[], documentUrl: string) {
  const logoutRequests = captured.filter((request) => isCredentialedSessionLogout(request, documentUrl));
  expect(logoutRequests).toEqual([]);
}

async function expectTemplateNameWasRequested() {
  await waitFor(() => {
    const urls = (getBackendSrv().fetch as jest.Mock).mock.calls.map((call) => String(call[0]?.url ?? ''));
    expect(urls.some((url) => url.includes('templategroups/') && url.toLowerCase().includes('logout'))).toBe(true);
  });
}

describe('notification template names', () => {
  let restoreFetch: () => void;
  let captured: CapturedRequest[];

  beforeEach(() => {
    const capture = installFetchCapture();
    captured = capture.captured;
    restoreFetch = capture.restore;
    jest.spyOn(getBackendSrv(), 'fetch');
  });

  afterEach(() => {
    restoreFetch();
    jest.restoreAllMocks();
  });

  it('does not sign the viewer out when the edit page opens a parent-directory template name', async () => {
    const documentUrl = openEditorAddress('edit');

    renderTemplates('edit');

    await expectTemplateNameWasRequested();
    expectNoSessionLogout(captured, documentUrl);
  });

  it('does not sign the viewer out when the duplicate page opens a parent-directory template name', async () => {
    const documentUrl = openEditorAddress('duplicate');

    renderTemplates('duplicate');

    await expectTemplateNameWasRequested();
    expectNoSessionLogout(captured, documentUrl);
  });

  it('does not sign the viewer out when the template-group get, replace, delete, or patch client is called with a parent-directory name', async () => {
    const documentUrl = openEditorAddress('edit');
    const store = configureStore();

    const requests = [
      notificationsAPIv1beta1.endpoints.getTemplateGroup.initiate({ name: TRAVERSAL_NAME }),
      notificationsAPIv1beta1.endpoints.replaceTemplateGroup.initiate({
        name: TRAVERSAL_NAME,
        templateGroup: {
          apiVersion: 'notifications.alerting.grafana.app/v1beta1',
          kind: 'TemplateGroup',
          metadata: { name: TRAVERSAL_NAME },
          spec: { title: 'traversal', content: templateContent, kind: 'grafana' },
        },
      }),
      notificationsAPIv1beta1.endpoints.deleteTemplateGroup.initiate({ name: TRAVERSAL_NAME }),
      notificationsAPIv1beta1.endpoints.updateTemplateGroup.initiate({
        name: TRAVERSAL_NAME,
        patch: {},
      }),
    ];

    await Promise.all(
      requests.map((request) =>
        store
          .dispatch(request)
          .unwrap()
          .catch(() => undefined)
      )
    );

    await expectTemplateNameWasRequested();
    expectNoSessionLogout(captured, documentUrl);
  });
});
