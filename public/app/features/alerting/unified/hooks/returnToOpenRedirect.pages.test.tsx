import { HttpResponse } from 'msw';
import { type ReactNode } from 'react';
import { Route, Routes } from 'react-router-dom-v5-compat';
import { type Props } from 'react-virtualized-auto-sizer';
import { render, screen } from 'test/test-utils';

import { AppNotificationList } from 'app/core/components/AppNotifications/AppNotificationList';
import { interceptLinkClicks } from 'app/core/navigation/patch/interceptLinkClicks';
import { contextSrv } from 'app/core/services/context_srv';
import { AccessControlAction } from 'app/types/accessControl';
import { type RulerRuleGroupDTO } from 'app/types/unified-alerting-dto';

import GrafanaModifyExport from '../components/export/GrafanaModifyExport';
import GroupEditPage from '../group-details/GroupEditPage';
import { mockExportApi, setupMswServer } from '../mockApi';
import { grantUserPermissions, mockDataSource } from '../mocks';
import { grafanaRulerRule, mockPreviewApiResponse } from '../mocks/grafanaRulerApi';
import { setFolderResponse, setGrafanaRulerRuleGroupResolver } from '../mocks/server/configure';
import { alertingFactory } from '../mocks/server/db';
import { setupDataSources } from '../testSetup/datasources';

jest.mock('../hooks/usePrometheusConsistencyCheck', () => ({
  ...jest.requireActual('../hooks/usePrometheusConsistencyCheck'),
  useRuleGroupConsistencyCheck: () => ({
    waitForGroupConsistency: jest.fn().mockResolvedValue(undefined),
  }),
}));

jest.mock('app/core/components/AppChrome/AppChromeUpdate', () => ({
  AppChromeUpdate: ({ actions }: { actions: ReactNode }) => <div>{actions}</div>,
}));

jest.mock('react-virtualized-auto-sizer', () => {
  return ({ children }: Props) =>
    children({
      height: 600,
      scaledHeight: 600,
      scaledWidth: 1,
      width: 1,
    });
});

jest.mock('@grafana/ui', () => ({
  ...jest.requireActual('@grafana/ui'),
  CodeEditor: ({ value }: { value: string }) => <textarea data-testid="code-editor" value={value} readOnly />,
}));

window.performance.mark = jest.fn();
window.performance.measure = jest.fn();

const ATTACKER_HOST = 'evil.example';
const VICTIM_ORG_ID = 1;
const FOREIGN_ORG_ID = 0;

function craftedReturnTo(): string {
  return `${window.location.origin}//${ATTACKER_HOST}/phish?orgId=${FOREIGN_ORG_ID}`;
}

function withReturnTo(path: string): string {
  const params = new URLSearchParams();
  params.set('returnTo', craftedReturnTo());
  return `${path}?${params.toString()}`;
}

function expectNavigationStaysOnThisApp(url: string) {
  expect(new URL(url, window.location.href).origin).toBe(window.location.origin);
}

function clickLikeAUser(link: HTMLElement): string {
  const appOrigin = window.location.origin;
  const pageHref = window.location.href;
  const win = window as unknown as { location: { origin: string; href: string } };
  const realLocation = window.location;
  const assigned = { origin: appOrigin, href: pageHref };

  delete win.location;
  win.location = assigned;
  try {
    link.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
  } finally {
    delete win.location;
    win.location = realLocation;
  }

  return assigned.href;
}

const server = setupMswServer();

grantUserPermissions([
  AccessControlAction.AlertingRuleRead,
  AccessControlAction.AlertingRuleUpdate,
  AccessControlAction.AlertingRuleExternalRead,
  AccessControlAction.AlertingRuleExternalWrite,
]);

const dataSources = {
  default: mockDataSource({ type: 'prometheus', name: 'Prom', isDefault: true }, { alerting: true }),
};

describe('returnTo on alerting cancel buttons', () => {
  const originalOrgId = contextSrv.user.orgId;

  beforeEach(() => {
    contextSrv.user.orgId = VICTIM_ORG_ID;
    document.addEventListener('click', interceptLinkClicks);
    mockPreviewApiResponse(server, []);
  });

  afterEach(() => {
    contextSrv.user.orgId = originalOrgId;
    document.removeEventListener('click', interceptLinkClicks);
  });

  describe('rule group edit cancel', () => {
    const group = alertingFactory.ruler.group.build({
      name: 'test-group-cpu',
      interval: '4m30s',
      rules: [alertingFactory.ruler.alertingRule.build({ alert: 'first-rule' })],
    });
    const groupsByName = new Map<string, RulerRuleGroupDTO>([[group.name, group]]);

    beforeEach(() => {
      setGrafanaRulerRuleGroupResolver(async ({ params: { groupName, folderUid } }) => {
        if (groupsByName.has(groupName) && folderUid === 'test-folder-uid') {
          return HttpResponse.json(groupsByName.get(groupName));
        }
        return HttpResponse.json(null, { status: 404 });
      });
      setFolderResponse({ uid: 'test-folder-uid', canSave: true });
    });

    it('does not point the cancel button at another host', async () => {
      render(
        <>
          <AppNotificationList />
          <Routes>
            <Route
              path="/alerting/:dataSourceUid/namespaces/:namespaceId/groups/:groupName/edit"
              element={<GroupEditPage />}
            />
          </Routes>
        </>,
        {
          historyOptions: {
            initialEntries: [withReturnTo('/alerting/grafana/namespaces/test-folder-uid/groups/test-group-cpu/edit')],
          },
        }
      );

      const cancel = await screen.findByRole('link', { name: 'Cancel' });
      expectNavigationStaysOnThisApp(cancel.href);
    });

    it('does not assign another host when cancel is clicked and the return address names a different organization', async () => {
      render(
        <>
          <AppNotificationList />
          <Routes>
            <Route
              path="/alerting/:dataSourceUid/namespaces/:namespaceId/groups/:groupName/edit"
              element={<GroupEditPage />}
            />
          </Routes>
        </>,
        {
          historyOptions: {
            initialEntries: [withReturnTo('/alerting/grafana/namespaces/test-folder-uid/groups/test-group-cpu/edit')],
          },
        }
      );

      const cancel = await screen.findByRole('link', { name: 'Cancel' });
      const assigned = clickLikeAUser(cancel);

      expect(new URL(assigned, window.location.origin).origin).toBe(window.location.origin);
    });
  });

  describe('modify export cancel', () => {
    setupDataSources(dataSources.default);

    it('does not point the cancel button at another host', async () => {
      mockExportApi(server).modifiedExport(grafanaRulerRule.grafana_alert.namespace_uid, {
        yaml: 'Yaml Export Content',
        json: 'Json Export Content',
      });

      render(
        <Routes>
          <Route path="/alerting/:id/modify-export" element={<GrafanaModifyExport />} />
        </Routes>,
        {
          historyOptions: {
            initialEntries: [withReturnTo(`/alerting/${grafanaRulerRule.grafana_alert.uid}/modify-export`)],
          },
        }
      );

      expect(await screen.findByRole('textbox', { name: 'name' })).toBeInTheDocument();
      const cancel = await screen.findByRole('link', { name: 'Cancel' });
      expectNavigationStaysOnThisApp(cancel.href);
    });
  });
});
