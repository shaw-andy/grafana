import { HttpResponse, http } from 'msw';
import { render, screen } from 'test/test-utils';

import { urlUtil } from '@grafana/data';
import { locationService } from '@grafana/runtime';
import { interceptLinkClicks } from 'app/core/navigation/patch/interceptLinkClicks';
import { contextSrv } from 'app/core/services/context_srv';
import { AlertState, SilenceState } from 'app/plugins/datasource/alertmanager/types';
import { AccessControlAction } from 'app/types/accessControl';

import {
  EXTERNAL_AM_VISIBILITY_PERMISSION,
  setupGrafanaAlertmanager,
  setupMimirAlertmanager,
} from '../../hooks/abilities/alertmanager/abilityTestUtils';
import { setupMswServer } from '../../mockApi';
import { grantUserPermissions, mockAlertmanagerAlert, mockSilence } from '../../mocks';
import { AlertmanagerProvider } from '../../state/AlertmanagerContext';
import { GRAFANA_RULES_SOURCE_NAME } from '../../utils/datasource';
import SilencesTablePage from '../silences/SilencesTable';

import { AlertDetails } from './AlertDetails';

const server = setupMswServer();

const CURRENT_ORG_ID = 1;

/**
 * The click interceptor is what turns a distinct orgId query parameter into a full
 * navigation. These tests follow that same click, then require the destination to keep
 * every silence id inside its own value.
 */
function installClickInterceptor() {
  const originalLocation = window.location;
  let assignedHref: string | undefined;
  const locationValue = {
    assign: jest.fn(),
    replace: jest.fn(),
    reload: jest.fn(),
    origin: originalLocation.origin,
    protocol: originalLocation.protocol,
    host: originalLocation.host,
    hostname: originalLocation.hostname,
    port: originalLocation.port,
    pathname: originalLocation.pathname,
    search: originalLocation.search,
    hash: originalLocation.hash,
  };
  Object.defineProperty(locationValue, 'href', {
    configurable: true,
    get() {
      return assignedHref ?? originalLocation.href;
    },
    set(value: string) {
      assignedHref = value;
    },
  });
  Object.defineProperty(window, 'location', {
    configurable: true,
    writable: true,
    value: locationValue,
  });

  document.addEventListener('click', interceptLinkClicks);
  const pushSpy = jest.spyOn(locationService, 'push').mockImplementation(() => {});
  contextSrv.user.orgId = CURRENT_ORG_ID;
  contextSrv.user.isSignedIn = true;

  return {
    pushSpy,
    assignedHref: () => assignedHref,
    restore() {
      document.removeEventListener('click', interceptLinkClicks);
      pushSpy.mockRestore();
      Object.defineProperty(window, 'location', {
        configurable: true,
        writable: true,
        value: originalLocation,
      });
    },
  };
}

function destinationHref(pushSpy: jest.SpyInstance, assignedHref: string | undefined): string {
  if (assignedHref !== undefined) {
    return assignedHref;
  }
  expect(pushSpy).toHaveBeenCalledTimes(1);
  const pushed = pushSpy.mock.calls[0][0];
  if (typeof pushed !== 'string') {
    throw new Error(`location push was not a path: ${JSON.stringify(pushed)}`);
  }
  return pushed;
}

/** Same split the click interceptor uses before it decides an orgId is present. */
function orgIdSeenByClickInterceptor(href: string): unknown {
  const params = urlUtil.parseKeyValue(href.split('?')[1]);
  return params.orgId;
}

function expectNoOrgQuery(href: string) {
  expect(orgIdSeenByClickInterceptor(href)).toBeUndefined();
  expect(new URL(href, 'http://localhost').searchParams.get('orgId')).toBeNull();
}

function renderAlertDetails(alert: ReturnType<typeof mockAlertmanagerAlert>, alertManagerSourceName: string) {
  return render(
    <AlertmanagerProvider accessType="notification" alertmanagerSourceName={alertManagerSourceName}>
      <AlertDetails alert={alert} alertManagerSourceName={alertManagerSourceName} />
    </AlertmanagerProvider>
  );
}

describe('silence ids in links do not switch organization', () => {
  afterEach(() => {
    contextSrv.user.orgId = 0;
  });

  describe('Manage silences', () => {
    const alertManagerSourceName = () => setupMimirAlertmanager();

    function suppressedAlert(silencedBy: string[]) {
      return mockAlertmanagerAlert({
        status: { state: AlertState.Suppressed, silencedBy, inhibitedBy: [] },
      });
    }

    async function clickManageSilences(silencedBy: string[]) {
      const sourceName = alertManagerSourceName();
      grantUserPermissions([EXTERNAL_AM_VISIBILITY_PERMISSION, AccessControlAction.AlertingInstancesExternalWrite]);
      const navigation = installClickInterceptor();
      const { user } = renderAlertDetails(suppressedAlert(silencedBy), sourceName);

      await user.click(screen.getByRole('link', { name: /manage silences/i }));

      const href = destinationHref(navigation.pushSpy, navigation.assignedHref());
      navigation.restore();
      return href;
    }

    it('keeps an ampersand inside a single silence id', async () => {
      const silenceIds = ['legit&orgId=2'];

      const href = await clickManageSilences(silenceIds);

      expectNoOrgQuery(href);
      expect(
        new URL(href, 'http://localhost').searchParams.getAll('silenceIds').flatMap((value) => value.split(','))
      ).toEqual(silenceIds);
    });

    it('keeps an ampersand inside one of several silence ids', async () => {
      const silenceIds = ['keep-me', 'other=1&orgId=2'];

      const href = await clickManageSilences(silenceIds);

      expectNoOrgQuery(href);
      expect(
        new URL(href, 'http://localhost').searchParams.getAll('silenceIds').flatMap((value) => value.split(','))
      ).toEqual(silenceIds);
    });
  });

  describe('silence view, edit, and recreate links', () => {
    beforeEach(() => {
      setupGrafanaAlertmanager();
      grantUserPermissions([
        AccessControlAction.AlertingInstanceRead,
        AccessControlAction.AlertingInstanceCreate,
        AccessControlAction.AlertingInstanceUpdate,
      ]);
    });

    function silenceWithId(id: string, state: SilenceState) {
      return mockSilence({
        id,
        status: { state },
        accessControl: { create: true, read: true, write: true },
      });
    }

    function serveSilences(silences: Array<ReturnType<typeof mockSilence>>) {
      server.use(http.get('/api/alertmanager/:datasourceUid/api/v2/silences', () => HttpResponse.json(silences)));
    }

    async function clickSilenceLink(name: RegExp) {
      const navigation = installClickInterceptor();
      const { user } = render(<SilencesTablePage />);
      await user.click(await screen.findByRole('link', { name }));

      const href = destinationHref(navigation.pushSpy, navigation.assignedHref());
      navigation.restore();
      return href;
    }

    it('keeps a question mark and hash inside the view link path', async () => {
      const silenceId = 'abc?orgId=2#';
      serveSilences([silenceWithId(silenceId, SilenceState.Active)]);

      const href = await clickSilenceLink(/^view$/i);

      expectNoOrgQuery(href);
      const url = new URL(href, 'http://localhost');
      expect(decodeURIComponent(url.pathname)).toContain(`/alerting/silence/${silenceId}/view`);
      expect(url.searchParams.get('alertmanager')).toBe(GRAFANA_RULES_SOURCE_NAME);
    });

    it('keeps a question mark and hash inside the edit link path', async () => {
      const silenceId = 'abc?orgId=2#';
      serveSilences([silenceWithId(silenceId, SilenceState.Active)]);

      const href = await clickSilenceLink(/^edit$/i);

      expectNoOrgQuery(href);
      const url = new URL(href, 'http://localhost');
      expect(decodeURIComponent(url.pathname)).toContain(`/alerting/silence/${silenceId}/edit`);
      expect(url.searchParams.get('alertmanager')).toBe(GRAFANA_RULES_SOURCE_NAME);
    });

    it('keeps a question mark and hash inside the recreate link path', async () => {
      const silenceId = 'abc?orgId=2#';
      serveSilences([silenceWithId(silenceId, SilenceState.Expired)]);

      const navigation = installClickInterceptor();
      const { user } = render(<SilencesTablePage />);
      await user.click(await screen.findByText(/expired silences \(/i));
      await user.click(await screen.findByRole('link', { name: /^recreate$/i }));

      const href = destinationHref(navigation.pushSpy, navigation.assignedHref());
      navigation.restore();

      expectNoOrgQuery(href);
      const url = new URL(href, 'http://localhost');
      expect(decodeURIComponent(url.pathname)).toContain(`/alerting/silence/${silenceId}/edit`);
      expect(url.searchParams.get('alertmanager')).toBe(GRAFANA_RULES_SOURCE_NAME);
    });
  });
});
