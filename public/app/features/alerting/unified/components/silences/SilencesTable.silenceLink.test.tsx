import { HttpResponse, http } from 'msw';
import { Route, Routes } from 'react-router-dom-v5-compat';
import { render, within } from 'test/test-utils';
import { byTestId, byText } from 'testing-library-selector';

import { locationService } from '@grafana/runtime';
import { interceptLinkClicks } from 'app/core/navigation/patch/interceptLinkClicks';
import { contextSrv } from 'app/core/services/context_srv';
import { setupMswServer } from 'app/features/alerting/unified/mockApi';
import { grantUserPermissions, mockDataSource, mockSilence } from 'app/features/alerting/unified/mocks';
import { SilenceState } from 'app/plugins/datasource/alertmanager/types';
import { AccessControlAction } from 'app/types/accessControl';

import { setupDataSources } from '../../testSetup/datasources';
import { DataSourceType } from '../../utils/datasource';

import SilencesTablePage from './SilencesTable';

const server = setupMswServer();

const ACTIVE_ORG_ID = 1;
const EXTERNAL_ALERTMANAGER = 'external-prom';
const BENIGN_SILENCE_ID = 'f209e273-0e4e-434f-9f66-e72f092025a2';
const LOGOUT_SILENCE_ID = '../../../logout?orgId=2';
const ORG_SWITCH_SILENCE_ID = 'x?orgId=2#';

const ui = {
  notExpiredTable: byTestId('not-expired-table'),
  expiredTable: byTestId('expired-table'),
  expiredCaret: byText(/expired silences \(/i),
};

function rowContaining(container: HTMLElement, text: string) {
  const rows = within(container).getAllByTestId('row');
  const row = rows.find((candidate) => within(candidate).queryByText(text));
  expect(row).toBeDefined();
  return row!;
}

function renderSilences() {
  return render(
    <Routes>
      <Route path="/alerting/silences" element={<SilencesTablePage />} />
    </Routes>,
    { historyOptions: { initialEntries: [`/alerting/silences?alertmanager=${encodeURIComponent(EXTERNAL_ALERTMANAGER)}`] } }
  );
}

/**
 * Record the URL the production click interceptor assigns, then resolve it with the
 * platform URL parser. jsdom does not perform the navigation itself.
 */
async function navigationTarget(click: () => Promise<void>): Promise<URL> {
  const assigned: string[] = [];
  const pushed: string[] = [];
  const win = window as typeof globalThis & { location: Location };
  const previous = win.location;
  let href = previous.href;

  // @ts-expect-error location is non-configurable in the DOM lib but replaceable in jsdom
  delete win.location;
  win.location = {
    ancestorOrigins: previous.ancestorOrigins,
    hash: '',
    host: previous.host,
    hostname: previous.hostname,
    origin: previous.origin || 'http://localhost',
    pathname: previous.pathname,
    port: previous.port,
    protocol: previous.protocol,
    search: previous.search,
    assign: (url: string) => {
      assigned.push(url);
    },
    reload: () => undefined,
    replace: (url: string) => {
      assigned.push(url);
    },
    toString: () => href,
  } as Location;
  Object.defineProperty(win.location, 'href', {
    configurable: true,
    get: () => href,
    set: (value: string) => {
      href = value;
      assigned.push(value);
    },
  });

  const push = jest.spyOn(locationService, 'push').mockImplementation((location) => {
    pushed.push(typeof location === 'string' ? location : `${location.pathname ?? ''}${location.search ?? ''}`);
  });

  try {
    await click();
  } finally {
    push.mockRestore();
    win.location = previous;
  }

  const target = assigned.at(-1) ?? pushed.at(-1);
  expect(target).toEqual(expect.any(String));
  return new URL(target!, win.location.origin || 'http://localhost');
}

function silenceLinkViolation(url: URL): string | undefined {
  const orgId = url.searchParams.get('orgId');
  const switchesOrg = orgId !== null && /^-?\d+$/.test(orgId) && Number(orgId) !== ACTIVE_ORG_ID;
  const logsOut = url.pathname === '/logout';
  if (!logsOut && !switchesOrg) {
    return undefined;
  }
  return url.pathname + url.search;
}

describe('Silence list links', () => {
  beforeEach(() => {
    contextSrv.user.isSignedIn = true;
    contextSrv.user.orgId = ACTIVE_ORG_ID;

    setupDataSources(
      mockDataSource({
        name: 'grafana',
        uid: 'grafana',
        type: DataSourceType.Alertmanager,
      }),
      mockDataSource({
        name: EXTERNAL_ALERTMANAGER,
        uid: 'external-prom-uid',
        type: DataSourceType.Alertmanager,
        jsonData: { implementation: 'prometheus' },
      })
    );
    grantUserPermissions([
      AccessControlAction.AlertingInstanceRead,
      AccessControlAction.AlertingInstancesExternalRead,
      AccessControlAction.AlertingInstancesExternalWrite,
    ]);

    server.use(
      http.get('/api/alertmanager/:datasourceUid/api/v2/silences', () =>
        HttpResponse.json([
          mockSilence({
            id: BENIGN_SILENCE_ID,
            matchers: [{ name: 'case', value: 'benign', isEqual: true, isRegex: false }],
          }),
          mockSilence({
            id: LOGOUT_SILENCE_ID,
            matchers: [{ name: 'case', value: 'logout', isEqual: true, isRegex: false }],
          }),
          mockSilence({
            id: ORG_SWITCH_SILENCE_ID,
            status: { state: SilenceState.Expired },
            matchers: [{ name: 'case', value: 'org', isEqual: true, isRegex: false }],
          }),
        ])
      )
    );

    document.addEventListener('click', interceptLinkClicks);
  });

  afterEach(() => {
    document.removeEventListener('click', interceptLinkClicks);
  });

  it('keeps a silence id inside the silence view when the signed-in user opens it', async () => {
    const { user } = renderSilences();
    const table = await ui.notExpiredTable.find();
    const row = rowContaining(table, 'case=benign');
    const view = within(row).getByRole('link', { name: 'View' });

    const url = await navigationTarget(() => user.click(view));

    expect(url.pathname).toBe(`/alerting/silence/${BENIGN_SILENCE_ID}/view`);
    expect(url.searchParams.get('orgId')).toBeNull();
    expect(silenceLinkViolation(url)).toBeUndefined();
  });

  it('does not log the user out or change organization from a silence id returned by the alertmanager', async () => {
    const { user } = renderSilences();
    const table = await ui.notExpiredTable.find();

    const logoutRowEl = rowContaining(table, 'case=logout');

    const violations: string[] = [];
    for (const name of ['View', 'Edit']) {
      const link = within(logoutRowEl).getByRole('link', { name });
      const url = await navigationTarget(() => user.click(link));
      const violation = silenceLinkViolation(url);
      if (violation) {
        violations.push(`${name} ${violation}`);
      }
    }

    await user.click(ui.expiredCaret.get());
    const expired = await ui.expiredTable.find();
    const orgRowEl = rowContaining(expired, 'case=org');

    for (const name of ['View', 'Recreate']) {
      const link = within(orgRowEl).getByRole('link', { name });
      const url = await navigationTarget(() => user.click(link));
      const violation = silenceLinkViolation(url);
      if (violation) {
        violations.push(`expired ${name} ${violation}`);
      }
    }

    expect(violations).toEqual([]);
  });
});
