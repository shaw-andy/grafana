import { http, HttpResponse } from 'msw';
import { act, render, screen, waitFor, within } from 'test/test-utils';

import { OrgRole } from '@grafana/data';
import { config, setBackendSrv, setPluginComponentsHook } from '@grafana/runtime';
import { mockComboboxRect } from '@grafana/test-utils';
import server, { setupMockServer } from '@grafana/test-utils/server';
import { setTestFlags } from '@grafana/test-utils/unstable';
import { ProfileButton } from 'app/core/components/AppChrome/TopBar/ProfileButton';
import { backendSrv } from 'app/core/services/backend_srv';
import { contextSrv } from 'app/core/services/context_srv';
import { type IncidentPreview } from 'app/features/alerting/unified/api/incidentsApi';
import { usePluginBridge } from 'app/features/alerting/unified/hooks/usePluginBridge';
import { pluginMeta } from 'app/features/alerting/unified/testSetup/plugins';
import { fetchTagValues } from 'app/features/alerting/unified/triage/scene/tagKeysProviders';
import { SupportedPlugin } from 'app/features/alerting/unified/types/pluginBridges';
import { AlertState, type AlertmanagerAlert } from 'app/plugins/datasource/alertmanager/types';
import { AccessControlAction } from 'app/types/accessControl';

import HomePage from '../HomePage';

import { GET_FIELDS_PATH, QUERY_PREVIEWS_PATH } from './mockIncidentsApi';

jest.mock('app/features/alerting/unified/hooks/usePluginBridge', () => ({
  ...jest.requireActual('app/features/alerting/unified/hooks/usePluginBridge'),
  usePluginBridge: jest.fn(),
}));

jest.mock('../analytics/main', () => ({
  ctaClicked: jest.fn(),
  tabChanged: jest.fn(),
  clearHistoryClicked: jest.fn(),
  homepageViewed: jest.fn(),
}));

jest.mock('app/plugins/panel/news/useNewsFeed', () => ({
  useNewsFeed: () => ({
    state: { loading: false, error: undefined, value: undefined },
    getNews: jest.fn(),
  }),
}));

jest.mock('../useHomepageSolutions', () => ({
  useHomepageSolutions: () => ({ solutions: [], signals: jest.fn() }),
}));

// Option lists come from Prometheus label values. The datasource is not what decides
// whether a stored team is applied; the homepage reads that from browser storage.
jest.mock('app/features/alerting/unified/triage/scene/tagKeysProviders', () => ({
  ...jest.requireActual('app/features/alerting/unified/triage/scene/tagKeysProviders'),
  fetchTagValues: jest.fn(),
}));

jest.mock('app/features/plugins/extensions/usePluginComponents', () => ({
  ...jest.requireActual('app/features/plugins/extensions/usePluginComponents'),
  usePluginComponents: jest.fn(() => ({ isLoading: false, components: [] })),
}));

setBackendSrv(backendSrv);
setupMockServer();
mockComboboxRect();

const PREVIOUS_ALERT_TEAM = 'shared-oncall';
const FOREIGN_INCIDENT_TEAM = 'secret-response';
const CURRENT_ALERT_NAME = 'Checkout latency';
const CURRENT_INCIDENT_TITLE = 'Billing outage';

const mockUsePluginBridge = jest.mocked(usePluginBridge);

const originalStateHistory = config.unifiedAlerting.stateHistory;
const originalDisableSignoutMenu = config.auth.disableSignoutMenu;

interface SessionLists {
  grafanaTeams: string[];
  alertLabelValues: string[];
  incidentFieldValues: string[];
}

let session: SessionLists = {
  grafanaTeams: [],
  alertLabelValues: [],
  incidentFieldValues: [],
};

const alertFilters: string[][] = [];
const incidentQueries: string[] = [];

function signInAs(id: number, orgId: number) {
  contextSrv.isSignedIn = true;
  contextSrv.user.isSignedIn = true;
  contextSrv.user.id = id;
  contextSrv.user.orgId = orgId;
  contextSrv.user.orgRole = OrgRole.Viewer;
  config.bootData.user = {
    ...config.bootData.user,
    id,
    orgId,
    isSignedIn: true,
    orgRole: OrgRole.Viewer,
  };
}

function currentOrgAlert(): AlertmanagerAlert {
  return {
    startsAt: new Date(Date.now() - 60_000).toISOString(),
    updatedAt: new Date().toISOString(),
    endsAt: '0001-01-01T00:00:00Z',
    fingerprint: 'checkout-latency',
    receivers: [{ name: 'default' }],
    status: { state: AlertState.Active, silencedBy: [], inhibitedBy: [] },
    annotations: {},
    labels: { alertname: CURRENT_ALERT_NAME, severity: 'critical', team: 'billing-label' },
  };
}

const currentOrgIncident: IncidentPreview = {
  incidentID: 'inc-billing',
  title: CURRENT_INCIDENT_TITLE,
  severityLabel: 'Critical',
  createdTime: '2024-06-01T12:00:00Z',
};

function limitedToPreviousAlertTeam(filters: string[]) {
  return filters.some((filter) => filter.includes(PREVIOUS_ALERT_TEAM));
}

function installSessionHandlers() {
  server.use(
    http.get('/api/user/teams', () =>
      HttpResponse.json(
        session.grafanaTeams.map((name, index) => ({
          id: index + 1,
          uid: `team-${index}`,
          name,
          orgId: contextSrv.user.orgId,
          memberCount: 1,
          isProvisioned: false,
        }))
      )
    ),
    http.get('/api/alertmanager/:datasourceUid/api/v2/alerts', ({ request }) => {
      const filters = new URL(request.url).searchParams.getAll('filter');
      alertFilters.push(filters);
      // Stand-in for Alertmanager: a matcher naming the previous team returns none of this org's alerts.
      return HttpResponse.json(limitedToPreviousAlertTeam(filters) ? [] : [currentOrgAlert()]);
    }),
    http.post(GET_FIELDS_PATH, () =>
      HttpResponse.json({
        fields: [
          {
            slug: 'team',
            archived: false,
            selectoptions: session.incidentFieldValues.map((value) => ({ value })),
          },
        ],
      })
    ),
    http.post(QUERY_PREVIEWS_PATH, async ({ request }) => {
      const body = (await request.json()) as { query: { queryString: string } };
      incidentQueries.push(body.query.queryString);
      const incidentPreviews = body.query.queryString.includes(FOREIGN_INCIDENT_TEAM) ? [] : [currentOrgIncident];
      return HttpResponse.json({ incidentPreviews, cursor: { hasMore: false } });
    })
  );
}

async function chooseTeam(user: { click: (element: Element) => Promise<void> }, comboboxName: RegExp, team: string) {
  const combobox = await screen.findByRole('combobox', { name: comboboxName });
  await user.click(combobox);
  await user.click(await screen.findByRole('option', { name: team }));
  await waitFor(() => expect(combobox).toHaveDisplayValue(team));
}

async function pickFiltersOnHomepage() {
  const view = render(<HomePage />);

  await chooseTeam(view.user, /filter alerts by team/i, PREVIOUS_ALERT_TEAM);
  await waitFor(() => expect(screen.getByText(`No firing alerts for ${PREVIOUS_ALERT_TEAM}.`)).toBeInTheDocument());

  await view.user.click(screen.getByRole('tab', { name: /incidents/i }));
  await chooseTeam(view.user, /filter incidents by team/i, FOREIGN_INCIDENT_TEAM);
  await waitFor(() =>
    expect(screen.getByText(`No active incidents for ${FOREIGN_INCIDENT_TEAM}.`)).toBeInTheDocument()
  );

  view.unmount();
}

/** The profile menu's sign-out control. Navigation is cancelled so the test can keep going. */
async function signOut() {
  const view = render(
    <ProfileButton
      profileNode={{ id: 'profile', text: 'Previous user', url: '/profile', children: [] }}
      onToggleKioskMode={jest.fn()}
    />
  );
  await view.user.click(screen.getByRole('button', { name: /profile/i }));
  const signOutItem = await screen.findByRole('menuitem', { name: /sign out/i });
  expect(signOutItem).toHaveAttribute('href', `${config.appSubUrl}/logout`);
  signOutItem.addEventListener('click', (event) => event.preventDefault());
  await view.user.click(signOutItem);
  view.unmount();
}

beforeEach(async () => {
  window.localStorage.clear();
  alertFilters.length = 0;
  incidentQueries.length = 0;
  session = {
    grafanaTeams: ['Payments'],
    alertLabelValues: [PREVIOUS_ALERT_TEAM, 'payments-label'],
    incidentFieldValues: [FOREIGN_INCIDENT_TEAM, 'payments-inc'],
  };
  signInAs(41, 7);
  config.auth.disableSignoutMenu = false;
  config.unifiedAlerting.stateHistory = {
    ...originalStateHistory,
    prometheusTargetDatasourceUID: 'state-history-ds',
  };
  jest
    .mocked(fetchTagValues)
    .mockImplementation(async () => session.alertLabelValues.map((value) => ({ text: value, value })));
  jest
    .spyOn(contextSrv, 'hasPermission')
    .mockImplementation((action) => action === AccessControlAction.AlertingInstanceRead);
  mockUsePluginBridge.mockReturnValue({
    installed: true,
    loading: false,
    settings: { ...pluginMeta[SupportedPlugin.Irm], includes: [] },
  });
  setPluginComponentsHook(() => ({ components: [], isLoading: false }));
  installSessionHandlers();
  await act(async () => {
    setTestFlags({ 'grafana.growthHomepage': true });
  });
});

afterEach(async () => {
  await act(async () => {
    setTestFlags({});
  });
  config.unifiedAlerting.stateHistory = originalStateHistory;
  config.auth.disableSignoutMenu = originalDisableSignoutMenu;
  window.localStorage.clear();
  jest.restoreAllMocks();
});

describe('homepage team filters across identities', () => {
  it('does not keep a previous user team filter after sign-out', async () => {
    await pickFiltersOnHomepage();
    await signOut();

    alertFilters.length = 0;
    incidentQueries.length = 0;
    // The next person can already choose this alert team. The incident team exists only in the previous org.
    session = {
      grafanaTeams: ['Billing'],
      alertLabelValues: [PREVIOUS_ALERT_TEAM, 'billing-label'],
      incidentFieldValues: ['billing-inc'],
    };
    signInAs(42, 8);
    installSessionHandlers();

    const view = render(<HomePage />);

    expect(await screen.findByText(CURRENT_ALERT_NAME)).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: /filter alerts by team/i })).toHaveDisplayValue('Your teams');
    expect(alertFilters.length).toBeGreaterThan(0);
    expect(alertFilters.every((filters) => !limitedToPreviousAlertTeam(filters))).toBe(true);

    await view.user.click(screen.getByRole('tab', { name: /incidents/i }));
    const incidentsPanel = await screen.findByRole('tabpanel', { name: /incidents/i });
    expect(await within(incidentsPanel).findByText(CURRENT_INCIDENT_TITLE)).toBeInTheDocument();
    expect(within(incidentsPanel).getByRole('combobox', { name: /filter incidents by team/i })).toHaveDisplayValue(
      'All teams'
    );
    expect(incidentQueries.length).toBeGreaterThan(0);
    expect(incidentQueries.every((query) => !query.includes(FOREIGN_INCIDENT_TEAM))).toBe(true);
    expect(screen.queryByText(FOREIGN_INCIDENT_TEAM)).not.toBeInTheDocument();
  });

  it('does not keep a team filter saved in another organization', async () => {
    await pickFiltersOnHomepage();

    alertFilters.length = 0;
    incidentQueries.length = 0;
    session = {
      grafanaTeams: ['Billing'],
      alertLabelValues: [PREVIOUS_ALERT_TEAM, 'billing-label'],
      incidentFieldValues: ['billing-inc'],
    };
    // Same signed-in user, different organization, same browser storage. Org switch reloads into this state.
    signInAs(41, 8);
    installSessionHandlers();

    const view = render(<HomePage />);

    expect(await screen.findByText(CURRENT_ALERT_NAME)).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: /filter alerts by team/i })).toHaveDisplayValue('Your teams');
    expect(alertFilters.length).toBeGreaterThan(0);
    expect(alertFilters.every((filters) => !limitedToPreviousAlertTeam(filters))).toBe(true);

    await view.user.click(screen.getByRole('tab', { name: /incidents/i }));
    const incidentsPanel = await screen.findByRole('tabpanel', { name: /incidents/i });
    expect(await within(incidentsPanel).findByText(CURRENT_INCIDENT_TITLE)).toBeInTheDocument();
    expect(within(incidentsPanel).getByRole('combobox', { name: /filter incidents by team/i })).toHaveDisplayValue(
      'All teams'
    );
    expect(incidentQueries.every((query) => !query.includes(FOREIGN_INCIDENT_TEAM))).toBe(true);
    expect(screen.queryByText(FOREIGN_INCIDENT_TEAM)).not.toBeInTheDocument();
  });
});
