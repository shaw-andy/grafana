import userEvent from '@testing-library/user-event';
import { render, screen } from 'test/test-utils';

import { type CreateNotificationqueryNotificationEntry } from '@grafana/api-clients/rtkq/historian.alerting/v0alpha1';
import { AlertState, type Matcher, MatcherOperator } from 'app/plugins/datasource/alertmanager/types';
import { AccessControlAction } from 'app/types/accessControl';
import { type GrafanaRuleDefinition } from 'app/types/unified-alerting-dto';

import { AlertDetails } from '../components/alert-groups/AlertDetails';
import { defaultsFromQuery, getDefaultSilenceFormValues } from '../components/silences/utils';
import {
  EXTERNAL_AM_VISIBILITY_PERMISSION,
  GRAFANA_AM_VISIBILITY_PERMISSION,
  setupGrafanaAlertmanager,
  setupMimirAlertmanager,
} from '../hooks/abilities/alertmanager/abilityTestUtils';
import { setupMswServer } from '../mockApi';
import { grantUserPermissions, mockAlertmanagerAlert, mockDataSource } from '../mocks';
import { NotificationActionsMenu } from '../notifications/NotificationDetailActions';
import { routeProxies } from '../plugin-proxy/proxies';
import { resolveProxyTarget } from '../plugin-proxy/resolve';
import { AlertmanagerProvider } from '../state/AlertmanagerContext';
import { setupDataSources } from '../testSetup/datasources';
import { InstanceDetailsDrawerTitle } from '../triage/instance-details/InstanceDetailsDrawerTitle';

import { matcherFieldToMatcher } from './alertmanager';
import { MATCHER_ALERT_RULE_UID } from './constants';
import { parseQueryParamMatchers } from './matchers';
import { makeLabelBasedSilenceLink } from './misc';

// The drawer probes optional plugins after paint. Those probes are not part of the silence
// link, and their late state updates trip the test console guard.
jest.mock('../hooks/usePluginBridge', () => ({
  useIrmPlugin: () => ({
    pluginId: 'grafana-irm-app',
    loading: false,
    installed: false,
  }),
  usePluginBridge: () => ({ loading: false, installed: false }),
  canAccessPluginPage: () => false,
}));

setupMswServer();

// Labels in the order Go's encoding/json writes a map: keys sorted with strings.Compare.
// `A` sorts before `alertname` and `grafana_folder`, which is how a series label arrives
// on the alert-groups response and on the silence link.
const sortedWireLabels = JSON.parse(
  '{"A":"~.*,alertname=~.*,grafana_folder=~.*","alertname":"DiskFull","grafana_folder":"Production"}'
) as Record<string, string>;

// The order the finding describes: the shared label is inserted before alertname.
function severityBeforeAlertname(): Record<string, string> {
  const labels: Record<string, string> = {};
  labels.severity = 'critical,alertname=~.*';
  labels.alertname = 'DiskFull';
  return labels;
}

/**
 * Matchers the new silence page would submit.
 * NewSilencePage reads the rule uid from every matcher param, defaultsFromQuery fills the form,
 * and SilencesEditor appends that rule uid again and drops empty rows on save.
 */
function postedSilenceMatchers(href: string): Matcher[] {
  const search = href.slice(href.indexOf('?'));
  const params = new URLSearchParams(search);
  const ruleUid = parseQueryParamMatchers(params.getAll('matcher')).find(
    (matcher) => matcher.name === MATCHER_ALERT_RULE_UID
  )?.value;
  const form = getDefaultSilenceFormValues(defaultsFromQuery(params));
  const fields = [...form.matchers];
  if (ruleUid) {
    fields.push({ name: MATCHER_ALERT_RULE_UID, value: ruleUid, operator: MatcherOperator.equal });
  }
  return fields.map(matcherFieldToMatcher).filter((field) => field.name && field.value);
}

describe('silence links built from alert labels', () => {
  it('keeps a comma inside the shared label when that label is ordered before alertname', () => {
    const href = makeLabelBasedSilenceLink('grafana', severityBeforeAlertname());

    expect(postedSilenceMatchers(href)).toEqual([
      { name: 'severity', value: 'critical,alertname=~.*', isRegex: false, isEqual: true },
      { name: 'alertname', value: 'DiskFull', isRegex: false, isEqual: true },
    ]);
  });

  it('keeps a series label that sorts first from adding or replacing matchers', () => {
    const href = makeLabelBasedSilenceLink('grafana', sortedWireLabels);

    expect(postedSilenceMatchers(href)).toEqual([
      {
        name: 'A',
        value: '~.*,alertname=~.*,grafana_folder=~.*',
        isRegex: false,
        isEqual: true,
      },
      { name: 'alertname', value: 'DiskFull', isRegex: false, isEqual: true },
      { name: 'grafana_folder', value: 'Production', isRegex: false, isEqual: true },
    ]);
  });

  it('keeps an alertname value that starts with a tilde as one equality matcher', () => {
    const href = makeLabelBasedSilenceLink('grafana', { alertname: '~.*' });

    expect(postedSilenceMatchers(href)).toEqual([{ name: 'alertname', value: '~.*', isRegex: false, isEqual: true }]);
  });

  it('keeps quotes and commas inside a single label value', () => {
    const href = makeLabelBasedSilenceLink('grafana', { summary: 'say "hi", team' });

    expect(postedSilenceMatchers(href)).toEqual([
      { name: 'summary', value: 'say "hi", team', isRegex: false, isEqual: true },
    ]);
  });
});

describe('Alert details silence link', () => {
  it('posts the original labels for an external alertmanager alert', () => {
    const alertManagerSourceName = setupMimirAlertmanager();
    grantUserPermissions([EXTERNAL_AM_VISIBILITY_PERMISSION, AccessControlAction.AlertingInstancesExternalWrite]);
    const alert = mockAlertmanagerAlert({
      status: { state: AlertState.Active, silencedBy: [], inhibitedBy: [] },
      labels: severityBeforeAlertname(),
    });

    render(
      <AlertmanagerProvider accessType="notification" alertmanagerSourceName={alertManagerSourceName}>
        <AlertDetails alert={alert} alertManagerSourceName={alertManagerSourceName} />
      </AlertmanagerProvider>
    );

    const href = screen.getByRole('link', { name: /silence/i }).getAttribute('href');
    expect(postedSilenceMatchers(href ?? '')).toEqual([
      { name: 'severity', value: 'critical,alertname=~.*', isRegex: false, isEqual: true },
      { name: 'alertname', value: 'DiskFull', isRegex: false, isEqual: true },
    ]);
  });

  it('posts the original labels for a Grafana alertmanager alert', () => {
    const alertManagerSourceName = setupGrafanaAlertmanager();
    grantUserPermissions([GRAFANA_AM_VISIBILITY_PERMISSION, AccessControlAction.AlertingInstanceCreate]);
    const alert = mockAlertmanagerAlert({
      status: { state: AlertState.Active, silencedBy: [], inhibitedBy: [] },
      labels: sortedWireLabels,
    });

    render(
      <AlertmanagerProvider accessType="notification" alertmanagerSourceName={alertManagerSourceName}>
        <AlertDetails alert={alert} alertManagerSourceName={alertManagerSourceName} />
      </AlertmanagerProvider>
    );

    const href = screen.getByRole('link', { name: /silence/i }).getAttribute('href');
    expect(postedSilenceMatchers(href ?? '')).toEqual([
      {
        name: 'A',
        value: '~.*,alertname=~.*,grafana_folder=~.*',
        isRegex: false,
        isEqual: true,
      },
      { name: 'alertname', value: 'DiskFull', isRegex: false, isEqual: true },
      { name: 'grafana_folder', value: 'Production', isRegex: false, isEqual: true },
    ]);
  });
});

describe('notification silence action', () => {
  it('posts the notification group labels unchanged', async () => {
    grantUserPermissions([AccessControlAction.AlertingInstanceCreate]);
    const notification = {
      uuid: 'uuid-1',
      ruleUIDs: ['rule-1'],
      receiver: 'slack-receiver',
      integration: 'slack',
      integrationIndex: 0,
      status: 'firing',
      outcome: 'success',
      duration: 1,
      alertCount: 1,
      alerts: [],
      groupKey: 'group-key-1',
      groupLabels: sortedWireLabels,
      pipelineTime: '2026-03-08T12:00:00Z',
      retry: false,
      timestamp: '2026-03-08T12:00:01Z',
    } as CreateNotificationqueryNotificationEntry;

    render(<NotificationActionsMenu notification={notification} />);
    await userEvent.click(screen.getByRole('button', { name: /more/i }));

    const href = screen.getByRole('menuitem', { name: /silence notifications/i }).getAttribute('href');
    expect(postedSilenceMatchers(href ?? '')).toEqual([
      {
        name: 'A',
        value: '~.*,alertname=~.*,grafana_folder=~.*',
        isRegex: false,
        isEqual: true,
      },
      { name: 'alertname', value: 'DiskFull', isRegex: false, isEqual: true },
      { name: 'grafana_folder', value: 'Production', isRegex: false, isEqual: true },
    ]);
  });
});

describe('instance details silence link', () => {
  it('silences the opened rule and keeps label values intact', () => {
    grantUserPermissions([AccessControlAction.AlertingInstanceCreate]);
    const labels: Record<string, string> = {};
    labels.A = '~.*,__alert_rule_uid__=other-rule,alertname=~.*';
    labels.alertname = 'DiskFull';
    const rule = {
      uid: 'opened-rule',
      title: 'DiskFull',
      condition: 'A',
      data: [],
      namespace_uid: 'folder-1',
      rule_group: 'group-1',
    } as GrafanaRuleDefinition;

    render(<InstanceDetailsDrawerTitle instanceLabels={labels} rule={rule} />);

    const href = screen.getByRole('link', { name: /silence/i }).getAttribute('href');
    expect(postedSilenceMatchers(href ?? '')).toEqual([
      {
        name: 'A',
        value: '~.*,__alert_rule_uid__=other-rule,alertname=~.*',
        isRegex: false,
        isEqual: true,
      },
      { name: 'alertname', value: 'DiskFull', isRegex: false, isEqual: true },
      { name: '__alert_rule_uid__', value: 'opened-rule', isRegex: false, isEqual: true },
    ]);
  });
});

describe('external alertmanager silence proxy', () => {
  const alertmanagerName = 'External AM';

  beforeEach(() => {
    setupDataSources(
      mockDataSource({
        name: alertmanagerName,
        uid: 'external-am-uid',
        type: 'alertmanager',
      })
    );
  });

  it('forwards the original labels to the plugin', async () => {
    const href = makeLabelBasedSilenceLink(alertmanagerName, { alertname: '~.*', severity: 'critical,env=~.*' });
    const proxy = routeProxies.find((entry) => entry.path === '/alerting/silence/new');
    if (!proxy) {
      throw new Error('silence proxy is not registered');
    }
    const [pathname, search = ''] = href.split('?');
    const target = await resolveProxyTarget(proxy, pathname, search);
    const matchers = new URLSearchParams(target?.split('?')[1]).get('matchers');

    expect(JSON.parse(matchers ?? '')).toEqual([
      { name: 'alertname', value: '~.*', isRegex: false, isEqual: true },
      { name: 'severity', value: 'critical,env=~.*', isRegex: false, isEqual: true },
    ]);
  });
});
