import { HttpResponse, http } from 'msw';
import { render, screen, waitFor, within } from 'test/test-utils';

import { getDefaultTimeRange } from '@grafana/data';
import { config } from '@grafana/runtime';

import { setupMswServer } from '../../../mockApi';

import { HistoryEventsList } from './EventListSceneObject';
import { StateFilterValues } from './constants';

const server = setupMswServer();

const ALERT_NAME = 'Disk usage';
const ORIGIN = 'http://grafana.local';

// Shape returned by GET /api/v1/rules/history: the line column is the state-history
// log object (json.RawMessage written through as JSON), not a string.
function historyResponse(ruleUID: string) {
  return {
    data: {
      values: [
        [1_700_000_000_000],
        [
          {
            previous: 'Normal',
            current: 'Alerting',
            ruleUID,
            labels: { alertname: ALERT_NAME },
          },
        ],
        [{ from: 'state-history', orgID: '1' }],
      ],
    },
  };
}

function renderHistory(ruleUID: string) {
  server.use(
    http.get('/api/v1/rules/history', () => {
      return HttpResponse.json(historyResponse(ruleUID));
    })
  );

  return render(
    <HistoryEventsList
      valueInLabelFilter=""
      valueInStateToFilter={StateFilterValues.all}
      valueInStateFromFilter={StateFilterValues.all}
      addFilter={jest.fn()}
      timeRange={getDefaultTimeRange()}
    />,
    { historyOptions: { initialEntries: ['/alerting/history'] } }
  );
}

async function renderedRow() {
  await waitFor(() => {
    expect(screen.getByTestId('event-row-header')).toBeInTheDocument();
  });
  return screen.getByTestId('event-row-header');
}

function resolvedPathname(anchor: Element): string {
  const href = anchor.getAttribute('href');
  if (href == null) {
    throw new Error('anchor is missing href');
  }
  return new URL(href, ORIGIN).pathname;
}

function expectNoCredentialedNavigation(row: HTMLElement) {
  const anchors = [...row.querySelectorAll('a')];
  for (const anchor of anchors) {
    const pathname = resolvedPathname(anchor);
    expect(pathname).not.toBe('/logout');
    expect(pathname.startsWith('/profile/switch-org/')).toBe(false);
  }
  expect(anchors).toHaveLength(0);
}

describe('central alert history alert-name link', () => {
  const originalSubUrl = config.appSubUrl;

  afterEach(() => {
    config.appSubUrl = originalSubUrl;
  });

  it('links a single-segment rule id to that rule view', async () => {
    config.appSubUrl = '';
    await renderHistory('safe_uid-1');

    const row = await renderedRow();
    const link = within(row).getByRole('link', { name: ALERT_NAME });
    expect(resolvedPathname(link)).toBe('/alerting/grafana/safe_uid-1/view');
    expect(link).toHaveAttribute(
      'href',
      '/alerting/grafana/safe_uid-1/view?tab=history&returnTo=%2Falerting%2Fhistory'
    );
  });

  it('keeps the subpath on a single-segment rule id', async () => {
    config.appSubUrl = '/grafana';
    await renderHistory('safe_uid-1');

    const row = await renderedRow();
    const link = within(row).getByRole('link', { name: ALERT_NAME });
    expect(resolvedPathname(link)).toBe('/grafana/alerting/grafana/safe_uid-1/view');
  });

  it.each([
    '../../../logout?',
    '../../../profile/switch-org/2?',
    '../../../logout#',
    String.raw`..\..\..\logout?`,
    'a/b',
    'a?injected',
    'a#fragment',
    String.raw`a\b`,
    '..',
  ])('does not navigate when the rule id is %j', async (ruleUID) => {
    config.appSubUrl = '';
    await renderHistory(ruleUID);

    const row = await renderedRow();
    expect(row).toHaveTextContent(ALERT_NAME);
    expectNoCredentialedNavigation(row);
  });

  it('does not navigate out of a configured subpath', async () => {
    config.appSubUrl = '/grafana';
    await renderHistory('../../../../logout?');

    const row = await renderedRow();
    expect(row).toHaveTextContent(ALERT_NAME);
    expectNoCredentialedNavigation(row);
  });
});
