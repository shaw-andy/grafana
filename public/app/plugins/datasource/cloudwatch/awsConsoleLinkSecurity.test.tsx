import { act, render, screen } from '@testing-library/react';

import {
  type DataQueryRequest,
  type DataQueryResponse,
  FieldType,
  LoadingState,
  locationUtil,
  textUtil,
} from '@grafana/data';
import { config } from '@grafana/runtime';

import { CloudWatchLink } from './components/QueryEditor/LogsQueryEditor/CloudWatchLink';
import { type CloudWatchLogsQuery } from './dataquery.gen';
import { setupMockedDataSource } from './mocks/CloudWatchDataSource';
import { RequestMock } from './mocks/Request';
import { validLogsQuery } from './mocks/queries';
import { type CloudWatchQuery } from './types';
import { addDataLinksToLogsResponse } from './utils/datalinks';

// Hosts the product is allowed to send someone to when it offers a CloudWatch console control.
const AWS_CONSOLE_HOST =
  /^(?:[^.]+\.)?(?:console\.aws\.amazon\.com|console\.amazonaws-us-gov\.com|console\.amazonaws\.cn)$/;

/**
 * Regions that terminate the console host before the AWS suffix.
 * Each one is a hostname an attacker can register, followed by a character the URL parser treats as the end of the host.
 */
const HOST_BREAKOUT_REGIONS = [
  'attacker.example/',
  'attacker.example#',
  'attacker.example?',
  'attacker.example\\',
  '@attacker.example/',
  'attacker.example:443/',
  'cn-attacker.example/',
  'us-gov-attacker.example#',
];

const LEGITIMATE_REGIONS = ['us-east-1', 'us-gov-west-1', 'cn-northwest-1'];

function assertConsoleHrefStaysOnAws(href: string | null | undefined) {
  if (href == null || href === '' || href === 'about:blank') {
    return;
  }

  let parsed: URL;
  try {
    parsed = new URL(href);
  } catch {
    return;
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return;
  }

  expect(parsed.hostname).toMatch(AWS_CONSOLE_HOST);
}

async function logsInsightsButtonHref(region: string): Promise<string | null> {
  const { datasource } = setupMockedDataSource();
  const query: CloudWatchLogsQuery = { ...validLogsQuery, region };
  const panelData = {
    timeRange: RequestMock.range,
    request: RequestMock,
    state: LoadingState.Done,
    series: [],
  };

  // First paint has no request range, so the button href is still the initial empty value.
  // The second paint is what the editor shows after a logs query is issued.
  const { rerender } = render(<CloudWatchLink query={query} datasource={datasource} panelData={undefined} />);
  await act(async () => {
    rerender(<CloudWatchLink query={query} datasource={datasource} panelData={panelData} />);
  });

  const link = await screen.findByRole('link', { name: 'CloudWatch Logs Insights' });
  // A second act flushes the effect that copies the console URL onto the button.
  await act(async () => {});
  return link.getAttribute('href');
}

async function logRowConsoleHref(region: string): Promise<string | undefined> {
  const { datasource } = setupMockedDataSource();
  const response: DataQueryResponse = {
    data: [
      {
        refId: 'A',
        fields: [{ name: '@message', config: {}, values: ['log line'], type: FieldType.string }],
      },
    ],
  };
  const request = {
    targets: [
      {
        refId: 'A',
        queryMode: 'Logs',
        region,
        expression: 'fields @message',
        logGroupNames: ['app-logs'],
      },
    ],
    range: RequestMock.range,
    scopedVars: {},
  } as DataQueryRequest<CloudWatchQuery>;

  await addDataLinksToLogsResponse(
    response,
    request,
    datasource.resources.replaceVariableAndDisplayWarningIfMulti.bind(datasource.resources),
    datasource.resources.expandVariableToArray.bind(datasource.resources),
    datasource.resources.getActualRegion.bind(datasource.resources)
  );

  const consoleField = response.data[0].fields.find(
    (field: { config?: { links?: Array<{ title?: string; url?: string }> } }) =>
      field.config?.links?.some((link) => link.title === 'View in CloudWatch console')
  );
  const url = consoleField?.config?.links?.[0]?.url;
  if (!url) {
    return undefined;
  }

  // Same transforms as LinkSrv.getDataLinkUIModel before the href is followed.
  return textUtil.sanitizeUrl(locationUtil.assureBaseUrl(url.replace(/\n/g, '')));
}

describe('CloudWatch console links stay on an AWS console host', () => {
  describe('CloudWatch Logs Insights button', () => {
    it.each(HOST_BREAKOUT_REGIONS)('does not navigate to a region-chosen host for %j', async (region) => {
      assertConsoleHrefStaysOnAws(await logsInsightsButtonHref(region));
    });

    it.each(LEGITIMATE_REGIONS)('still opens the AWS console for %j', async (region) => {
      const href = await logsInsightsButtonHref(region);
      expect(href).toBeTruthy();
      assertConsoleHrefStaysOnAws(href);
    });
  });

  describe('log row View in CloudWatch console link', () => {
    const originalToggle = config.featureToggles.cloudWatchLogsInsightsDataLinks;

    beforeEach(() => {
      // @ts-expect-error the toggle is read by the logs response even though it is not in the generated registry
      config.featureToggles.cloudWatchLogsInsightsDataLinks = true;
    });

    afterEach(() => {
      // @ts-expect-error see beforeEach
      config.featureToggles.cloudWatchLogsInsightsDataLinks = originalToggle;
    });

    it.each(HOST_BREAKOUT_REGIONS)('does not navigate to a region-chosen host for %j', async (region) => {
      assertConsoleHrefStaysOnAws(await logRowConsoleHref(region));
    });

    it.each(LEGITIMATE_REGIONS)('still opens the AWS console for %j', async (region) => {
      const href = await logRowConsoleHref(region);
      expect(href).toBeTruthy();
      assertConsoleHrefStaysOnAws(href);
    });
  });
});
