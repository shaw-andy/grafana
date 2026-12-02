import { act } from '@testing-library/react';
import { render } from 'test/test-utils';

import { config, locationService, registerEchoBackend, setEchoSrv } from '@grafana/runtime';
import { GrafanaRouteWrapper } from 'app/core/navigation/GrafanaRoute';
import { Echo } from 'app/core/services/echo/Echo';

import { GA4EchoBackend } from './GA4Backend';
import { GAEchoBackend } from './GABackend';
import { PostHogBackend } from './PostHogBackend';

jest.mock('../../utils', () => ({
  ...jest.requireActual('../../utils'),
  loadScript: jest.fn(() => Promise.resolve()),
}));

const CREDENTIAL_VALUE = 'placeholder';

const INITIAL_PAGE = '/d/uid?orgId=1&not_auth_token=keep&auth_token=placeholder&from=now-6h&var-cluster=prod#panel-1';
const NEXT_PAGE = '/d/uid?orgId=1&not_auth_token=keep&auth_token=placeholder&from=now-1h&var-cluster=prod#panel-2';

type ReportedPage = { sink: 'posthog' | 'ga4' | 'universal-analytics'; page: string };

function queryFromReportedPage(page: string): URLSearchParams {
  const hashIndex = page.indexOf('#');
  const withoutHash = hashIndex === -1 ? page : page.slice(0, hashIndex);
  const queryIndex = withoutHash.indexOf('?');
  return new URLSearchParams(queryIndex === -1 ? '' : withoutHash.slice(queryIndex));
}

function pagesReportedToAnalytics(): ReportedPage[] {
  const reported: ReportedPage[] = [];

  const posthog = window.posthog as unknown;
  if (Array.isArray(posthog)) {
    for (const entry of posthog) {
      if (!Array.isArray(entry) || entry[0] !== 'capture' || entry[1] !== '$pageview') {
        continue;
      }
      const properties = entry[2] as { path?: unknown };
      reported.push({ sink: 'posthog', page: String(properties?.path ?? '') });
    }
  }

  for (const entry of window.dataLayer ?? []) {
    const args = Array.from(entry as ArrayLike<unknown>);
    if (args[0] !== 'event' || args[1] !== 'page_view') {
      continue;
    }
    const params = args[2] as { page_path?: unknown };
    reported.push({ sink: 'ga4', page: String(params?.page_path ?? '') });
  }

  const gaQueue = (window.ga as { q?: Array<ArrayLike<unknown>> } | undefined)?.q ?? [];
  for (const entry of gaQueue) {
    const args = Array.from(entry);
    const fields = args[1];
    if (args[0] === 'set' && fields !== null && typeof fields === 'object' && 'page' in fields) {
      reported.push({ sink: 'universal-analytics', page: String((fields as { page: unknown }).page ?? '') });
    }
  }

  return reported;
}

function expectCredentialDropped(page: string) {
  const params = queryFromReportedPage(page);
  expect(params.get('auth_token')).toBeNull();
  expect(page).not.toContain(CREDENTIAL_VALUE);
  expect(page.startsWith('/grafana/d/uid')).toBe(true);
  expect(params.get('orgId')).toBe('1');
  expect(params.get('not_auth_token')).toBe('keep');
  expect(params.get('var-cluster')).toBe('prod');
}

describe('analytics page views with JWT URL login', () => {
  let previousAppSubUrl: string;

  beforeEach(() => {
    previousAppSubUrl = config.appSubUrl;
    config.appSubUrl = '/grafana';

    delete window.posthog;
    delete window.gtag;
    window.dataLayer = [];
    delete (window as { ga?: unknown }).ga;

    setEchoSrv(new Echo({ flushInterval: 60 * 60 * 1000 }));
    registerEchoBackend(new PostHogBackend({ postHogToken: 'ph-project-placeholder' }));
    registerEchoBackend(
      new GA4EchoBackend({
        googleAnalyticsId: 'G-PLACEHOLDER',
        googleAnalytics4SendManualPageViews: true,
      })
    );
    registerEchoBackend(new GAEchoBackend({ googleAnalyticsId: 'UA-PLACEHOLDER' }));
  });

  afterEach(() => {
    config.appSubUrl = previousAppSubUrl;
    delete window.posthog;
    delete window.gtag;
    window.dataLayer = [];
    delete (window as { ga?: unknown }).ga;
  });

  it('omits auth_token from page views reported when the route is opened and when the search changes', () => {
    render(<GrafanaRouteWrapper route={{ path: '/d/:uid', component: () => <div /> }} />, {
      historyOptions: { initialEntries: [INITIAL_PAGE] },
    });

    const opened = pagesReportedToAnalytics();
    expect(opened.map((entry) => entry.sink).sort()).toEqual(['ga4', 'posthog', 'universal-analytics']);
    for (const entry of opened) {
      expectCredentialDropped(entry.page);
      expect(queryFromReportedPage(entry.page).get('from')).toBe('now-6h');
      expect(entry.page.endsWith('#panel-1')).toBe(true);
    }

    act(() => {
      locationService.push(NEXT_PAGE);
    });

    const afterNavigation = pagesReportedToAnalytics();
    const latestBySink = new Map<ReportedPage['sink'], ReportedPage>();
    for (const entry of afterNavigation) {
      latestBySink.set(entry.sink, entry);
    }

    expect(Array.from(latestBySink.keys()).sort()).toEqual(['ga4', 'posthog', 'universal-analytics']);
    for (const entry of latestBySink.values()) {
      expectCredentialDropped(entry.page);
      expect(queryFromReportedPage(entry.page).get('from')).toBe('now-1h');
      expect(entry.page.endsWith('#panel-2')).toBe(true);
    }
  });

  it('omits auth_token when it is the only query parameter', () => {
    render(<GrafanaRouteWrapper route={{ path: '/d/:uid', component: () => <div /> }} />, {
      historyOptions: { initialEntries: ['/d/uid?auth_token=placeholder#panel-1'] },
    });

    const opened = pagesReportedToAnalytics();
    expect(opened.map((entry) => entry.sink).sort()).toEqual(['ga4', 'posthog', 'universal-analytics']);
    for (const entry of opened) {
      const params = queryFromReportedPage(entry.page);
      expect(params.get('auth_token')).toBeNull();
      expect(params.toString()).toBe('');
      expect(entry.page).not.toContain(CREDENTIAL_VALUE);
      expect(entry.page.startsWith('/grafana/d/uid')).toBe(true);
      expect(entry.page.endsWith('#panel-1')).toBe(true);
    }
  });
});
