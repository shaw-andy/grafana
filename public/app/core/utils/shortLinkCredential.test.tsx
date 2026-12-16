import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { type ComponentProps } from 'react';
import { render } from 'test/test-utils';

import {
  CoreApp,
  createDataFrame,
  DataFrameType,
  FieldType,
  getDefaultTimeRange,
  LoadingState,
  LogsDedupStrategy,
  LogsSortOrder,
  EventBusSrv,
} from '@grafana/data';
import { config, locationService } from '@grafana/runtime';
import { FlagKeys } from '@grafana/runtime/internal';
import { SceneTimeRange } from '@grafana/scenes';
import { setTestFlags } from '@grafana/test-utils/unstable';
import { DashboardScene } from 'app/features/dashboard-scene/scene/DashboardScene';
import { ShortLinkButtonMenu } from 'app/features/explore/ShortLinkButtonMenu';
import { LogsPanel } from 'app/plugins/panel/logs/LogsPanel';
import { copyLogsTableDashboardUrl } from 'app/plugins/panel/logstable/links/copyDashboardUrl';
import { configureStore } from 'app/store/configureStore';

import { createDashboardShareUrl, createShortLink } from './shortLinks';

const LOGIN_QUERY = 'auth_token';
const LOGIN_VALUE = 'PLACEHOLDER_AUTH_TOKEN';

type StoredRequest = { url: string; path: string };

const mockStoredRequests: StoredRequest[] = [];

jest.mock('@grafana/runtime', () => {
  const actual = jest.requireActual('@grafana/runtime');
  const { of } = require('rxjs');
  return {
    ...actual,
    getAppEvents: () => ({
      publish: () => undefined,
      subscribe: () => ({ unsubscribe: () => undefined }),
      getStream: () => ({ subscribe: () => ({ unsubscribe: () => undefined }) }),
      removeAllListeners: () => undefined,
      newScopedBus: () => undefined,
    }),
    getBackendSrv: () => ({
      post: async (url: string, body: { path: string }) => {
        mockStoredRequests.push({ url, path: body.path });
        return { url: `${window.location.origin}/goto/abc?orgId=1` };
      },
      fetch: (options: { url: string; data?: { spec?: { path?: string } } }) => {
        const path = options.data?.spec?.path ?? '';
        mockStoredRequests.push({ url: options.url, path });
        return of({
          data: {
            apiVersion: 'shorturl.grafana.app/v1beta1',
            kind: 'ShortURL',
            metadata: { name: 'abc', namespace: 'default' },
            spec: { path },
          },
        });
      },
      get: () => Promise.resolve({}),
    }),
  };
});

function pageAddress(): string {
  const url = new URL(window.location.href);
  url.pathname = '/d/dash-uid/slug';
  url.search = '';
  url.searchParams.set('orgId', '1');
  url.searchParams.set('from', '1000');
  url.searchParams.set('to', '2000');
  url.searchParams.set(LOGIN_QUERY, LOGIN_VALUE);
  return url.toString();
}

function expectStoredPathOmitsLogin(path: string) {
  const parsed = new URL(path, window.location.origin);
  expect(parsed.searchParams.has(LOGIN_QUERY)).toBe(false);
  expect(path).not.toContain(LOGIN_VALUE);
}

beforeEach(() => {
  mockStoredRequests.length = 0;
  configureStore();
  config.appSubUrl = '';
  document.execCommand = jest.fn(() => true);
  window.isSecureContext = false;
  setTestFlags({ [FlagKeys.UseKubernetesShortURLsAPI]: false });
  window.history.pushState({}, '', pageAddress().replace(window.location.origin, ''));
  locationService.push('/d/dash-uid/slug?orgId=1&from=1000&to=2000&auth_token=' + LOGIN_VALUE);
  if ('clear' in createShortLink) {
    (createShortLink as { clear: () => void }).clear();
  }
});


describe('short links must not keep a URL login query', () => {
  it('does not persist the login query when the legacy short URL API stores a page address', async () => {
    await createShortLink(pageAddress());

    expect(mockStoredRequests).toHaveLength(1);
    expect(mockStoredRequests[0].url).toContain('/api/short-urls');
    const parsed = new URL(mockStoredRequests[0].path, window.location.origin);
    expect(parsed.searchParams.get('orgId')).toBe('1');
    expect(parsed.searchParams.get('from')).toBe('1000');
    expect(parsed.pathname.endsWith('/d/dash-uid/slug') || parsed.pathname === 'd/dash-uid/slug').toBe(true);
    expectStoredPathOmitsLogin(mockStoredRequests[0].path);
  });

  it('does not persist the login query when the Kubernetes short URL API stores a page address', async () => {
    setTestFlags({ [FlagKeys.UseKubernetesShortURLsAPI]: true });

    await createShortLink(pageAddress());

    expect(mockStoredRequests).toHaveLength(1);
    expect(mockStoredRequests[0].url).toContain('/apis/');
    expect(mockStoredRequests[0].url).not.toContain('/api/short-urls');
    const parsed = new URL(mockStoredRequests[0].path, window.location.origin);
    expect(parsed.searchParams.get('orgId')).toBe('1');
    expectStoredPathOmitsLogin(mockStoredRequests[0].path);
  });

  it('does not put the login query in a dashboard share URL taken from the current page', () => {
    locationService.push('/d/original-dashboard-uid/my-dashboard?orgId=1&auth_token=' + LOGIN_VALUE);

    const dashboard = new DashboardScene({
      uid: 'original-dashboard-uid',
      meta: { isSnapshot: false, slug: 'my-dashboard' },
      $timeRange: new SceneTimeRange({}),
    });

    const relative = createDashboardShareUrl(
      dashboard,
      { useAbsoluteTimeRange: false, theme: 'current', useShortUrl: true },
    );
    const absolute = createDashboardShareUrl(
      dashboard,
      { useAbsoluteTimeRange: false, theme: 'current', useShortUrl: false },
    );

    for (const url of [relative, absolute]) {
      expect(url).toContain('original-dashboard-uid');
      expectStoredPathOmitsLogin(url);
    }
  });
});

describe('log permalinks must not publish the page login query', () => {
  it('does not store the login query when the logs panel copies a link to a log line', async () => {
    const timeRange = getDefaultTimeRange();
    const props = {
      data: {
        error: undefined,
        request: {
          panelId: 4,
          app: CoreApp.Dashboard,
          requestId: 'A',
          timezone: 'browser',
          interval: '30s',
          intervalMs: 30000,
          maxDataPoints: 823,
          targets: [],
          range: timeRange,
          scopedVars: {},
          startTime: 1,
        },
        series: [
          createDataFrame({
            refId: 'A',
            fields: [
              { name: 'timestamp', type: FieldType.time, values: ['2019-04-26T09:28:11.352440161Z'] },
              { name: 'body', type: FieldType.string, values: ['logline text'] },
              { name: 'id', type: FieldType.string, values: ['line-1'] },
              { name: 'labels', type: FieldType.other, values: [{ app: 'common_app' }] },
            ],
            meta: { type: DataFrameType.LogLines },
          }),
        ],
        state: LoadingState.Done,
        timeRange,
      },
      timeZone: 'utc',
      timeRange,
      options: {
        showLabels: false,
        showTime: false,
        wrapLogMessage: false,
        showCommonLabels: false,
        prettifyLogMessage: false,
        sortOrder: LogsSortOrder.Descending,
        dedupStrategy: LogsDedupStrategy.none,
        enableLogDetails: false,
        showLogContextToggle: false,
      },
      title: 'Logs panel',
      id: 1,
      transparent: false,
      width: 400,
      height: 400,
      renderCounter: 0,
      fieldConfig: { defaults: {}, overrides: [] },
      eventBus: new EventBusSrv(),
      onOptionsChange: jest.fn(),
      onFieldConfigChange: jest.fn(),
      replaceVariables: jest.fn(),
      onChangeTimeRange: jest.fn(),
    } as ComponentProps<typeof LogsPanel>;

    render(<LogsPanel {...props} />);

    await userEvent.click(await screen.findByLabelText('Log menu'));
    await userEvent.click(await screen.findByText('Copy link to log line'));

    await waitFor(() => expect(mockStoredRequests.length).toBeGreaterThan(0));
    for (const request of mockStoredRequests) {
      expect(request.path).toContain('line-1');
      expectStoredPathOmitsLogin(request.path);
    }
  });

  it('does not copy or store the login query for a logs table permalink', async () => {
    const returned = copyLogsTableDashboardUrl('line-1', getDefaultTimeRange());

    expect(returned).toEqual(expect.any(String));
    expect(returned).toContain('line-1');
    expectStoredPathOmitsLogin(returned!);

    await waitFor(() => expect(mockStoredRequests.length).toBeGreaterThan(0));
    for (const request of mockStoredRequests) {
      expect(request.path).toContain('line-1');
      expectStoredPathOmitsLogin(request.path);
    }
  });

  it('does not store the login query when Explore copies a shortened link to the current page', async () => {
    render(<ShortLinkButtonMenu hideText={false} />);

    await userEvent.click(screen.getByRole('button', { name: 'Copy shortened URL' }));

    await waitFor(() => expect(mockStoredRequests.length).toBeGreaterThan(0));
    for (const request of mockStoredRequests) {
      expect(request.path).toContain('dash-uid');
      expectStoredPathOmitsLogin(request.path);
    }
  });
});
