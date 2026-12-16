import { dateTime, type TimeRange } from '@grafana/data';
import { config, getBackendSrv, locationService } from '@grafana/runtime';
import { FlagKeys } from '@grafana/runtime/internal';
import { SceneTimeRange } from '@grafana/scenes';
import { setTestFlags } from '@grafana/test-utils/unstable';
import { shortURLAPIv1beta1 } from 'app/api/clients/shorturl/v1beta1';
import { DashboardScene } from 'app/features/dashboard-scene/scene/DashboardScene';
import { copyLogsTableDashboardUrl } from 'app/plugins/panel/logstable/links/copyDashboardUrl';
import { dispatch } from 'app/store/store';

import { createDashboardShareUrl, createShortLink } from './shortLinks';

// Obvious placeholder. This is not a credential.
const PAGE_LOGIN = 'url-login-placeholder';

jest.mock('app/store/store', () => ({
  dispatch: jest.fn(),
}));

jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  getBackendSrv: jest.fn(),
}));

function setAddress(href: string) {
  const url = new URL(href);
  Object.defineProperty(window, 'location', {
    configurable: true,
    value: {
      href: url.href,
      protocol: url.protocol,
      host: url.host,
      hostname: url.hostname,
      origin: url.origin,
      pathname: url.pathname,
      search: url.search,
    },
  });
}

function storedPathFromK8s(): string | undefined {
  const initiate = shortURLAPIv1beta1.endpoints.createShortUrl.initiate as jest.Mock;
  const arg = initiate.mock.calls.at(-1)?.[0] as { shortUrl?: { spec?: { path?: string } } } | undefined;
  return arg?.shortUrl?.spec?.path;
}

function storedPathFromLegacy(): string | undefined {
  const post = jest.mocked(getBackendSrv()).post as jest.Mock;
  const body = post.mock.calls.at(-1)?.[1] as { path?: string } | undefined;
  return body?.path;
}

function expectPageLoginOmitted(storedPath: string) {
  const parsed = new URL(storedPath, 'http://localhost');
  expect(parsed.searchParams.get('orgId')).toBe('1');
  expect(parsed.searchParams.has('auth_token')).toBe(false);
  expect(storedPath).not.toContain(PAGE_LOGIN);
}

beforeEach(() => {
  setAddress('http://localhost:3000/d/abc/logs?orgId=1&auth_token=' + PAGE_LOGIN + '&var-env=prod');
  config.appSubUrl = '';
  config.namespace = 'org-1';
  jest.replaceProperty(config.bootData, 'user', { ...config.bootData.user, orgId: 1 });
  document.execCommand = jest.fn();
  Object.assign(navigator, { clipboard: undefined });
  window.isSecureContext = false;

  jest.mocked(dispatch).mockResolvedValue({
    data: { metadata: { name: 'shortid', namespace: 'default' } },
  });
  jest.mocked(getBackendSrv).mockReturnValue({
    post: jest.fn().mockResolvedValue({ url: 'http://localhost:3000/goto/shortid?orgId=1' }),
  } as unknown as ReturnType<typeof getBackendSrv>);

  jest.spyOn(shortURLAPIv1beta1.endpoints.createShortUrl, 'initiate').mockImplementation(((request: unknown) => {
    return { type: 'shorturl/create', meta: { arg: request } };
  }) as typeof shortURLAPIv1beta1.endpoints.createShortUrl.initiate);

  if ('clear' in createShortLink) {
    (createShortLink as { clear: () => void }).clear();
  }
});

afterEach(() => {
  jest.restoreAllMocks();
});

describe('page login query is not stored in short links', () => {
  const timeRange: TimeRange = {
    from: dateTime(1577836800000),
    to: dateTime(1577840400000),
    raw: { from: '1577836800000', to: '1577840400000' },
  };

  it('logs table permalink keeps the log line and time range without the page login', async () => {
    setTestFlags({ [FlagKeys.UseKubernetesShortURLsAPI]: true });

    copyLogsTableDashboardUrl('line-1', timeRange);

    for (let i = 0; i < 20 && storedPathFromK8s() === undefined; i++) {
      await new Promise((resolve) => setTimeout(resolve, 0));
    }

    const storedPath = storedPathFromK8s();
    expect(storedPath).toBeDefined();
    const parsed = new URL(storedPath!, 'http://localhost');
    expect(parsed.pathname).toBe('/d/abc/logs');
    expect(parsed.searchParams.get('from')).toBe('1577836800000');
    expect(parsed.searchParams.get('to')).toBe('1577840400000');
    expect(JSON.parse(parsed.searchParams.get('panelState')!)).toEqual({ logs: { id: 'line-1' } });
    expect(parsed.searchParams.get('var-env')).toBe('prod');
    expectPageLoginOmitted(storedPath!);
  });

  it('short link creation omits the page login for a full page address', async () => {
    // Logs panel permalinks and Explore "Copy shortened URL" pass window.location.href here.
    setTestFlags({ [FlagKeys.UseKubernetesShortURLsAPI]: true });

    await createShortLink(window.location.href);

    expectPageLoginOmitted(storedPathFromK8s()!);
    const parsed = new URL(storedPathFromK8s()!, 'http://localhost');
    expect(parsed.searchParams.get('var-env')).toBe('prod');
  });

  it('short link creation omits the page login for the legacy short URL API', async () => {
    setTestFlags({ [FlagKeys.UseKubernetesShortURLsAPI]: false });

    await createShortLink(window.location.href);

    expectPageLoginOmitted(storedPathFromLegacy()!);
  });

  it('dashboard share links built from the current address omit the page login', async () => {
    setTestFlags({ [FlagKeys.UseKubernetesShortURLsAPI]: true });
    locationService.push('/d/abc/logs?orgId=1&auth_token=' + PAGE_LOGIN + '&var-env=prod');

    const dashboard = new DashboardScene({
      uid: 'abc',
      meta: { slug: 'logs' },
      $timeRange: new SceneTimeRange({}),
    });
    const shareUrl = createDashboardShareUrl(dashboard, {
      useAbsoluteTimeRange: false,
      theme: 'current',
      useShortUrl: true,
    });

    const shared = new URL(shareUrl, 'http://localhost');
    expect(shared.pathname).toBe('/d/abc/logs');
    expect(shared.searchParams.get('orgId')).toBe('1');
    expect(shared.searchParams.get('var-env')).toBe('prod');
    expect(shared.searchParams.has('auth_token')).toBe(false);
    expect(shareUrl).not.toContain(PAGE_LOGIN);

    await createShortLink(shareUrl);
    expectPageLoginOmitted(storedPathFromK8s()!);
    expect(new URL(storedPathFromK8s()!, 'http://localhost').searchParams.get('var-env')).toBe('prod');
  });
});
