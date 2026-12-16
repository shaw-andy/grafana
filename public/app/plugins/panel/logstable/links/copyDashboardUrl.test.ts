import { dateTime } from '@grafana/data';
import { config } from '@grafana/runtime';
import { FlagKeys } from '@grafana/runtime/internal';
import { setTestFlags } from '@grafana/test-utils/unstable';

import { createShortLink } from 'app/core/utils/shortLinks';

import { copyLogsTableDashboardUrl } from './copyDashboardUrl';

const mockPostShortURL = jest.fn(() => Promise.resolve({ url: 'http://localhost/goto/abc?orgId=1' }));

jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  getBackendSrv: () => ({
    post: (...args: unknown[]) => mockPostShortURL(...args),
  }),
}));

const loginQueryValue = 'placeholder-auth-token';

describe('copyLogsTableDashboardUrl', () => {
  beforeEach(() => {
    setTestFlags({ [FlagKeys.UseKubernetesShortURLsAPI]: false });
    config.appSubUrl = '';
    mockPostShortURL.mockClear();
    mockPostShortURL.mockImplementation(() => Promise.resolve({ url: 'http://localhost/goto/abc?orgId=1' }));
    if ('clear' in createShortLink) {
      (createShortLink as { clear: () => void }).clear();
    }
    window.history.pushState(
      {},
      '',
      `/d/abc/logs?orgId=1&from=now-1h&to=now&auth_token=${loginQueryValue}`
    );
    Object.assign(navigator, {
      clipboard: {
        writeText: jest.fn().mockResolvedValue(undefined),
        write: undefined,
      },
    });
    window.isSecureContext = true;
  });

  it('does not put the page login credential into the permalink or the stored short link', async () => {
    const returned = copyLogsTableDashboardUrl('row-1', {
      from: dateTime('2020-01-01T00:00:00.000Z'),
      to: dateTime('2020-01-01T01:00:00.000Z'),
      raw: { from: '2020-01-01T00:00:00.000Z', to: '2020-01-01T01:00:00.000Z' },
    });

    expect(returned).toEqual(expect.any(String));
    const returnedParams = new URL(returned!).searchParams;
    expect(returnedParams.getAll('auth_token')).toEqual([]);
    expect(returned).not.toContain(loginQueryValue);
    expect(returnedParams.get('orgId')).toBe('1');
    expect(returned).toContain('row-1');

    await Promise.resolve();
    await Promise.resolve();

    expect(mockPostShortURL).toHaveBeenCalled();
    const storedPath = String(mockPostShortURL.mock.calls[0][1].path);
    const storedParams = new URLSearchParams(storedPath.split('?')[1] ?? '');
    expect(storedParams.getAll('auth_token')).toEqual([]);
    expect(storedPath).not.toContain(loginQueryValue);
    expect(storedParams.get('orgId')).toBe('1');
  });
});
