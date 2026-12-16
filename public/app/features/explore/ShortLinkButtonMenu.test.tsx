import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { type ReactNode } from 'react';
import { Provider } from 'react-redux';

import { config, setEchoSrv } from '@grafana/runtime';
import { FlagKeys } from '@grafana/runtime/internal';
import { setTestFlags } from '@grafana/test-utils/unstable';
import { Echo } from 'app/core/services/echo/Echo';
import { createShortLink } from 'app/core/utils/shortLinks';
import { configureStore } from 'app/store/configureStore';
import { type ExploreState } from 'app/types/explore';

import { ShortLinkButtonMenu } from './ShortLinkButtonMenu';

const mockPostShortURL = jest.fn(() => Promise.resolve({ url: 'http://localhost/goto/abc?orgId=1' }));

jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  getBackendSrv: () => ({
    post: (...args: unknown[]) => mockPostShortURL(...args),
  }),
}));

const loginQueryValue = 'placeholder-auth-token';

function renderMenu(children: ReactNode) {
  const store = configureStore({
    explore: {
      panes: {},
    } as unknown as ExploreState,
  });
  return render(<Provider store={store}>{children}</Provider>);
}

describe('ShortLinkButtonMenu', () => {
  beforeAll(() => {
    setEchoSrv(new Echo());
  });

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
      `/explore?orgId=1&panes=%7B%7D&auth_token=${loginQueryValue}`
    );
    Object.assign(navigator, {
      clipboard: {
        writeText: jest.fn().mockResolvedValue(undefined),
        write: undefined,
      },
    });
    window.isSecureContext = true;
    Object.defineProperty(global, 'ClipboardItem', {
      configurable: true,
      writable: true,
      value: undefined,
    });
  });

  it('does not store the page login credential when copying a shortened Explore link', async () => {
    renderMenu(<ShortLinkButtonMenu hideText={false} />);

    await userEvent.click(screen.getByRole('button', { name: 'Copy shortened URL' }));

    await waitFor(() => expect(mockPostShortURL).toHaveBeenCalled());
    const storedPath = String(mockPostShortURL.mock.calls[0][1].path);
    const storedParams = new URLSearchParams(storedPath.split('?')[1] ?? '');
    expect(storedParams.getAll('auth_token')).toEqual([]);
    expect(storedPath).not.toContain(loginQueryValue);
    expect(storedPath).toContain('explore');
    expect(storedParams.get('orgId')).toBe('1');
    expect(storedParams.get('panes')).toBe('{}');
  });

  it('does not copy the page login credential when copying the full Explore address', async () => {
    renderMenu(<ShortLinkButtonMenu hideText={false} />);

    await userEvent.click(screen.getByRole('button', { name: 'Open copy link options' }));
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Copy URL' }));

    const writeText = navigator.clipboard.writeText as jest.Mock;
    expect(writeText).toHaveBeenCalled();
    const copied = String(writeText.mock.calls[0][0]);
    const copiedParams = new URL(copied).searchParams;
    expect(copiedParams.getAll('auth_token')).toEqual([]);
    expect(copied).not.toContain(loginQueryValue);
    expect(copied).toContain('/explore');
    expect(copiedParams.get('orgId')).toBe('1');
    expect(mockPostShortURL).not.toHaveBeenCalled();
  });
});
