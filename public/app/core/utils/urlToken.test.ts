import { loadUrlToken } from './urlToken';

describe('loadUrlToken', () => {
  const originalHref = window.location.href;

  afterEach(() => {
    window.history.replaceState({}, '', originalHref);
  });

  it('returns the auth_token value and removes that parameter from the browser address', () => {
    const credential = 'placeholder-token';
    window.history.replaceState({}, '', `/d/abc?orgId=1&auth_token=${credential}&from=now-1h`);

    const token = loadUrlToken();

    expect(token).toBe(credential);
    expect(window.location.pathname).toBe('/d/abc');
    expect(window.location.search).toContain('orgId=1');
    expect(window.location.search).toContain('from=now-1h');
    expect(window.location.search).not.toContain(credential);
    expect(window.location.search).not.toContain('auth_token');

    // Later API calls still receive the value that was read, after the address is clean.
    window.history.replaceState({}, '', '/d/abc?orgId=1&from=now-1h');
    expect(loadUrlToken()).toBe(credential);
  });
});
