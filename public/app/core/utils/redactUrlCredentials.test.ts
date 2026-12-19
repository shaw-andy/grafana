import { redactUrlCredentials } from './redactUrlCredentials';

const credential = 'CREDENTIAL_PLACEHOLDER';

describe('redactUrlCredentials', () => {
  it.each([
    ['https://grafana.example/d/uid', 'https://grafana.example/d/uid'],
    ['/d/uid?orgId=1&var-a=b', '/d/uid?orgId=1&var-a=b'],
    [`/d/uid?auth_token=${credential}&orgId=1`, '/d/uid?auth_token=REDACTED&orgId=1'],
    [
      `https://grafana.example/d/uid?orgId=1&auth_token=${credential}`,
      'https://grafana.example/d/uid?orgId=1&auth_token=REDACTED',
    ],
    [`/d/uid?auth%5Ftoken=${credential}`, '/d/uid?auth%5Ftoken=REDACTED'],
    [`/d/uid?Auth_Token=${credential}`, '/d/uid?Auth_Token=REDACTED'],
    [`/login#access_token=${credential}&state=x`, '/login#access_token=REDACTED&state=x'],
    [`/d/uid?auth_token=${credential};x'y&orgId=1`, '/d/uid?auth_token=REDACTED&orgId=1'],
    [`failed to load /?auth_token=${credential} after retry`, 'failed to load /?auth_token=REDACTED after retry'],
  ])('redacts credential query parameters in %s', (input, expected) => {
    expect(redactUrlCredentials(input)).toBe(expected);
  });
});
