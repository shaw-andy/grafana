import { removeUrlLoginParam } from './urlToken';

describe('removeUrlLoginParam', () => {
  it('removes the login param from an absolute URL and keeps the other params and the hash', () => {
    expect(
      removeUrlLoginParam('http://localhost:3000/d/abc/slug?orgId=1&auth_token=PLACEHOLDER&from=now-6h#panel')
    ).toBe('http://localhost:3000/d/abc/slug?orgId=1&from=now-6h#panel');
  });

  it('removes the login param from a relative path and a bare search string', () => {
    expect(removeUrlLoginParam('d/abc/slug?auth_token=PLACEHOLDER')).toBe('d/abc/slug');
    expect(removeUrlLoginParam('?auth_token=PLACEHOLDER&orgId=1')).toBe('?orgId=1');
  });

  it('removes every occurrence, including a percent-encoded param name', () => {
    const result = removeUrlLoginParam('/explore?auth_token=A&orgId=1&auth%5Ftoken=B&auth_token=C');

    expect(new URLSearchParams(result.split('?')[1]).has('auth_token')).toBe(false);
    expect(result).toBe('/explore?orgId=1');
  });

  it('returns URLs without the login param unchanged', () => {
    const url = 'http://localhost:3000/explore?left=%7B%22datasource%22:%22abc%22%7D&orgId=1#x';

    expect(removeUrlLoginParam(url)).toBe(url);
  });
});
