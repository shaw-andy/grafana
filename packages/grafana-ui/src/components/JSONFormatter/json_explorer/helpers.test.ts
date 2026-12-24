import { formatString, getExternalLinkHref } from './helpers';

describe('JSONFormatter helpers', () => {
  describe('getExternalLinkHref', () => {
    const { host, hostname } = window.location;

    it('returns the address for http and https links to another host', () => {
      expect(getExternalLinkHref('http://example.com/logout')).toBe('http://example.com/logout');
      expect(getExternalLinkHref('https://example.com/a?b=1')).toBe('https://example.com/a?b=1');
    });

    it.each([
      `http://${host}/logout`,
      `http://${host}/logout?orgId=2`,
      `http://${host}/profile/switch-org/2`,
      `https://${hostname}/logout`,
      `http://${hostname}:8080/logout`,
      `http://user@${host}/logout`,
      `http://${host.toUpperCase()}/profile/switch-org/2`,
      `http://${hostname}./logout`,
      'http:/logout',
      'http:logout',
    ])('rejects %s because it resolves to the current host', (value) => {
      expect(getExternalLinkHref(value)).toBeUndefined();
    });

    it.each(['httpfoo:alert(1)', 'http-x://example.com', 'http://'])('rejects %s', (value) => {
      expect(getExternalLinkHref(value)).toBeUndefined();
    });
  });

  describe('escapeString', () => {
    it("does not escape strings that don't contain quotes", () => {
      const input = 'hello world';
      const expected = 'hello world';

      const result = formatString(input);
      expect(result).toEqual(expected);
    });

    it('does not escape strings that contain single quotes', () => {
      const input = `'hello world'`;
      const expected = `'hello world'`;

      const result = formatString(input);
      expect(result).toEqual(expected);
    });

    it('does escapes strings that contain one double quote', () => {
      const input = `"hello world`;
      const expected = `\\"hello world`;

      const result = formatString(input);
      expect(result).toEqual(expected);
    });

    it('does escapes strings that contain two double quotes', () => {
      const input = `"hello world"`;
      const expected = `\\"hello world\\"`;

      const result = formatString(input);
      expect(result).toEqual(expected);
    });

    it('does escapes a string that looks like JSON', () => {
      const input = `{"hello": "world"}`;
      const expected = `{\\"hello\\": \\"world\\"}`;

      const result = formatString(input);
      expect(result).toEqual(expected);
    });
  });
});
