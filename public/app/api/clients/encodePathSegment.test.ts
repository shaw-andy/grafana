import { validatePath } from '@grafana/data';

import { encodePathSegment } from './encodePathSegment';

describe('encodePathSegment', () => {
  it('keeps plain identifiers unchanged', () => {
    expect(encodePathSegment('aeh3kx9f0wqo0c')).toBe('aeh3kx9f0wqo0c');
    expect(encodePathSegment('platform.team')).toBe('platform.team');
  });

  it('encodes path separators so the value stays one segment', () => {
    expect(encodePathSegment('a/b?c#d')).toBe('a%2Fb%3Fc%23d');
  });

  it.each(['.', '..', '../../logout', '..\\..\\logout'])(
    'produces a path that validatePath rejects for %s',
    (value) => {
      expect(() => validatePath(`/api/teams/${encodePathSegment(value)}`)).toThrow();
    }
  );
});
