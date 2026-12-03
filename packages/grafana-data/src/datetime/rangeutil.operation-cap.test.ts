import { isValidTimeSpan } from './rangeutil';

describe('isValidTimeSpan', () => {
  it('accepts one span and a variable', () => {
    expect(isValidTimeSpan('1m')).toBe(true);
    expect(isValidTimeSpan('0m')).toBe(true);
    expect(isValidTimeSpan('+3h')).toBe(true);
    expect(isValidTimeSpan('now-5m')).toBe(true);
    expect(isValidTimeSpan('$delay')).toBe(true);
    expect(isValidTimeSpan('+$delay')).toBe(true);
  });

  it('rejects a value whose first span is only a prefix of a longer chain', () => {
    expect(isValidTimeSpan('1s+1s')).toBe(false);
    expect(isValidTimeSpan('1s' + '+1s'.repeat(31))).toBe(false);
    expect(isValidTimeSpan('now-1s+1s')).toBe(false);
    expect(isValidTimeSpan('+1s+1s')).toBe(false);
    expect(isValidTimeSpan('1s-1s')).toBe(false);
    expect(isValidTimeSpan('1s/s')).toBe(false);
    expect(isValidTimeSpan('1mxyz')).toBe(false);
  });
});
