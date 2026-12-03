import { dateTime } from '@grafana/data';

import { getTimeRange } from './timeRange';

const FROZEN_NOW = '2014-01-01T06:06:06.666Z';

describe('getTimeRange', () => {
  beforeEach(() => {
    jest.useFakeTimers({ now: dateTime(FROZEN_NOW).valueOf() });
  });

  afterEach(() => {
    jest.useRealTimers();
  });

  it('parses a normal dashboard range', () => {
    const range = getTimeRange({ from: 'now-6h', to: 'now' });
    expect(range.from.toISOString()).toBe('2014-01-01T00:06:06.666Z');
    expect(range.to.toISOString()).toBe('2014-01-01T06:06:06.666Z');
  });

  it('does not apply every offset in a saved time string', () => {
    const range = getTimeRange({ from: 'now' + '+1s'.repeat(32), to: 'now' + '-1s'.repeat(32) });
    expect(range.from).toBeUndefined();
    expect(range.to).toBeUndefined();
  });
});
