import { dateTimeParse } from './parser';
import * as dateMath from './datemath';
import { dateTime } from './moment_wrapper';
import { convertRawToRange } from './rangeutil';

/**
 * A saved dashboard time string is parsed on the viewer's main thread. One calendar step per
 * `+` / `-` / `/` is fine; a chain of them is not. Callers may keep a small fixed cap, but a
 * string with this many steps must be rejected, and the parser must not apply every step
 * before it rejects (that is the hang).
 */
const STEPS_THAT_MUST_REJECT = 32;
const MAX_CALENDAR_MUTATIONS = 16;

const FROZEN_NOW = '2014-01-01T06:06:06.666Z';

function repeated(step: string, count: number): string {
  return step.repeat(count);
}

describe('date math operation cap', () => {
  describe('expressions a dashboard already stores', () => {
    beforeEach(() => {
      jest.useFakeTimers({ now: dateTime(FROZEN_NOW).valueOf() });
    });

    afterEach(() => {
      jest.useRealTimers();
    });

    it('parses a single offset', () => {
      expect(dateMath.parse('now+5s', false, 'utc')!.toISOString()).toBe('2014-01-01T06:06:11.666Z');
      expect(dateMath.parse('now-5s', false, 'utc')!.toISOString()).toBe('2014-01-01T06:06:01.666Z');
      expect(dateMath.parse('now/d', false, 'utc')!.toISOString()).toBe('2014-01-01T00:00:00.000Z');
    });

    it('parses a two-step range and a four-step range', () => {
      expect(dateMath.parse('now-1d/d', false, 'utc')!.toISOString()).toBe('2013-12-31T00:00:00.000Z');
      expect(dateMath.parse('now-1h+30m/m-5m', false, 'utc')!.toISOString()).toBe('2014-01-01T05:31:00.000Z');
    });

    it('parses one fiscal rounding', () => {
      expect(dateMath.parse('now/fy', false, 'utc', 0)!.toISOString()).toBe('2014-01-01T00:00:00.000Z');
    });

    it('still rejects a number wider than one token', () => {
      expect(dateMath.parse('now+100000s', false, 'utc')).toBeUndefined();
    });
  });

  describe('chains longer than a small fixed cap', () => {
    const anchor = () => dateTime(FROZEN_NOW);

    function calendarMutationsOf(sample: ReturnType<typeof dateTime>) {
      const proto = Object.getPrototypeOf(sample);
      const add = jest.spyOn(proto, 'add');
      const subtract = jest.spyOn(proto, 'subtract');
      const startOf = jest.spyOn(proto, 'startOf');
      const endOf = jest.spyOn(proto, 'endOf');
      const stop = () => {
        add.mockRestore();
        subtract.mockRestore();
        startOf.mockRestore();
        endOf.mockRestore();
      };
      const count = () =>
        add.mock.calls.length + subtract.mock.calls.length + startOf.mock.calls.length + endOf.mock.calls.length;
      return { count, stop };
    }

    it.each([
      ['addition', '+1s', MAX_CALENDAR_MUTATIONS],
      ['subtraction', '-1s', MAX_CALENDAR_MUTATIONS],
      ['rounding', '/s', MAX_CALENDAR_MUTATIONS],
      // One fiscal step calls subtract and startOf. A cap may apply the retained steps, not the rest.
      ['fiscal rounding', '/fy', MAX_CALENDAR_MUTATIONS * 2],
    ])('rejects a %s chain from parseDateMath without applying every step', (_name, step, mutationBudget) => {
      const math = repeated(step, STEPS_THAT_MUST_REJECT);
      const probe = calendarMutationsOf(anchor());
      let parsed: ReturnType<typeof dateMath.parseDateMath> | undefined;
      try {
        parsed = dateMath.parseDateMath(math, anchor(), false, 0);
      } finally {
        const mutations = probe.count();
        probe.stop();
        expect(mutations).toBeLessThanOrEqual(mutationBudget);
      }
      expect(parsed).toBeUndefined();
    });

    it('rejects a mixed chain and a chain with whitespace between steps', () => {
      expect(dateMath.parseDateMath(repeated('+1s-1s', STEPS_THAT_MUST_REJECT / 2), anchor())).toBeUndefined();
      expect(dateMath.parse('now' + repeated('+ 1s', STEPS_THAT_MUST_REJECT), false, 'utc')).toBeUndefined();
    });

    it('rejects the same chain through parse, toDateTime, and isValid', () => {
      const from = 'now' + repeated('+1s', STEPS_THAT_MUST_REJECT);
      const anchored = `${FROZEN_NOW}||` + repeated('+1h', STEPS_THAT_MUST_REJECT);

      expect(dateMath.parse(from, false, 'utc')).toBeUndefined();
      expect(dateMath.parse(anchored, false, 'utc')).toBeUndefined();
      expect(dateMath.toDateTime(from, { roundUp: false, timezone: 'utc' })).toBeUndefined();
      expect(dateMath.isValid(from)).toBe(false);
    });

    it('does not apply the chain when dateTimeParse checks and then parses', () => {
      jest.useFakeTimers({ now: dateTime(FROZEN_NOW).valueOf() });
      try {
        const parsed = dateTimeParse('now' + repeated('+1s', STEPS_THAT_MUST_REJECT), { timeZone: 'utc' });
        expect(Math.abs(parsed.valueOf() - dateTime(FROZEN_NOW).valueOf())).toBeLessThan(5000);
      } finally {
        jest.useRealTimers();
      }
    });

    it('does not apply the chain when a raw dashboard range is converted', () => {
      jest.useFakeTimers({ now: dateTime(FROZEN_NOW).valueOf() });
      try {
        const range = convertRawToRange({ from: 'now' + repeated('+1s', STEPS_THAT_MUST_REJECT), to: 'now' }, 'utc');
        expect(Math.abs(range.from.valueOf() - dateTime(FROZEN_NOW).valueOf())).toBeLessThan(5000);
        expect(Math.abs(range.to.valueOf() - dateTime(FROZEN_NOW).valueOf())).toBeLessThan(5000);
      } finally {
        jest.useRealTimers();
      }
    });

    it('rejects the now-delay composition evaluateTimeRange builds', () => {
      const delay = '1s' + repeated('+1s', STEPS_THAT_MUST_REJECT - 1);
      const probe = calendarMutationsOf(anchor());
      let parsed: ReturnType<typeof dateMath.toDateTime> | undefined;
      try {
        parsed = dateMath.toDateTime('now-' + delay, { roundUp: true, timezone: 'utc', now: anchor() });
      } finally {
        const mutations = probe.count();
        probe.stop();
        expect(mutations).toBeLessThanOrEqual(MAX_CALENDAR_MUTATIONS);
      }
      expect(parsed).toBeUndefined();
    });
  });
});
