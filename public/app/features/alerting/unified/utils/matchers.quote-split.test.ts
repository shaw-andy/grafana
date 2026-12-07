import { locationSearchToObject } from '@grafana/runtime';
import { type Matcher } from 'app/plugins/datasource/alertmanager/types';

import { getFiltersFromUrlParams, getSilenceFiltersFromUrlParams } from './misc';
import {
  normalizeMatchers,
  parseMatcherToArray,
  parsePromQLStyleMatcher,
  parsePromQLStyleMatcherLoose,
  parsePromQLStyleMatcherLooseSafe,
  parseQueryParamMatchers,
} from './matchers';

/**
 * A few thousand commas is only tens of milliseconds. The split is quadratic, so a
 * query string that still fits in the server's default 1MB header limit blocks the tab.
 * 40k commas was about one second per parse on Node 22 when this test was added.
 */
const ATTACK_COMMAS = 40_000;
const BUDGET_MS = 200;

function quotedCommaAttack(commas = ATTACK_COMMAS): string {
  return ','.repeat(commas) + '"';
}

function expectWithinBudget(run: () => void): void {
  const started = performance.now();
  run();
  const elapsed = performance.now() - started;
  expect(elapsed).toBeLessThan(BUDGET_MS);
}

describe('quoted-comma matcher split', () => {
  jest.setTimeout(30_000);

  it('keeps a comma inside quotes attached to that matcher value', () => {
    expect(parsePromQLStyleMatcherLooseSafe('foo="a,b",bar=c')).toEqual<Matcher[]>([
      { name: 'foo', value: 'a,b', isRegex: false, isEqual: true },
      { name: 'bar', value: 'c', isRegex: false, isEqual: true },
    ]);
  });

  it('returns no matchers for a long comma run with one trailing quote', () => {
    const attack = quotedCommaAttack();
    let parsed: Matcher[] = [];
    expectWithinBudget(() => {
      parsed = parsePromQLStyleMatcherLooseSafe(attack);
    });
    expect(parsed).toEqual([]);
  });

  it('rejects that input from the throwing parser within the same budget', () => {
    const attack = quotedCommaAttack();
    expectWithinBudget(() => {
      expect(() => parsePromQLStyleMatcherLoose(attack)).toThrow();
    });
  });

  it('rejects a braced copy from parsePromQLStyleMatcher within the budget', () => {
    const attack = `{${quotedCommaAttack()}}`;
    expectWithinBudget(() => {
      expect(() => parsePromQLStyleMatcher(attack)).toThrow();
    });
  });

  it('rejects a braced copy from parseMatcherToArray within the budget', () => {
    const attack = `{${quotedCommaAttack()}}`;
    expectWithinBudget(() => {
      expect(() => parseMatcherToArray(attack)).toThrow();
    });
  });

  it('rejects a braced route matcher from normalizeMatchers within the budget', () => {
    const attack = `{${quotedCommaAttack()}}`;
    expectWithinBudget(() => {
      expect(() => normalizeMatchers({ matchers: [attack] })).toThrow();
    });
  });

  it('returns no matchers for the silence-form matcher query param within the budget', () => {
    const attack = quotedCommaAttack();
    const params = new URLSearchParams(`matcher=${encodeURIComponent(attack)}`);
    let parsed: Matcher[] = [];
    expectWithinBudget(() => {
      parsed = parseQueryParamMatchers(params.getAll('matcher'));
    });
    expect(parsed).toEqual([]);
  });

  it('parses alert-group and silence queryString values from the page address within the budget', () => {
    const attack = quotedCommaAttack();
    const search = `?queryString=${encodeURIComponent(attack)}`;
    const queryParams = locationSearchToObject(search);
    const alertGroupFilters = getFiltersFromUrlParams(queryParams);
    const silenceFilters = getSilenceFiltersFromUrlParams(queryParams);

    expect(alertGroupFilters.queryString).toBe(attack);
    expect(silenceFilters.queryString).toBe(attack);

    // AlertGroups parses with the safe helper, then MatcherFilter parses again with the throwing helper.
    let alertGroupMatchers: Matcher[] = [];
    expectWithinBudget(() => {
      alertGroupMatchers = parsePromQLStyleMatcherLooseSafe(alertGroupFilters.queryString ?? '');
      expect(() => parsePromQLStyleMatcherLoose(alertGroupFilters.queryString ?? '')).toThrow();
    });
    expect(alertGroupMatchers).toEqual([]);

    // SilencesFilter parses on mount, and SilencesTable parses again while filtering.
    let silenceMatchers: Matcher[] = [];
    expectWithinBudget(() => {
      silenceMatchers = parsePromQLStyleMatcherLooseSafe(silenceFilters.queryString ?? '');
      silenceMatchers = parsePromQLStyleMatcherLooseSafe(silenceFilters.queryString ?? '');
    });
    expect(silenceMatchers).toEqual([]);
  });

  it('parses notification-policy and alert-rule queryString values from the page address within the budget', () => {
    const attack = quotedCommaAttack();
    const search = `?queryString=${encodeURIComponent(attack)}`;
    const params = new URLSearchParams(search);
    const queryString = params.get('queryString') ?? '';

    expect(queryString).toBe(attack);

    // NotificationPoliciesFilter parses once in useMemo and again while validating the field.
    // useRulesFilter reads the same legacy queryString on the alert rule list.
    let matchers: Matcher[] = [];
    expectWithinBudget(() => {
      matchers = parsePromQLStyleMatcherLooseSafe(queryString);
      expect(() => parsePromQLStyleMatcherLoose(queryString)).toThrow();
      matchers = parsePromQLStyleMatcherLooseSafe(queryString);
    });
    expect(matchers).toEqual([]);
  });

  it('parses the folder-view labelFilter query param within the budget', () => {
    const attack = quotedCommaAttack();
    const params = new URLSearchParams(`labelFilter=${encodeURIComponent(attack)}`);
    const labelFilter = params.get('labelFilter') ?? '';

    expect(labelFilter).toBe(attack);

    let matchers: Matcher[] = [];
    expectWithinBudget(() => {
      matchers = parsePromQLStyleMatcherLooseSafe(labelFilter);
    });
    expect(matchers).toEqual([]);
  });
});
