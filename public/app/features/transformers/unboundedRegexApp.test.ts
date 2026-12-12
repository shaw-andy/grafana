import * as path from 'path';

import {
  bundleRegexHarness,
  MATCH_BUDGET_MS,
  removeBundle,
  runBundledRegexCase,
} from '../../../../packages/grafana-data/src/transformations/boundedRegexWorker';

import type { AppRegexCaseDetail } from './unboundedRegexAppHarness';

const evilName = `${'a'.repeat(30)}!`;

/**
 * The same unbounded compile also runs for saved variable regexes, the extract-fields
 * parser, series overrides, and datasource variables when a viewer opens a dashboard.
 */
describe('unbounded regex outside the transformation pipeline', () => {
  let bundlePath: string;

  beforeAll(async () => {
    bundlePath = await bundleRegexHarness(path.join(__dirname, 'unboundedRegexAppHarness.ts'));
  }, 120_000);

  afterAll(() => {
    removeBundle(bundlePath);
  });

  async function settle(id: string): Promise<AppRegexCaseDetail> {
    return runBundledRegexCase(bundlePath, id);
  }

  it('query variable regex still captures a group', async () => {
    const detail = await settle('query-variable-plain-still-captures');
    expect(detail.threw).toBe(false);
    expect(detail.optionText).toBe('db');
  });

  it('series override regex still matches a slash-delimited alias', async () => {
    const detail = await settle('series-override-plain-still-matches');
    expect(detail.threw).toBe(false);
    expect(detail.linesShown).toBe(true);
  });

  async function expectNoStall(id: string, assertUnmatched: (detail: AppRegexCaseDetail) => void) {
    const started = Date.now();
    const detail = await settle(id);
    expect(Date.now() - started).toBeLessThan(MATCH_BUDGET_MS);
    if (!detail.threw) {
      assertUnmatched(detail);
    }
  }

  it('query variable regex, unmarked pattern', async () => {
    await expectNoStall('query-variable-nested-plain', (detail) => {
      expect(detail.optionCount).toBe(0);
    });
  });

  it('query variable regex, slash-delimited pattern', async () => {
    await expectNoStall('query-variable-nested-slash', (detail) => {
      expect(detail.optionCount).toBe(0);
    });
  });

  it('extract fields regexp parser', async () => {
    await expectNoStall('extract-fields-nested-slash', (detail) => {
      expect(detail.extracted).toBe(false);
    });
  });

  it('graph series override alias', async () => {
    await expectNoStall('series-override-nested-slash', (detail) => {
      expect(detail.linesShown).toBe(false);
    });
  });

  it('datasource variable regex, unmarked pattern', async () => {
    await expectNoStall('datasource-variable-nested-plain', (detail) => {
      expect(detail.optionText).not.toBe(evilName);
    });
  });

  it('datasource variable regex, slash-delimited pattern', async () => {
    await expectNoStall('datasource-variable-nested-slash', (detail) => {
      expect(detail.optionText).not.toBe(evilName);
    });
  });
});
