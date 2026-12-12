import * as path from 'path';

import { bundleRegexHarness, MATCH_BUDGET_MS, removeBundle, runBundledRegexCase } from './boundedRegexWorker';
import { evilSubject, type RegexCaseDetail } from './unboundedRegexHarness';

/**
 * Saved panel transformations and value mappings compile their patterns with
 * the JavaScript RegExp constructor and match them on the thread that renders
 * the dashboard. These cases fail while a nested quantifier can stall that match.
 */
describe('unbounded regex in saved transformations', () => {
  let bundlePath: string;

  beforeAll(async () => {
    bundlePath = await bundleRegexHarness(path.join(__dirname, 'unboundedRegexHarness.ts'));
  }, 60_000);

  afterAll(() => {
    removeBundle(bundlePath);
  });

  async function settle(id: string): Promise<RegexCaseDetail> {
    return runBundledRegexCase(bundlePath, id);
  }

  describe('ordinary patterns still match', () => {
    it('renames with an unmarked pattern', async () => {
      const detail = await settle('rename-plain-still-renames');
      expect(detail.threw).toBe(false);
      expect(detail.displayName).toBe('db');
    });

    it('renames with a slash-delimited pattern', async () => {
      const detail = await settle('rename-slash-still-renames');
      expect(detail.threw).toBe(false);
      expect(detail.displayName).toBe('db');
    });

    it('keeps a frame whose name matches an unmarked frame filter', async () => {
      const detail = await settle('frame-name-filter-plain-still-matches');
      expect(detail.threw).toBe(false);
      expect(detail.frameCount).toBe(1);
    });

    it('keeps a row that matches a filter-by-value regex', async () => {
      const detail = await settle('filter-by-value-plain-still-keeps');
      expect(detail.threw).toBe(false);
      expect(detail.rowCount).toBe(1);
    });

    it('replaces a value-mapping regex', async () => {
      const detail = await settle('value-mapping-plain-still-replaces');
      expect(detail.threw).toBe(false);
      expect(detail.mappedText).toBe('world');
    });
  });

  describe(`nested quantifiers finish within ${MATCH_BUDGET_MS}ms and do not match a failing subject`, () => {
    const subject = evilSubject();

    async function expectNoStall(id: string, assertUnmatched: (detail: RegexCaseDetail) => void) {
      const started = Date.now();
      const detail = await settle(id);
      expect(Date.now() - started).toBeLessThan(MATCH_BUDGET_MS);
      if (!detail.threw) {
        assertUnmatched(detail);
      }
    }

    it('rename by regex, unmarked pattern', async () => {
      await expectNoStall('rename-nested-plain', (detail) => {
        expect(detail.displayName).toBe(subject);
      });
    });

    it('rename by regex, slash-delimited pattern', async () => {
      await expectNoStall('rename-nested-slash', (detail) => {
        expect(detail.displayName).toBe(subject);
      });
    });

    it('rename by regex while a scene context skips option interpolation', async () => {
      await expectNoStall('rename-nested-plain-scene-context', (detail) => {
        expect(detail.displayName).toBe(subject);
      });
    });

    it('transformation frame-name filter, unmarked pattern', async () => {
      await expectNoStall('frame-name-filter-nested-plain', (detail) => {
        expect(detail.frameCount).toBe(0);
      });
    });

    it('transformation frame-name filter, slash-delimited pattern', async () => {
      await expectNoStall('frame-name-filter-nested-slash', (detail) => {
        expect(detail.frameCount).toBe(0);
      });
    });

    it('field name regexp matcher, unmarked pattern', async () => {
      await expectNoStall('field-regexp-nested-plain', (detail) => {
        expect(detail.matched).toBe(false);
      });
    });

    it('field name regexp matcher, slash-delimited pattern', async () => {
      await expectNoStall('field-regexp-nested-slash', (detail) => {
        expect(detail.matched).toBe(false);
      });
    });

    it('field name regexp-or-names matcher', async () => {
      await expectNoStall('field-regexp-or-names-nested-plain', (detail) => {
        expect(detail.matched).toBe(false);
      });
    });

    it('filter fields by name, unmarked pattern', async () => {
      await expectNoStall('filter-fields-by-name-nested-plain', (detail) => {
        expect(detail.fieldCount).toBe(0);
      });
    });

    it('filter fields by name, slash-delimited pattern', async () => {
      await expectNoStall('filter-fields-by-name-nested-slash', (detail) => {
        expect(detail.fieldCount).toBe(0);
      });
    });

    it('filter frames by name', async () => {
      await expectNoStall('filter-frames-nested-plain', (detail) => {
        expect(detail.frameCount).toBe(0);
      });
    });

    it('query refId matcher, slash-delimited pattern', async () => {
      await expectNoStall('refid-nested-slash', (detail) => {
        expect(detail.matched).toBe(false);
      });
    });

    it('filter by value regex matcher', async () => {
      await expectNoStall('filter-by-value-nested', (detail) => {
        expect(detail.rowCount).toBe(0);
      });
    });

    it('regex value mapping, unmarked pattern', async () => {
      await expectNoStall('value-mapping-nested-plain', (detail) => {
        expect(detail.mappedText).toBeNull();
      });
    });

    it('regex value mapping, slash-delimited pattern', async () => {
      await expectNoStall('value-mapping-nested-slash', (detail) => {
        expect(detail.mappedText).toBeNull();
      });
    });
  });
});
