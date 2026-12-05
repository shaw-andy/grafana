import { last } from 'lodash';

import { type GraphiteParserError } from './types';

/**
 * Graphite-web before v1.6 returns HTTP 500 with full stack traces in an HTML page
 * when a query fails. It results in massive error alerts with HTML tags in the UI.
 * This function removes all HTML tags and keeps only the last line from the stack
 * trace which should be the most meaningful.
 */
export function reduceError(error: any) {
  if (error && error.status === 500 && error.data?.message?.startsWith('<body')) {
    // Remove all HTML tags and take the last line from the stack trace
    const newMessage = last<string>(
      error.data.message
        .replace(/(<([^>]+)>)/gi, '')
        .trim()
        .split(/\n/)
    )!.replace(/u?&#[^;]+;/g, '');
    error.data.message = `Graphite encountered an unexpected error while handling your request. ${newMessage}`;
  }
  return error;
}

export function isGraphiteParserError(e: unknown): e is GraphiteParserError {
  return typeof e === 'object' && e !== null && 'message' in e && 'pos' in e;
}

export const arrayMove = <T>(array: T[], fromIndex: number, toIndex: number): T[] => {
  array.splice(toIndex, 0, array.splice(fromIndex, 1)[0]);
  return array;
};

/**
 * Upper bound on the work done, and so on the length of the result, when expanding series references.
 * Saved queries can repeat and nest references, so a short query can otherwise expand without bound.
 */
export const MAX_EXPANDED_TARGET_LENGTH = 8 * 1024;

const seriesReferenceRegex = /#([A-Z])/g;

/**
 * Replaces #A-style series references in `target` with the referenced queries, recursively.
 *
 * A reference to a query that is already being expanded higher up the chain is left as is. When `self` is given,
 * a reference to `self.refId` is replaced by `self.target` verbatim, without expanding it any further.
 *
 * Returns undefined when the expansion would exceed MAX_EXPANDED_TARGET_LENGTH.
 */
export function expandSeriesReferences(
  target: string,
  getTarget: (refId: string) => string | undefined,
  self?: { refId: string; target: string }
): string | undefined {
  const chunks: string[] = [];
  const expanding = new Set<string>();
  let cost = 0;

  // References are charged even when they expand to nothing, so chains of empty queries are bounded too.
  const charge = (amount: number) => {
    cost += amount;
    return cost <= MAX_EXPANDED_TARGET_LENGTH;
  };

  const append = (text: string) => {
    chunks.push(text);
    return charge(text.length);
  };

  const expand = (text: string): boolean => {
    let lastIndex = 0;
    for (const match of text.matchAll(seriesReferenceRegex)) {
      const refId = match[1];
      if (!append(text.slice(lastIndex, match.index)) || !charge(1)) {
        return false;
      }
      lastIndex = match.index + match[0].length;

      if (self && refId === self.refId) {
        if (!append(self.target)) {
          return false;
        }
        continue;
      }

      const referenced = expanding.has(refId) ? undefined : getTarget(refId);
      if (referenced === undefined) {
        if (!append(match[0])) {
          return false;
        }
        continue;
      }

      expanding.add(refId);
      const expanded = expand(referenced);
      expanding.delete(refId);
      if (!expanded) {
        return false;
      }
    }
    return append(text.slice(lastIndex));
  };

  return expand(target) ? chunks.join('') : undefined;
}
