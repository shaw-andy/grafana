import { type DataQuery } from '@grafana/schema';

/**
 * Finds the next available refId for a query
 */
export const getNextRefId = (queries: DataQuery[]): string => {
  return createRefIdGenerator(queries.map((query) => query.refId))();
};

/**
 * Returns a function that yields the next free refId on each call, in the same order as
 * repeated getNextRefId calls would. Use it when assigning refIds to many queries at once:
 * it remembers the ids already taken, so filling a whole list is a single pass instead of
 * rescanning the list for every query.
 */
export function createRefIdGenerator(takenRefIds: Iterable<string | undefined> = []): () => string {
  const taken = new Set(takenRefIds);
  let num = 0;

  return () => {
    let refId = getRefId(num++);
    while (taken.has(refId)) {
      refId = getRefId(num++);
    }
    taken.add(refId);
    return refId;
  };
}

function getRefId(num: number): string {
  const letters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';

  if (num < letters.length) {
    return letters[num];
  } else {
    return getRefId(Math.floor(num / letters.length) - 1) + letters[num % letters.length];
  }
}
