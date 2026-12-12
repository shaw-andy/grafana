import { createRefIdGenerator } from '@grafana/data';
import { type DataQuery } from '@grafana/schema';

/**
 * Makes sure all the queries have unique (and valid) refIds
 */
export function withUniqueRefIds(queries: DataQuery[]): DataQuery[] {
  const refIds = new Set<string>(queries.map((query) => query.refId).filter(Boolean));

  if (refIds.size === queries.length) {
    return queries;
  }

  const nextRefId = createRefIdGenerator(refIds);
  refIds.clear();

  return queries.map((query) => {
    if (query.refId && !refIds.has(query.refId)) {
      refIds.add(query.refId);
      return query;
    }

    return {
      ...query,
      refId: nextRefId(),
    };
  });
}
