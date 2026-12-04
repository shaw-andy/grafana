/**
 * Returns the given span IDs together with the IDs of all their descendants.
 *
 * Walks with an explicit stack because span chains come from trace data and can be
 * far deeper than the browser call stack. Each span ID is visited at most once, so the
 * walk is bounded by the number of distinct spans even if the child lists repeat or loop.
 */
export function getSpanAndDescendantIds(
  spanIds: string[],
  getChildSpanIds: (spanId: string) => string[] | undefined
): Set<string> {
  const visited = new Set<string>();
  const stack = [...spanIds];
  while (stack.length) {
    const spanId = stack.pop()!;
    if (visited.has(spanId)) {
      continue;
    }
    visited.add(spanId);
    const childSpanIds = getChildSpanIds(spanId);
    if (childSpanIds) {
      for (const childSpanId of childSpanIds) {
        if (!visited.has(childSpanId)) {
          stack.push(childSpanId);
        }
      }
    }
  }
  return visited;
}
