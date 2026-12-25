/**
 * Encodes a value so it stays a single segment of a request path. Use it together with `validatePath: true`:
 * browsers resolve "." and ".." segments even when percent-encoded, so those values are turned into a
 * traversal that path validation rejects instead of a request to a different resource.
 */
export function encodePathSegment(value: string): string {
  if (value === '.' || value === '..') {
    return '%2E%2E';
  }
  return encodeURIComponent(value);
}
