import { isPlainObject } from 'lodash';

/**
 * Snapshots can be opened by anyone with the key, so a link kept in a snapshot runs with the
 * viewer's own session. This empties every link list in the value: panel header links, data
 * links in field config defaults, `links` override properties, and links nested in panel
 * options or snapshot data frames. Returns a copy so the live dashboard state is untouched.
 */
export function removeLinksForSnapshot<T>(value: T): T {
  if (Array.isArray(value)) {
    // eslint-disable-next-line @typescript-eslint/consistent-type-assertions
    return value.map((item) => removeLinksForSnapshot(item)) as T;
  }

  if (!isPlainObject(value)) {
    return value;
  }

  // eslint-disable-next-line @typescript-eslint/consistent-type-assertions
  const node = value as Record<string, unknown>;
  const isLinksOverrideProperty = node.id === 'links' && 'value' in node;
  const result: Record<string, unknown> = {};

  for (const [key, child] of Object.entries(node)) {
    if ((key === 'links' && Array.isArray(child)) || (isLinksOverrideProperty && key === 'value')) {
      result[key] = [];
    } else {
      result[key] = removeLinksForSnapshot(child);
    }
  }

  // eslint-disable-next-line @typescript-eslint/consistent-type-assertions
  return result as T;
}
