import { type PluginInclude } from '@grafana/data';

/**
 * Normalizes a plugin page path the way the app plugin routes match URLs: query and hash are
 * dropped, segments are percent-decoded, repeated and trailing slashes are ignored and letter case
 * does not matter. Role and permission checks on manifest includes must use this, otherwise a URL
 * that differs from the declared path only in those details still renders the page unchecked.
 */
export function normalizePluginPagePath(path: string): string {
  const pathname = path.split(/[?#]/)[0];

  return (
    pathname
      .split('/')
      .map(decodePathSegment)
      .join('/')
      .replace(/\/{2,}/g, '/')
      .replace(/\/+$/, '')
      // Upper-casing folds at least every pair of characters a case-insensitive RegExp treats as equal.
      .toUpperCase()
  );
}

export function findPluginIncludeForPath(
  includes: PluginInclude[] | undefined,
  path: string
): PluginInclude | undefined {
  if (!includes?.length) {
    return undefined;
  }

  const requestedPath = normalizePluginPagePath(path);
  return includes.find((include) => include.path && normalizePluginPagePath(include.path) === requestedPath);
}

function decodePathSegment(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}
