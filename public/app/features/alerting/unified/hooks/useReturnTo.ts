import { textUtil } from '@grafana/data';
import { config, locationService } from '@grafana/runtime';

import { logWarning } from '../Analytics';

import { useURLSearchParams } from './useURLSearchParams';

/**
 * This hook provides a safe way to obtain the `returnTo` URL from the query string parameter
 * It validates the origin and protocol to ensure the URL is withing the Grafana app
 */
export function useReturnTo(): { returnTo: string | undefined };
export function useReturnTo(fallback: string): { returnTo: string };
export function useReturnTo(fallback?: string): { returnTo: string | undefined } {
  const emptyResult = { returnTo: fallback };

  const [searchParams] = useURLSearchParams();
  const returnTo = searchParams.get('returnTo');

  if (!returnTo) {
    return emptyResult;
  }

  const sanitizedReturnTo = textUtil.sanitizeUrl(returnTo);
  const baseUrl = `${window.location.origin}/${config.appSubUrl}`;

  const sanitizedUrl = tryParseURL(sanitizedReturnTo, baseUrl);

  if (!sanitizedUrl) {
    logWarning('Malformed returnTo parameter', { returnTo });
    return emptyResult;
  }

  const { protocol, origin, pathname, search } = sanitizedUrl;
  if (['http:', 'https:'].includes(protocol) === false || origin !== window.location.origin) {
    logWarning('Malformed returnTo parameter', { returnTo });
    return emptyResult;
  }

  const relativeReturnTo = `${pathname}${search}`;
  // A same-origin URL can still have a pathname like "//evil.example", which browsers load as a protocol-relative URL
  if (!isSameOriginRelativePath(relativeReturnTo)) {
    logWarning('Malformed returnTo parameter', { returnTo });
    return emptyResult;
  }

  return { returnTo: relativeReturnTo };
}

function isSameOriginRelativePath(path: string): boolean {
  if (!path.startsWith('/') || path.startsWith('//') || path.includes('\\')) {
    return false;
  }

  const resolved = tryParseURL(path, window.location.origin);
  return resolved !== null && resolved.origin === window.location.origin;
}

/* Create a "returnTo" URL */
export function createReturnTo(includeSearch = true): string {
  const { pathname, search } = locationService.getLocation();
  return pathname + (includeSearch ? search : '');
}

// Tries to mimic URL.parse method https://developer.mozilla.org/en-US/docs/Web/API/URL/parse_static
function tryParseURL(sanitizedReturnTo: string, baseUrl: string) {
  try {
    const url = new URL(sanitizedReturnTo, baseUrl);
    return url;
  } catch (error) {
    return null;
  }
}
