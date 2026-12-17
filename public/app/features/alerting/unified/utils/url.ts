import { config } from '@grafana/runtime';

export type RelativeUrl = `/${string}`;

export function isRelativeUrl(url: string): url is RelativeUrl {
  return url.startsWith('/') && !url.startsWith('//');
}

interface CreateRelativeUrlOptions {
  /**
   * If true, the sub path will not be added to the URL
   * If the URL will be used by react-router or history (e.g. locationService.push), you should set this to true because react-router adds the sub path by itself
   */
  skipSubPath?: boolean;
}

export function createRelativeUrl(
  path: RelativeUrl,
  queryParams?: string[][] | Record<string, string> | string | URLSearchParams,
  options: CreateRelativeUrlOptions = { skipSubPath: false }
) {
  const searchParams = new URLSearchParams(queryParams);
  const searchParamsString = searchParams.toString();

  const subPath = options.skipSubPath ? '' : config.appSubUrl;
  return `${subPath}${path}${searchParamsString ? `?${searchParamsString}` : ''}`;
}

export function createAbsoluteUrl(
  path: RelativeUrl,
  queryParams?: string[][] | Record<string, string> | string | URLSearchParams
) {
  const searchParams = new URLSearchParams(queryParams);
  const searchParamsString = searchParams.toString();

  try {
    const baseUrl = new URL(config.appSubUrl + path, config.appUrl);
    return `${baseUrl.href}${searchParamsString ? `?${searchParamsString}` : ''}`;
  } catch (err) {
    return createRelativeUrl(path, queryParams);
  }
}

// GET routes that end the viewer's session or change their active organization.
const SESSION_CHANGING_PATHS = [/^\/logout$/, /^\/login(\/.*)?$/, /^\/profile\/switch-org(\/.*)?$/];

function getServerHostnames(): string[] {
  const hostnames = [window.location.hostname];
  try {
    hostnames.push(new URL(config.appUrl).hostname);
  } catch {}
  return hostnames.filter(Boolean);
}

/**
 * Normalizes a path the way the server sees it before routing: percent-decoded,
 * dot segments resolved, repeated slashes collapsed and lowercased.
 * Returns undefined when the path cannot be decoded.
 */
function normalizeServerPath(pathname: string): string | undefined {
  let decoded = pathname;
  for (let i = 0; i < 5; i++) {
    let next: string;
    try {
      next = decodeURIComponent(decoded);
    } catch {
      return undefined;
    }
    if (next === decoded) {
      break;
    }
    decoded = next;
  }

  const segments: string[] = [];
  for (const segment of decoded.replace(/\\/g, '/').split('/')) {
    if (segment === '' || segment === '.') {
      continue;
    }
    if (segment === '..') {
      segments.pop();
      continue;
    }
    segments.push(segment);
  }

  return `/${segments.join('/')}`.toLowerCase();
}

function stripSubPath(path: string): string {
  const subPath = normalizeServerPath(config.appSubUrl);
  if (!subPath || subPath === '/') {
    return path;
  }
  if (path === subPath) {
    return '/';
  }
  return path.startsWith(`${subPath}/`) ? path.slice(subPath.length) : path;
}

/**
 * Returns true when following the URL from the browser would hit this Grafana server on
 * a route that logs the viewer out or switches their active organization, including any
 * route carrying an `orgId` query parameter for a different organization.
 * Links pointing to other hosts are not considered session changing.
 */
export function isSessionChangingUrl(href: string): boolean {
  let url: URL;
  try {
    url = new URL(href, window.location.href);
  } catch {
    return true;
  }

  if (!getServerHostnames().includes(url.hostname)) {
    return false;
  }

  const path = normalizeServerPath(url.pathname);
  if (path === undefined) {
    return true;
  }

  const candidates = [path, stripSubPath(path)];
  if (candidates.some((candidate) => SESSION_CHANGING_PATHS.some((pattern) => pattern.test(candidate)))) {
    return true;
  }

  const currentOrgId = String(config.bootData.user.orgId);
  for (const [key, value] of url.searchParams) {
    if (key.toLowerCase() === 'orgid' && value.trim() !== '' && value.trim() !== currentOrgId) {
      return true;
    }
  }

  return false;
}
