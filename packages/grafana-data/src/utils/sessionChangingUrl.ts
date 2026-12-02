/**
 * Server routes that change the viewer's session or account state on a plain GET.
 * A link to one of these from user-authored content signs the viewer out or alters their session
 * when it is followed as a document navigation, which happens for new-tab links and clicks the SPA does not intercept.
 */
const SESSION_CHANGING_ROUTES: string[][] = [
  ['logout'],
  ['login'],
  ['profile', 'switch-org'],
  ['user', 'auth-tokens', 'rotate'],
  ['user', 'email', 'update'],
];

const MAX_DECODE_ROUNDS = 5;

interface SessionUrlConfig {
  appSubUrl: string;
  appUrl?: string;
  getCurrentOrgId?: () => number | undefined;
}

let sessionUrlConfig: SessionUrlConfig = { appSubUrl: '' };

/** @internal */
export function setSessionUrlConfig(config: SessionUrlConfig) {
  sessionUrlConfig = config;
}

function decodePath(path: string): string | undefined {
  let decoded = path;
  for (let round = 0; round < MAX_DECODE_ROUNDS; round++) {
    let next: string;
    try {
      next = decodeURIComponent(decoded);
    } catch {
      return undefined;
    }
    if (next === decoded) {
      return decoded;
    }
    decoded = next;
  }
  return undefined;
}

function toSegments(path: string): string[] {
  const segments: string[] = [];
  for (const raw of path.toLowerCase().split(/[\\/]+/)) {
    const segment = raw.trim();
    if (segment === '' || segment === '.') {
      continue;
    }
    if (segment === '..') {
      segments.pop();
      continue;
    }
    segments.push(segment);
  }
  return segments;
}

function matchesSessionRoute(segments: string[]): boolean {
  return SESSION_CHANGING_ROUTES.some((route) => route.every((part, i) => segments[i] === part));
}

function isSessionChangingPath(pathname: string): boolean {
  const decoded = decodePath(pathname);
  if (decoded === undefined) {
    return true;
  }
  const segments = toSegments(decoded);
  if (matchesSessionRoute(segments)) {
    return true;
  }
  const subUrlSegments = toSegments(sessionUrlConfig.appSubUrl ?? '');
  return (
    subUrlSegments.length > 0 &&
    subUrlSegments.every((part, i) => segments[i] === part) &&
    matchesSessionRoute(segments.slice(subUrlSegments.length))
  );
}

function switchesOrg(url: URL, currentOrgId: number | undefined): boolean {
  for (const [key, value] of url.searchParams) {
    if (key.trim().toLowerCase() !== 'orgid' || !/^[+-]?\d+$/.test(value.trim())) {
      continue;
    }
    const orgId = Number(value.trim());
    if (orgId !== 0 && orgId !== currentOrgId) {
      return true;
    }
  }
  return false;
}

function parseUrl(url: string, base?: string): URL | undefined {
  try {
    return new URL(url, base);
  } catch {
    return undefined;
  }
}

function grafanaHostnames(): Set<string> {
  const hostnames = new Set([window.location.hostname.toLowerCase()]);
  const appUrl = sessionUrlConfig.appUrl ? parseUrl(sessionUrlConfig.appUrl) : undefined;
  if (appUrl) {
    hostnames.add(appUrl.hostname.toLowerCase());
  }
  return hostnames;
}

/**
 * Returns true when following `url` as a document navigation would send a request to this Grafana server
 * that logs the viewer out, starts a login, rotates their session or switches their active organization.
 *
 * Hostnames are compared without scheme or port because session cookies are scoped to the host only.
 * When the current organization is unknown, any non-zero `orgId` parameter is treated as an organization switch.
 *
 * @internal
 */
export function isSessionChangingUrl(url: string): boolean {
  if (!url) {
    return false;
  }

  const orgId = sessionUrlConfig.getCurrentOrgId?.();
  const hostnames = grafanaHostnames();
  const bases = new Set([document.baseURI, window.location.href]);

  for (const base of bases) {
    const parsed = parseUrl(url, base);
    if (!parsed) {
      continue;
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      continue;
    }
    if (!hostnames.has(parsed.hostname.toLowerCase())) {
      continue;
    }
    if (isSessionChangingPath(parsed.pathname) || switchesOrg(parsed, orgId)) {
      return true;
    }
  }

  return false;
}

/**
 * Returns `about:blank` for URLs matched by {@link isSessionChangingUrl}, otherwise the URL unchanged.
 *
 * @internal
 */
export function blockSessionChangingUrl(url: string): string {
  return isSessionChangingUrl(url) ? 'about:blank' : url;
}
