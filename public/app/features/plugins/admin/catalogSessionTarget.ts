/**
 * Request target a browser assigns to a catalog href, image src, or fetch URL.
 *
 * Chrome treats a raw backslash in an HTML URL as a path separator. The URL
 * parser used by this runtime does not, so backslashes are normalized first.
 */
export const GRAFANA_ORIGIN = 'http://grafana.example';

export function browserRequestTarget(href: string, documentUrl = `${GRAFANA_ORIGIN}/plugins`): URL {
  return new URL(href.replace(/\\/g, '/'), documentUrl);
}

/**
 * The backend client strips one leading slash from same-origin URLs before fetch
 * resolves them against the current document.
 */
export function backendFetchTarget(url: string, documentUrl: string): URL {
  const relative = url.startsWith('/') ? url.substring(1) : url;
  return browserRequestTarget(relative, documentUrl);
}

export function assertCatalogTargetKeepsSession(href: string, options?: { documentUrl?: string; appSubUrl?: string }) {
  const appSubUrl = options?.appSubUrl ?? '';
  const target = browserRequestTarget(href, options?.documentUrl);
  const path = target.pathname.replace(/\/+$/, '') || '/';
  const logoutPaths = appSubUrl ? ['/logout', `${appSubUrl}/logout`] : ['/logout'];

  if (target.origin !== GRAFANA_ORIGIN || logoutPaths.includes(path) || target.searchParams.has('orgId')) {
    throw new Error(`catalog target retargets the session: ${target.origin}${target.pathname}${target.search}`);
  }
}
