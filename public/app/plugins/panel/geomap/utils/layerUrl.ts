/**
 * Layer addresses come from saved panel options, and the viewer's browser requests them with its
 * session cookie when it shares Grafana's origin. A request back to this origin is only allowed
 * for the static files under the public path, so a saved layer cannot trigger a GET such as logout.
 * Call this with the final address the browser will request, after templating and expansion.
 */
export function isAllowedLayerUrl(url: string | undefined): url is string {
  if (!url) {
    return false;
  }

  let resolved: URL;
  try {
    resolved = new URL(url, document.baseURI);
  } catch {
    return false;
  }

  if (resolved.origin !== window.location.origin) {
    return true;
  }

  // Encoded dots and slashes could be decoded by the server into a path outside the public folder
  if (/%2e|%2f|%5c/i.test(resolved.pathname)) {
    return false;
  }
  const publicPath = getSameOriginPublicPath();
  return publicPath != null && resolved.pathname.startsWith(publicPath);
}

function getSameOriginPublicPath(): string | undefined {
  try {
    const resolved = new URL(window.__grafana_public_path__ || 'public/', document.baseURI);
    if (resolved.origin !== window.location.origin) {
      return undefined;
    }
    return resolved.pathname.endsWith('/') ? resolved.pathname : `${resolved.pathname}/`;
  } catch {
    return undefined;
  }
}

/**
 * Resolves a GeoJSON file address: absolute addresses are used as-is, anything else is read from
 * the public folder. Returns undefined when the result is not an allowed layer address.
 */
export function resolveGeoJSONUrl(src: string | undefined): string | undefined {
  if (!src) {
    return undefined;
  }
  const url = /^https?:\/\//i.test(src)
    ? src
    : `${window.__grafana_public_path__}${src.replace(/^\/+/, '').replace(/^(public\/)/, '')}`;

  return isAllowedLayerUrl(url) ? url : undefined;
}
