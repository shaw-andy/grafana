import { textUtil } from '@grafana/data';
import { config } from '@grafana/runtime';

const ALLOWED_PROTOCOLS = ['http:', 'https:'];

function normalizeHostname(hostname: string): string {
  return hostname.toLowerCase().replace(/\.+$/, '');
}

// Session cookies are scoped to the hostname, not the port, so any port on these hosts counts as this server.
function getGrafanaHostnames(): Set<string> {
  const hostnames = new Set<string>();
  if (window.location?.hostname) {
    hostnames.add(normalizeHostname(window.location.hostname));
  }
  try {
    hostnames.add(normalizeHostname(new URL(config.appUrl).hostname));
  } catch {
    // appUrl is not always an absolute URL; the page hostname still applies.
  }
  return hostnames;
}

// LinkButton and TextLink sanitize their href, so the URL is checked in the exact form they render.
// It is parsed without a base so relative and protocol-relative URLs are rejected.
function isExternalHttpUrl(url: string): boolean {
  if (textUtil.sanitizeUrl(url) !== url) {
    return false;
  }

  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }

  return (
    ALLOWED_PROTOCOLS.includes(parsed.protocol) &&
    parsed.hostname !== '' &&
    parsed.username === '' &&
    parsed.password === '' &&
    !getGrafanaHostnames().has(normalizeHostname(parsed.hostname))
  );
}

/**
 * Plugin metadata links are chosen by the plugin author, so they are only rendered when they point to an
 * external http(s) site. Relative, protocol-relative and same-host URLs would make the user's browser send
 * an authenticated request to this Grafana server (for example /logout), so they are dropped.
 *
 * Returns the URL to use as href, or undefined if the link must not be rendered.
 */
export function getExternalPluginLinkUrl(
  url: string | undefined,
  searchParams?: Record<string, string>
): string | undefined {
  if (!url) {
    return undefined;
  }

  const sanitized = textUtil.sanitizeUrl(url);
  if (!isExternalHttpUrl(sanitized)) {
    return undefined;
  }

  if (!searchParams) {
    return sanitized;
  }

  const withParams = new URL(sanitized);
  for (const [key, value] of Object.entries(searchParams)) {
    withParams.searchParams.set(key, value);
  }
  return isExternalHttpUrl(withParams.href) ? withParams.href : undefined;
}
