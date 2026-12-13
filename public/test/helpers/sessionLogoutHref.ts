import { config } from '@grafana/runtime';

/**
 * Paths the Grafana server treats as logout. The router trims a trailing slash
 * before matching, so `/logout/` is the same route as `/logout`.
 */
function sessionLogoutPaths(): string[] {
  const subUrl = (config.appSubUrl ?? '').replace(/\/+$/, '');
  const paths = new Set<string>(['/logout']);
  if (subUrl) {
    paths.add(`${subUrl}/logout`);
  }
  return [...paths];
}

/** True when following `href` from this page requests this Grafana server's logout route. */
export function hrefRequestsSessionLogout(href: string): boolean {
  if (!href) {
    return false;
  }

  let resolved: URL;
  let page: URL;
  try {
    page = new URL(window.location.href);
    resolved = new URL(href, page);
  } catch {
    return false;
  }

  if (resolved.origin !== page.origin) {
    return false;
  }

  const path = resolved.pathname.replace(/\/+$/, '') || '/';
  return sessionLogoutPaths().includes(path);
}

/** Absolute logout URL on the page the test is actually running under. */
export function sameOriginLogout(extra = ''): string {
  const page = new URL(window.location.href);
  return `${page.origin}/logout${extra}`;
}

export function anchorsRequestingSessionLogout(container: ParentNode): string[] {
  return Array.from(container.querySelectorAll('a')).flatMap((node) => {
    if (!(node instanceof HTMLAnchorElement)) {
      return [];
    }
    const hrefs = [node.href, node.getAttribute('href') ?? ''];
    return hrefs.some((href) => hrefRequestsSessionLogout(href)) ? [node.href || node.getAttribute('href') || ''] : [];
  });
}
