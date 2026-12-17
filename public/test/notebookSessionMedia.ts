/**
 * Shared by notebook markdown CSRF tests. A browser loads img, audio, and video
 * URLs while painting a notebook, and a same-origin request includes the session
 * cookie. These helpers decide whether a rendered URL is that request.
 */

const MEDIA_SELECTOR = 'img, audio, video, source';
const URL_ATTRIBUTES = ['src', 'poster', 'srcset'] as const;

/** Notebook view route, with no app subpath. See notebookViewUrl. */
export const NOTEBOOK_PAGE = 'https://grafana.example/notebooks/nb-1';

/** Same notebook when Grafana is served under an app subpath. */
export const NOTEBOOK_SUBPATH_PAGE = 'https://grafana.example/grafana/notebooks/nb-1';

function appPrefix(page: string): string {
  const pathname = new URL(page).pathname;
  const notebooksAt = pathname.indexOf('/notebooks/');
  if (notebooksAt <= 0) {
    return '';
  }
  return pathname.slice(0, notebooksAt).replace(/\/+$/, '');
}

function isStateChangingPath(pathname: string, prefix: string): boolean {
  const path = pathname.length > 1 ? pathname.replace(/\/+$/, '') : pathname;
  const logout = `${prefix}/logout`;
  if (path === logout) {
    return true;
  }
  const orgSwitch = new RegExp(`^${prefix}/profile/switch-org/[0-9]+$`);
  return orgSwitch.test(path);
}

/** True when the browser would request this URL on the notebook's origin at logout or org switch. */
export function requestsSessionStateChange(page: string, rawUrl: string): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return false;
  }

  let resolved: URL;
  try {
    resolved = new URL(trimmed, page);
  } catch {
    return false;
  }

  if (resolved.origin !== new URL(page).origin) {
    return false;
  }

  return isStateChangingPath(resolved.pathname, appPrefix(page));
}

function urlsFromAttribute(name: string, value: string): string[] {
  if (name !== 'srcset') {
    return [value];
  }
  return value
    .split(',')
    .map((candidate) => candidate.trim().split(/\s+/)[0] ?? '')
    .filter((candidate) => candidate.length > 0);
}

/** Media URLs in rendered HTML that would hit logout or organization switching for this page. */
export function sessionStateChangingMedia(html: string, page: string): string[] {
  const doc = new DOMParser().parseFromString(html, 'text/html');
  const found: string[] = [];

  doc.querySelectorAll(MEDIA_SELECTOR).forEach((element) => {
    for (const name of URL_ATTRIBUTES) {
      const value = element.getAttribute(name);
      if (!value) {
        continue;
      }
      for (const url of urlsFromAttribute(name, value)) {
        if (requestsSessionStateChange(page, url)) {
          found.push(`${element.tagName.toLowerCase()}[${name}]=${url.trim()}`);
        }
      }
    }
  });

  return found;
}
