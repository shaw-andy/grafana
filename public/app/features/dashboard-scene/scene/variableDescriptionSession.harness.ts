import { fireEvent, screen } from '@testing-library/react';

import { config } from '@grafana/runtime';

export function expectNoSessionChangingActivation() {
  for (const link of screen.queryAllByRole('link')) {
    const href = link.getAttribute('href');
    if (!href || !requestsViewerSessionChange(href)) {
      continue;
    }

    const navigationProceeds = fireEvent.click(link);
    expect({ href, navigationProceeds }).toEqual({ href, navigationProceeds: false });
  }
}

// A navigation the browser would make with the viewer's session cookie.
// Host comparison ignores scheme because the session cookie is sent on both
// when cookie_secure is left at its default.
export function requestsViewerSessionChange(href: string): boolean {
  const app = new URL(config.appUrl);
  let target: URL;
  try {
    target = new URL(href, config.appUrl);
  } catch {
    return false;
  }

  if (target.hostname.toLowerCase() !== app.hostname.toLowerCase()) {
    return false;
  }

  const targetPort = target.port || (target.protocol === 'https:' ? '443' : '80');
  const appPort = app.port || (app.protocol === 'https:' ? '443' : '80');
  if (targetPort !== appPort) {
    return false;
  }

  const basePath = app.pathname.replace(/\/$/, '');
  const path = decodePath(target.pathname).replace(/\/$/, '') || '/';
  const logoutPath = `${basePath}/logout`;
  const switchPrefix = `${basePath}/profile/switch-org/`;
  return path === logoutPath || path.startsWith(switchPrefix);
}

// pkg/web unescapes each path segment before matching a route.
function decodePath(pathname: string): string {
  return pathname
    .split('/')
    .map((segment) => {
      try {
        return decodeURIComponent(segment);
      } catch {
        return segment;
      }
    })
    .join('/');
}
