import { type ReactElement } from 'react';
import { render, screen } from 'test/test-utils';

import { interceptLinkClicks } from 'app/core/navigation/patch/interceptLinkClicks';
import { contextSrv } from 'app/core/services/context_srv';

import { Title as PolicyTitle } from '../components/common/Title';
import { Title as RuleTitle } from '../components/rule-viewer/RuleViewer';
import { Title as GroupTitle } from '../group-details/Title';

const ATTACKER_HOST = 'evil.example';
const VICTIM_ORG_ID = 1;
const FOREIGN_ORG_ID = 0;

/**
 * Same-origin absolute return address whose path browsers treat as a different host.
 * Built from the document origin the hook compares against, the way a crafted link would.
 */
function sameOriginPath(path: string): string {
  return `${window.location.origin}${path}`;
}

function alertingPage(returnTo: string): string {
  const params = new URLSearchParams();
  params.set('returnTo', returnTo);
  return `/alerting/list?${params.toString()}`;
}

function renderOnAlertingPage(ui: ReactElement, returnTo: string) {
  return render(ui, { historyOptions: { initialEntries: [alertingPage(returnTo)] } });
}

function expectNavigationStaysOnThisApp(url: string) {
  expect(new URL(url, window.location.href).origin).toBe(window.location.origin);
}

describe('alerting returnTo open redirect', () => {
  const originalOrgId = contextSrv.user.orgId;

  beforeEach(() => {
    contextSrv.user.orgId = VICTIM_ORG_ID;
    document.addEventListener('click', interceptLinkClicks);
  });

  afterEach(() => {
    contextSrv.user.orgId = originalOrgId;
    document.removeEventListener('click', interceptLinkClicks);
  });

  describe('back buttons keep a return address on this Grafana origin', () => {
    const offOriginPaths = [
      {
        name: 'a path that starts with two slashes',
        path: `//${ATTACKER_HOST}/phish?orgId=${FOREIGN_ORG_ID}`,
      },
      {
        name: 'a path that uses a backslash so the URL parser inserts a second slash',
        path: `/\\${ATTACKER_HOST}/phish?orgId=${FOREIGN_ORG_ID}`,
      },
      {
        name: 'a path that uses two backslashes',
        path: `/\\\\${ATTACKER_HOST}/phish?orgId=${FOREIGN_ORG_ID}`,
      },
    ];

    it.each(offOriginPaths)('notification policy back button does not point off-origin for $name', ({ path }) => {
      renderOnAlertingPage(
        <PolicyTitle name="Notification policy" returnToFallback="/alerting/routes" />,
        sameOriginPath(path)
      );

      const back = screen.getByRole('link', { name: 'Return to previous view' });
      expectNavigationStaysOnThisApp(back.href);
    });

    it('rule group back button does not point off-origin for a double-slash return path', () => {
      renderOnAlertingPage(
        <GroupTitle name="CPU group" />,
        sameOriginPath(`//${ATTACKER_HOST}/phish?orgId=${FOREIGN_ORG_ID}`)
      );

      const back = screen.getByRole('link', { name: 'Back to alerting' });
      expectNavigationStaysOnThisApp(back.href);
    });

    it('alert rule back button does not point off-origin for a double-slash return path', () => {
      renderOnAlertingPage(
        <RuleTitle name="CPU alert" returnToHref="/alerting/list" />,
        sameOriginPath(`//${ATTACKER_HOST}/phish?orgId=${FOREIGN_ORG_ID}`)
      );

      const back = screen.getByRole('link', { name: 'Return to previous view' });
      expectNavigationStaysOnThisApp(back.href);
    });

    it('keeps an in-app return path on this origin', () => {
      renderOnAlertingPage(
        <PolicyTitle name="Notification policy" returnToFallback="/alerting/routes" />,
        '/alerting/list'
      );

      const back = screen.getByRole('link', { name: 'Return to previous view' });
      expectNavigationStaysOnThisApp(back.href);
      expect(new URL(back.href).pathname).toBe('/alerting/list');
    });

    it('does not follow a return address on another origin', () => {
      renderOnAlertingPage(
        <PolicyTitle name="Notification policy" returnToFallback="/alerting/routes" />,
        `https://${ATTACKER_HOST}/phish`
      );

      const back = screen.getByRole('link', { name: 'Return to previous view' });
      expectNavigationStaysOnThisApp(back.href);
    });

    it('does not follow a protocol-relative return address whose origin is not this Grafana server', () => {
      renderOnAlertingPage(
        <PolicyTitle name="Notification policy" returnToFallback="/alerting/routes" />,
        `//${ATTACKER_HOST}/phish`
      );

      const back = screen.getByRole('link', { name: 'Return to previous view' });
      expectNavigationStaysOnThisApp(back.href);
    });
  });

  describe('clicking the back button', () => {
    it('does not assign another host when the return address names a different organization', () => {
      renderOnAlertingPage(
        <PolicyTitle name="Notification policy" returnToFallback="/alerting/routes" />,
        sameOriginPath(`//${ATTACKER_HOST}/phish?orgId=${FOREIGN_ORG_ID}`)
      );

      const back = screen.getByRole('link', { name: 'Return to previous view' });
      const assigned = clickLikeAUser(back);

      expect(new URL(assigned, window.location.origin).origin).toBe(window.location.origin);
    });

    it('a new tab follows the rule back button address, which stays on this origin', () => {
      renderOnAlertingPage(
        <RuleTitle name="CPU alert" returnToHref="/alerting/list" />,
        sameOriginPath(`/\\${ATTACKER_HOST}/phish?orgId=${FOREIGN_ORG_ID}`)
      );

      // Opening in a new tab does not go through the in-app click handler. The browser loads the
      // address already resolved on the link.
      const back = screen.getByRole('link', { name: 'Return to previous view' });
      expectNavigationStaysOnThisApp(back.href);
    });

    it('does not assign another host from the rule group back button', () => {
      renderOnAlertingPage(
        <GroupTitle name="CPU group" />,
        sameOriginPath(`//${ATTACKER_HOST}/phish?orgId=${FOREIGN_ORG_ID}`)
      );

      const assigned = clickLikeAUser(screen.getByRole('link', { name: 'Back to alerting' }));

      expect(new URL(assigned, window.location.origin).origin).toBe(window.location.origin);
    });
  });
});

/**
 * Runs the document click listener app.ts registers, and returns the address it assigns
 * to the browser location. jsdom's location setter parses that address and then refuses
 * cross-document navigation, so the assignment is recorded on a stand-in that only stores it.
 */
function clickLikeAUser(link: HTMLElement): string {
  const appOrigin = window.location.origin;
  const pageHref = window.location.href;
  const win = window as unknown as { location: { origin: string; href: string } };
  const realLocation = window.location;
  const assigned = { origin: appOrigin, href: pageHref };

  delete win.location;
  win.location = assigned;
  try {
    link.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
  } finally {
    delete win.location;
    win.location = realLocation;
  }

  return assigned.href;
}
