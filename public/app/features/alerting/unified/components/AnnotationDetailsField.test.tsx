import { render, screen } from 'test/test-utils';

import { config } from '@grafana/runtime';
import { AlertState } from 'app/plugins/datasource/alertmanager/types';
import { PromAlertingRuleState } from 'app/types/unified-alerting-dto';

import {
  EXTERNAL_AM_VISIBILITY_PERMISSION,
  setupMimirAlertmanager,
} from '../hooks/abilities/alertmanager/abilityTestUtils';
import { setupMswServer } from '../mockApi';
import { grantUserPermissions, mockAlertmanagerAlert, mockPromAlert } from '../mocks';
import { AlertmanagerProvider } from '../state/AlertmanagerContext';

import { AnnotationDetailsField } from './AnnotationDetailsField';
import { AlertDetails } from './alert-groups/AlertDetails';
import { AlertInstanceDetails } from './rules/AlertInstanceDetails';
import { RuleDetailsAnnotations } from './rules/RuleDetailsAnnotations';

setupMswServer();

/**
 * True when activating this href would request the signed-in viewer's Grafana
 * origin on a route that logs them out or changes their active organization.
 * The URL is resolved the way the browser resolves an anchor href, including
 * dot segments and percent-decoding, and an app subpath is removed the way the
 * server removes it before routing.
 */
function navigatesToSessionChange(href: string): boolean {
  let url: URL;
  try {
    url = new URL(href, window.location.href);
  } catch {
    return false;
  }
  if (url.origin !== window.location.origin) {
    return false;
  }

  let path = url.pathname;
  const subUrl = config.appSubUrl.replace(/\/$/, '');
  if (subUrl && (path === subUrl || path.startsWith(`${subUrl}/`))) {
    path = path.slice(subUrl.length) || '/';
  }

  let decoded = path;
  for (let i = 0; i < 3; i++) {
    try {
      const next = decodeURIComponent(decoded);
      if (next === decoded) {
        break;
      }
      decoded = next;
    } catch {
      break;
    }
  }

  if (decoded === '/logout') {
    return true;
  }
  return /^\/profile\/switch-org\/[0-9]+$/.test(decoded);
}

function sessionChangingHrefs(): string[] {
  return screen.queryAllByRole('link').flatMap((link) => {
    const href = link.getAttribute('href');
    return href && navigatesToSessionChange(href) ? [href] : [];
  });
}

function originUrl(path: string): string {
  // Keep the path literal. The URL parser used by the assertion is what resolves
  // dot segments and percent-encoding, the same way a browser resolves the href.
  return `${window.location.origin}${path}`;
}

describe('alert annotation links', () => {
  const previousSubUrl = config.appSubUrl;

  afterEach(() => {
    config.appSubUrl = previousSubUrl;
  });

  describe('AnnotationDetailsField', () => {
    it.each([
      ['summary', originUrl('/logout')],
      ['runbook_url', originUrl('/profile/switch-org/2')],
      ['docs', originUrl('/logout?continue=/alerting')],
      ['docs', originUrl('/%6Cogout')],
      ['docs', originUrl('/profile/../logout')],
      ['docs', originUrl('/logout').replace('://', '://viewer@')],
    ])('does not link annotation %s text %s to a session-changing route', (annotationKey, value) => {
      render(<AnnotationDetailsField annotationKey={annotationKey} value={value} />);

      expect(sessionChangingHrefs()).toEqual([]);
    });

    it('does not follow a session-changing valueLink ahead of the annotation text', () => {
      render(
        <AnnotationDetailsField
          annotationKey="__dashboardUid__"
          value="cpu-dashboard"
          valueLink={originUrl('/logout')}
        />
      );

      expect(sessionChangingHrefs()).toEqual([]);
    });

    it('does not follow a relative organization switch valueLink', () => {
      render(<AnnotationDetailsField annotationKey="__panelId__" value="7" valueLink="/profile/switch-org/2" />);

      expect(sessionChangingHrefs()).toEqual([]);
    });

    it('does not link a logout URL served under the configured app subpath', () => {
      config.appSubUrl = '/grafana';
      render(<AnnotationDetailsField annotationKey="summary" value={originUrl('/grafana/logout')} />);

      expect(sessionChangingHrefs()).toEqual([]);
    });
  });

  describe('AlertDetails', () => {
    it('does not link an external alert annotation to logout or organization switch', () => {
      const alertManagerSourceName = setupMimirAlertmanager();
      grantUserPermissions([EXTERNAL_AM_VISIBILITY_PERMISSION]);
      const alert = mockAlertmanagerAlert({
        status: { state: AlertState.Active, silencedBy: [], inhibitedBy: [] },
        annotations: {
          summary: originUrl('/logout'),
          runbook_url: originUrl('/profile/switch-org/3'),
        },
      });

      render(
        <AlertmanagerProvider accessType="notification" alertmanagerSourceName={alertManagerSourceName}>
          <AlertDetails alert={alert} alertManagerSourceName={alertManagerSourceName} />
        </AlertmanagerProvider>
      );

      expect(sessionChangingHrefs()).toEqual([]);
    });
  });

  describe('AlertInstanceDetails', () => {
    it('does not link an alert instance annotation to logout', () => {
      render(
        <AlertInstanceDetails
          instance={mockPromAlert({
            state: PromAlertingRuleState.Firing,
            annotations: {
              summary: originUrl('/logout'),
              __dashboardUid__: 'cpu',
              __panelId__: '4',
            },
          })}
        />
      );

      expect(sessionChangingHrefs()).toEqual([]);
    });
  });

  describe('RuleDetailsAnnotations', () => {
    it('does not link a rule annotation to the organization switch page', () => {
      render(
        <RuleDetailsAnnotations
          annotations={[
            ['runbook_url', originUrl('/profile/switch-org/2')],
            ['__dashboardUid__', 'cpu'],
          ]}
        />
      );

      expect(sessionChangingHrefs()).toEqual([]);
    });
  });
});
