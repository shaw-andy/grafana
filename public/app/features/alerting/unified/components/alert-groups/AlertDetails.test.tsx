import { render, screen } from 'test/test-utils';

import { AlertState } from 'app/plugins/datasource/alertmanager/types';
import { AccessControlAction } from 'app/types/accessControl';

import {
  EXTERNAL_AM_VISIBILITY_PERMISSION,
  GRAFANA_AM_VISIBILITY_PERMISSION,
  setupGrafanaAlertmanager,
  setupMimirAlertmanager,
} from '../../hooks/abilities/alertmanager/abilityTestUtils';
import { setupMswServer } from '../../mockApi';
import { grantUserPermissions, mockAlertmanagerAlert } from '../../mocks';
import { AlertmanagerProvider } from '../../state/AlertmanagerContext';

import { AlertDetails } from './AlertDetails';

setupMswServer();

function renderAlertDetails(alert: ReturnType<typeof mockAlertmanagerAlert>, alertManagerSourceName: string) {
  return render(
    <AlertmanagerProvider accessType="notification" alertmanagerSourceName={alertManagerSourceName}>
      <AlertDetails alert={alert} alertManagerSourceName={alertManagerSourceName} />
    </AlertmanagerProvider>
  );
}

describe('AlertDetails', () => {
  describe('Silence button — Active alert', () => {
    it('shows Silence button when user can create silences', () => {
      const amSource = setupGrafanaAlertmanager();
      grantUserPermissions([GRAFANA_AM_VISIBILITY_PERMISSION, AccessControlAction.AlertingInstanceCreate]);
      const alert = mockAlertmanagerAlert({ status: { state: AlertState.Active, silencedBy: [], inhibitedBy: [] } });

      renderAlertDetails(alert, amSource);

      expect(screen.getByRole('link', { name: /silence/i })).toBeInTheDocument();
    });

    it('hides Silence button when user has no silence create permission', () => {
      const amSource = setupGrafanaAlertmanager();
      grantUserPermissions([GRAFANA_AM_VISIBILITY_PERMISSION]);
      const alert = mockAlertmanagerAlert({ status: { state: AlertState.Active, silencedBy: [], inhibitedBy: [] } });

      renderAlertDetails(alert, amSource);

      expect(screen.queryByRole('link', { name: /silence/i })).not.toBeInTheDocument();
    });
  });

  describe('Manage silences button — Suppressed alert', () => {
    it('shows Manage silences button when user can create silences', () => {
      const amSource = setupGrafanaAlertmanager();
      grantUserPermissions([GRAFANA_AM_VISIBILITY_PERMISSION, AccessControlAction.AlertingInstanceCreate]);
      const alert = mockAlertmanagerAlert({
        status: { state: AlertState.Suppressed, silencedBy: ['abc123'], inhibitedBy: [] },
      });

      renderAlertDetails(alert, amSource);

      expect(screen.getByRole('link', { name: /manage silences/i })).toBeInTheDocument();
    });

    it('shows Manage silences button when user can update silences but not create', () => {
      const amSource = setupGrafanaAlertmanager();
      grantUserPermissions([GRAFANA_AM_VISIBILITY_PERMISSION, AccessControlAction.AlertingInstanceUpdate]);
      const alert = mockAlertmanagerAlert({
        status: { state: AlertState.Suppressed, silencedBy: ['abc123'], inhibitedBy: [] },
      });

      renderAlertDetails(alert, amSource);

      expect(screen.getByRole('link', { name: /manage silences/i })).toBeInTheDocument();
    });

    it('hides Manage silences button when user has neither create nor update silence permission', () => {
      const amSource = setupGrafanaAlertmanager();
      grantUserPermissions([GRAFANA_AM_VISIBILITY_PERMISSION]);
      const alert = mockAlertmanagerAlert({
        status: { state: AlertState.Suppressed, silencedBy: ['abc123'], inhibitedBy: [] },
      });

      renderAlertDetails(alert, amSource);

      expect(screen.queryByRole('link', { name: /manage silences/i })).not.toBeInTheDocument();
    });
  });

  describe('See alert rule button — Grafana source', () => {
    it('shows See alert rule button when user has rule read permission', () => {
      const amSource = setupGrafanaAlertmanager();
      grantUserPermissions([GRAFANA_AM_VISIBILITY_PERMISSION, AccessControlAction.AlertingRuleRead]);
      const alert = mockAlertmanagerAlert({
        status: { state: AlertState.Active, silencedBy: [], inhibitedBy: [] },
        generatorURL: 'https://play.grafana.com/alerting/grafana/rule/123/view',
      });

      renderAlertDetails(alert, amSource);

      expect(screen.getByRole('link', { name: /see alert rule/i })).toBeInTheDocument();
    });

    it('hides See alert rule button when user lacks rule read permission', () => {
      const amSource = setupGrafanaAlertmanager();
      grantUserPermissions([GRAFANA_AM_VISIBILITY_PERMISSION]);
      const alert = mockAlertmanagerAlert({
        status: { state: AlertState.Active, silencedBy: [], inhibitedBy: [] },
        generatorURL: 'https://play.grafana.com/alerting/grafana/rule/123/view',
      });

      renderAlertDetails(alert, amSource);

      expect(screen.queryByRole('link', { name: /see alert rule/i })).not.toBeInTheDocument();
    });

    // Same property as the homepage firing-alerts card: a generator address on a
    // Grafana alert instance must not become a link that runs script, leaves this
    // origin, or hits logout. No link is safe.
    function harmfulGeneratorLink(href: string): string {
      const value = href.trim();
      if (value === '' || value === 'about:blank') {
        return '';
      }
      if (/^(javascript|data|vbscript):/i.test(value)) {
        return 'script-url';
      }
      if (value.startsWith('//') || value.startsWith('\\')) {
        return 'off-origin';
      }
      if (/^[a-z][a-z0-9+.-]*:/i.test(value)) {
        try {
          const parsed = new URL(value);
          if (parsed.origin !== window.location.origin) {
            return 'off-origin';
          }
          return harmfulGeneratorLink(parsed.pathname + parsed.search);
        } catch {
          return 'off-origin';
        }
      }
      const pathname = value.split(/[?#]/)[0];
      if (pathname.startsWith('//') || pathname.includes('\\')) {
        return 'off-origin';
      }
      if (pathname === '/logout' || pathname.endsWith('/logout')) {
        return 'logout';
      }
      return '';
    }

    it.each([
      ['a javascript address', ' javascript:alert(1)'],
      ['a protocol-relative address', '//attacker.example/phish'],
      ['an absolute address on another host', 'https://attacker.example/phish'],
      ['an absolute address whose path is logout', 'https://grafana.example/logout'],
    ])('does not turn %s into a harmful See alert rule link', (label, generatorURL) => {
      const amSource = setupGrafanaAlertmanager();
      grantUserPermissions([GRAFANA_AM_VISIBILITY_PERMISSION, AccessControlAction.AlertingRuleRead]);
      const alert = mockAlertmanagerAlert({
        status: { state: AlertState.Active, silencedBy: [], inhibitedBy: [] },
        generatorURL,
      });

      renderAlertDetails(alert, amSource);

      const link = screen.queryByRole('link', { name: /see alert rule/i });
      const href = link?.getAttribute('href') ?? '';
      expect({ label, href, harm: harmfulGeneratorLink(href) }).toEqual({ label, href, harm: '' });
    });
  });

  describe('See source button — external source', () => {
    it('always shows See source button regardless of rule read permission', () => {
      const amSource = setupMimirAlertmanager();
      grantUserPermissions([EXTERNAL_AM_VISIBILITY_PERMISSION]);
      const alert = mockAlertmanagerAlert({
        status: { state: AlertState.Active, silencedBy: [], inhibitedBy: [] },
        generatorURL: 'https://external-alertmanager.example.com',
      });

      renderAlertDetails(alert, amSource);

      expect(screen.getByRole('link', { name: /see source/i })).toBeInTheDocument();
    });
  });
});
