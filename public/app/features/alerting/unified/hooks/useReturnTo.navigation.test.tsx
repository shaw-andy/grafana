import { act, render, screen } from 'test/test-utils';

import { locationService } from '@grafana/runtime';
import { interceptLinkClicks } from 'app/core/navigation/patch/interceptLinkClicks';
import { contextSrv } from 'app/core/services/context_srv';

import { Title } from '../components/common/Title';

function renderTitleWithReturnTo(returnTo: string) {
  const params = new URLSearchParams({ returnTo });
  return render(<Title name="Notification policy" returnToFallback="/alerting/routes" />, {
    historyOptions: { initialEntries: [`/alerting/routes/edit?${params.toString()}`] },
  });
}

describe('return button navigation', () => {
  const originalOrgId = contextSrv.user.orgId;

  beforeEach(() => {
    contextSrv.user.orgId = 1;
    document.addEventListener('click', interceptLinkClicks);
  });

  afterEach(() => {
    contextSrv.user.orgId = originalOrgId;
    document.removeEventListener('click', interceptLinkClicks);
  });

  it.each([
    ['double-slash', '//evil.example/phish?orgId=0'],
    ['backslash', '/\\evil.example/phish?orgId=0'],
  ])('navigates within the app when a same-origin returnTo has a %s path', (_, path) => {
    renderTitleWithReturnTo(`${window.location.origin}${path}`);

    const back = screen.getByRole('link', { name: 'Return to previous view' });
    expect(new URL(back.href).origin).toBe(window.location.origin);

    act(() => {
      back.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
    });

    expect(window.location.origin).toBe('http://localhost');
    expect(locationService.getLocation().pathname).toBe('/alerting/routes');
  });
});
