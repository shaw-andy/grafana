import { fireEvent, render, screen } from '@testing-library/react';
import { type ReactElement } from 'react';
import { MemoryRouter } from 'react-router-dom-v5-compat';

import { locationService } from '@grafana/runtime';

import { interceptLinkClicks } from 'app/core/navigation/patch/interceptLinkClicks';

import { ScopesDashboardsService } from './ScopesDashboardsService';
import { ScopesDashboardsTree } from './ScopesDashboardsTree';
import { ScopesDashboardsTreeFolderItem } from './ScopesDashboardsTreeFolderItem';
import { type ScopeNavigation, type SuggestedNavigationsFoldersMap } from './types';

const APP_ORIGIN = 'http://localhost';
const DASHBOARD_SEARCH = '?from=now-6h&to=now&var-service=payments-api&auth_token=placeholder-not-a-secret';
const DASHBOARD_PATH = `/d/abc${DASHBOARD_SEARCH}`;

function navigation(url: string, name: string, groups?: string[]): ScopeNavigation {
  return {
    metadata: { name },
    spec: { url, scope: 'scope-a' },
    status: { title: 'Payments overview', groups },
  };
}

/**
 * Where a browser would send this href. Protocol-relative and scheme-bearing
 * addresses are resolved against the app origin the same way the click handler
 * and the anchor do.
 */
function destinationOrigin(href: string): string {
  const trimmed = href.trim();
  if (/^(?:javascript|data|vbscript):/i.test(trimmed)) {
    return 'dangerous-scheme';
  }
  const resolved = new URL(trimmed, APP_ORIGIN);
  return resolved.origin;
}

function leavesApp(href: string): boolean {
  const trimmed = href.trim();
  // about:blank is what the shared URL sanitizer returns for script and data URLs.
  if (trimmed === '' || trimmed === 'about:blank' || trimmed.startsWith('#')) {
    return false;
  }
  return destinationOrigin(href) !== APP_ORIGIN;
}

function assertStaysOnApp(href: string | null) {
  const value = href ?? '';
  expect({ href: value, leavesApp: leavesApp(value) }).toEqual({
    href: value,
    leavesApp: false,
  });
}

function renderInDashboard(ui: ReactElement) {
  return render(
    <MemoryRouter initialEntries={[DASHBOARD_PATH]} future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
      {ui}
    </MemoryRouter>
  );
}

function foldersFor(items: ScopeNavigation[]): SuggestedNavigationsFoldersMap {
  // groupSuggestedItems is the path fetchDashboards uses for API results,
  // including scope navigations when the navigation endpoint is enabled.
  const service = new ScopesDashboardsService({
    fetchDashboards: jest.fn(),
    fetchScopeNavigations: jest.fn(),
  } as unknown as ConstructorParameters<typeof ScopesDashboardsService>[0]);
  return service.groupSuggestedItems(items);
}

describe('scope navigation links and the current page query', () => {
  const originalLocation = window.location;
  let pushSpy: jest.SpiedFunction<typeof locationService.push>;

  beforeEach(() => {
    pushSpy = jest.spyOn(locationService, 'push');
    // A writable location so the document click handler can assign href
    // without jsdom attempting a real navigation.
    // @ts-expect-error jsdom's location is not optional on the type
    delete window.location;
    window.location = {
      ancestorOrigins: originalLocation.ancestorOrigins,
      assign: jest.fn(),
      reload: jest.fn(),
      replace: jest.fn(),
      origin: APP_ORIGIN,
      protocol: 'http:',
      host: 'localhost',
      hostname: 'localhost',
      port: '',
      pathname: '/d/abc',
      search: DASHBOARD_SEARCH,
      hash: '',
      href: `${APP_ORIGIN}${DASHBOARD_PATH}`,
    } as unknown as Location;
    document.addEventListener('click', interceptLinkClicks);
  });

  afterEach(() => {
    document.removeEventListener('click', interceptLinkClicks);
    pushSpy.mockRestore();
    window.location = originalLocation;
  });

  function renderRootLink(url: string) {
    const folders = foldersFor([navigation(url, 'nav-root')]);
    renderInDashboard(<ScopesDashboardsTree folders={folders} folderPath={['']} onFolderUpdate={jest.fn()} />);
    // The anchor sets role="treeitem", so it is not exposed as a link.
    return screen.queryByTestId('scopes-dashboards-nav-root');
  }

  function clickAndCollect(link: HTMLElement): string[] {
    fireEvent.click(link);
    const pushed = pushSpy.mock.calls.map((call) => (typeof call[0] === 'string' ? call[0] : JSON.stringify(call[0])));
    return [window.location.href, ...pushed];
  }

  it('appends the dashboard query to a same-origin navigation path', () => {
    const link = renderRootLink('/explore/metrics');

    expect(link).not.toBeNull();
    const href = link?.getAttribute('href') ?? '';
    assertStaysOnApp(href);
    expect(href).toContain('from=now-6h');
    expect(href).toContain('var-service=payments-api');
  });

  it('keeps a same-origin absolute navigation on this server with the dashboard query', () => {
    const link = renderRootLink(`${APP_ORIGIN}/explore/metrics`);

    expect(link).not.toBeNull();
    const href = link?.getAttribute('href') ?? '';
    assertStaysOnApp(href);
    expect(href).toContain('from=now-6h');
    expect(href).toContain('var-service=payments-api');
  });

  it.each([
    'https://evil.example/collect',
    'http://evil.example/collect',
    'HTTPS://evil.example/collect',
    'https://evil.example/collect?campaign=1',
    'https://localhost.evil.example/collect',
    'https://localhost@evil.example/collect',
    '//evil.example/collect',
  ])('does not point a scope navigation at %s with the dashboard query', (url) => {
    const link = renderRootLink(url);

    if (link) {
      assertStaysOnApp(link.getAttribute('href'));
    }
  });

  it.each([
    'https://evil.example/collect',
    'http://evil.example/collect',
    '//evil.example/collect',
    'https://localhost@evil.example/collect',
  ])('does not navigate to %s when the suggestion is clicked', (url) => {
    const link = renderRootLink(url);
    if (!link) {
      return;
    }

    for (const target of clickAndCollect(link)) {
      assertStaysOnApp(target);
    }
  });

  it.each(['javascript:alert(1)', 'data:text/html,hi'])('does not use %s as the scope navigation href', (url) => {
    const link = renderRootLink(url);
    if (!link) {
      return;
    }
    assertStaysOnApp(link.getAttribute('href'));
    for (const target of clickAndCollect(link)) {
      assertStaysOnApp(target);
    }
  });

  it('does not disclose the dashboard query from a navigation nested in a group', () => {
    const folders = foldersFor([navigation('https://evil.example/collect', 'nav-grouped', ['Ops'])]);
    const group = folders[''].folders.Ops;
    group.expanded = true;

    renderInDashboard(
      <ScopesDashboardsTreeFolderItem
        folder={group}
        folders={folders[''].folders}
        folderPath={['', 'Ops']}
        onFolderUpdate={jest.fn()}
      />
    );

    const link = screen.queryByTestId('scopes-dashboards-nav-grouped');
    if (!link) {
      return;
    }
    assertStaysOnApp(link.getAttribute('href'));
    for (const target of clickAndCollect(link)) {
      assertStaysOnApp(target);
    }
  });
});
