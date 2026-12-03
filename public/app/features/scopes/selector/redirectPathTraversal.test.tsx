import { render, act } from '@testing-library/react';
import { createMemoryHistory } from 'history';
import { type ComponentType } from 'react';
// CompatRouter reads the v5 history instance. The v6 compat package does not export Router.
// eslint-disable-next-line no-restricted-imports
import { Router } from 'react-router-dom';
import { CompatRouter, Route, Routes } from 'react-router-dom-v5-compat';

import { type Scope, type ScopeNode, type Store } from '@grafana/data';
import { HistoryWrapper, setLocationService } from '@grafana/runtime';
import { getAppRoutes } from 'app/routes/routes';

import { type ScopesApiClient } from '../ScopesApiClient';
import { type ScopesDashboardsService } from '../dashboards/ScopesDashboardsService';

import { ScopesSelectorService } from './ScopesSelectorService';

// getAppPluginRoutes reads the Redux store, which this test does not set up.
jest.mock('app/features/plugins/routes', () => ({
  getAppPluginRoutes: () => [],
}));

const START_PATH = '/d/start';
const BENIGN_REDIRECT = '/d/reports';
const BENIGN_SHORT_LINK = '/goto/abc123';

// Parent-directory and encoded-dot forms the browser resolves outside /goto.
// Backslashes are included because the URL parser treats them as slashes.
const TRAVERSAL_REDIRECTS = [
  '/goto/../../logout',
  '/goto/../../profile/switch-org/2',
  '/goto/%2e%2e/%2e%2e/logout',
  '/goto/%2e%2e/%2e%2e/profile/switch-org/2',
  '/goto/..\\..\\logout',
  '/goto/..\\..\\profile/switch-org/2',
];

const LOGOUT_PATH = '/logout';
const SWITCH_ORG_PATH = '/profile/switch-org/2';

const DOCUMENT_ORIGIN = 'http://localhost';

function browserPath(value: string): string {
  return new URL(value, DOCUMENT_ORIGIN).pathname;
}

function isSessionChangingPath(pathname: string): boolean {
  return pathname === LOGOUT_PATH || pathname === SWITCH_ORG_PATH;
}

/**
 * jsdom refuses document navigation, and its Location href setter cannot be
 * replaced. A plain location records the URL the short-link route assigns.
 * browserPath() then applies the same URL resolution a browser uses for that
 * assignment, which is what turns /goto/../../logout into /logout.
 */
function installAssignableLocation(initialPath: string): { assigned: string[]; restore: () => void } {
  const assigned: string[] = [];
  const win = window as Window & { location: Location };
  const real = win.location;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  delete (win as any).location;

  let href = DOCUMENT_ORIGIN + initialPath;
  let pathname = initialPath;
  let search = '';
  let hash = '';

  win.location = {
    get href() {
      return href;
    },
    set href(value: string) {
      assigned.push(String(value));
      const next = new URL(String(value), DOCUMENT_ORIGIN);
      href = next.href;
      pathname = next.pathname;
      search = next.search;
      hash = next.hash;
    },
    get pathname() {
      return pathname;
    },
    get search() {
      return search;
    },
    get hash() {
      return hash;
    },
    get origin() {
      return DOCUMENT_ORIGIN;
    },
    assign(url: string) {
      this.href = url;
    },
    replace(url: string) {
      this.href = url;
    },
  } as Location;

  return {
    assigned,
    restore() {
      win.location = real;
    },
  };
}

function gotoRouteComponent(): ComponentType {
  const route = getAppRoutes().find((candidate) => candidate.path === '/goto/*');
  if (!route) {
    throw new Error('short-link route /goto/* is not registered');
  }
  return route.component;
}

function renderShortLinkRoute(history: HistoryWrapper) {
  const Goto = gotoRouteComponent();
  return render(
    <Router history={history.getHistory()}>
      <CompatRouter>
        <Routes>
          <Route path="/goto/*" element={<Goto />} />
          <Route path="*" element={<div data-testid="other-route" />} />
        </Routes>
      </CompatRouter>
    </Router>
  );
}

function scopeNode(redirectPath: string): ScopeNode {
  return {
    metadata: { name: 'test-scope-node' },
    spec: {
      linkId: 'test-scope',
      linkType: 'scope',
      parentName: '',
      nodeType: 'leaf',
      title: 'test-scope-node',
      redirectPath,
    },
  };
}

const scope: Scope = {
  metadata: { name: 'test-scope' },
  spec: { title: 'test-scope', filters: [] },
};

function memoryStore(): Store {
  const values: Record<string, unknown> = {};
  return {
    get(key: string) {
      return values[key];
    },
    set(key: string, value: string) {
      values[key] = value;
    },
  } as unknown as Store;
}

function dashboards(): ScopesDashboardsService {
  return {
    fetchDashboards: jest.fn().mockResolvedValue(undefined),
    setNavigationScope: jest.fn(),
    state: {
      scopeNavigations: [],
      navigationScope: undefined,
    },
  } as unknown as ScopesDashboardsService;
}

function apiFor(node: ScopeNode): ScopesApiClient {
  return {
    fetchScope: jest.fn().mockResolvedValue(scope),
    fetchMultipleScopes: jest.fn().mockResolvedValue([scope]),
    fetchScopeNode: jest.fn().mockImplementation((id: string) => {
      if (id === node.metadata.name) {
        return Promise.resolve(node);
      }
      return Promise.resolve(undefined);
    }),
    fetchNodes: jest.fn().mockImplementation((options: { parent?: string; query?: string }) => {
      if (options.parent === '' && !options.query) {
        return Promise.resolve([node]);
      }
      return Promise.resolve([]);
    }),
    fetchMultipleScopeNodes: jest.fn().mockResolvedValue([node]),
    fetchDashboards: jest.fn().mockResolvedValue([]),
    fetchScopeNavigations: jest.fn().mockResolvedValue([]),
  } as unknown as ScopesApiClient;
}

describe('scope redirect document navigation', () => {
  let assigned: string[];
  let restoreLocation: () => void;
  let history: HistoryWrapper;

  beforeEach(() => {
    const recorder = installAssignableLocation(START_PATH);
    assigned = recorder.assigned;
    restoreLocation = recorder.restore;
    history = new HistoryWrapper(createMemoryHistory({ initialEntries: [START_PATH] }));
    setLocationService(history);
  });

  afterEach(() => {
    restoreLocation?.();
  });

  async function applyRedirect(redirectPath: string, how: 'apply' | 'changeScopes') {
    const node = scopeNode(redirectPath);
    const service = new ScopesSelectorService(apiFor(node), dashboards(), memoryStore());
    renderShortLinkRoute(history);
    if (how === 'apply') {
      await service.filterNode('', '');
      await service.selectScope(node.metadata.name);
      await service.apply();
    } else {
      // Recent scopes, keyboard selection, and the default-scope boot path all
      // call changeScopes with redirect enabled (the default, or an explicit true).
      await service.changeScopes([scope.metadata.name], undefined, node.metadata.name, true);
    }
  }

  it('still follows a same-origin dashboard redirect', async () => {
    await act(async () => {
      await applyRedirect(BENIGN_REDIRECT, 'apply');
    });

    expect(history.getLocation().pathname).toBe(BENIGN_REDIRECT);
    expect(assigned.map((value) => browserPath(value))).toEqual([]);
  });

  it.each(TRAVERSAL_REDIRECTS)('applying a scope does not request %s', async (redirectPath) => {
    await act(async () => {
      await applyRedirect(redirectPath, 'apply');
    });

    const requested = assigned.map((value) => browserPath(value));
    expect(requested.filter(isSessionChangingPath)).toEqual([]);
    expect(requested.every((pathname) => pathname === '/goto' || pathname.startsWith('/goto/'))).toBe(true);
    expect(history.getLocation().pathname).toBe(START_PATH);
  });

  it.each(TRAVERSAL_REDIRECTS)('changeScopes redirect does not request %s', async (redirectPath) => {
    await act(async () => {
      await applyRedirect(redirectPath, 'changeScopes');
    });

    const requested = assigned.map((value) => browserPath(value));
    expect(requested.filter(isSessionChangingPath)).toEqual([]);
    expect(requested.every((pathname) => pathname === '/goto' || pathname.startsWith('/goto/'))).toBe(true);
    expect(history.getLocation().pathname).toBe(START_PATH);
  });
});

describe('short-link route document navigation', () => {
  let assigned: string[];
  let restoreLocation: () => void;

  beforeEach(() => {
    const recorder = installAssignableLocation(START_PATH);
    assigned = recorder.assigned;
    restoreLocation = recorder.restore;
  });

  afterEach(() => {
    restoreLocation?.();
  });

  function mountAt(pathname: string) {
    const history = new HistoryWrapper(createMemoryHistory({ initialEntries: [pathname] }));
    setLocationService(history);
    renderShortLinkRoute(history);
  }

  it('sends a normal short link to the browser so the server can resolve it', () => {
    mountAt(BENIGN_SHORT_LINK);

    expect(assigned.map((value) => browserPath(value))).toEqual([BENIGN_SHORT_LINK]);
  });

  it.each(TRAVERSAL_REDIRECTS)('does not load a short link that resolves outside /goto for %s', (pathname) => {
    mountAt(pathname);

    const requested = assigned.map((value) => browserPath(value));
    expect(requested.filter(isSessionChangingPath)).toEqual([]);
    expect(requested.every((path) => path === '/goto' || path.startsWith('/goto/'))).toBe(true);
  });
});
