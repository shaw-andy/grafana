import userEvent from '@testing-library/user-event';
import { render, screen, within } from 'test/test-utils';

import { type FetchError, getBackendSrv, setBackendSrv } from '@grafana/runtime';

import { getPluginDetails } from '../api';
import { API_ROOT, GCOM_API_ROOT } from '../constants';
import { getCatalogPluginMock, getLocalPluginMock } from '../mocks/mockHelpers';
import { type LocalPlugin, type RemotePlugin } from '../types';

import { PluginDetailsPanel } from './PluginDetailsPanel';

const PLUGIN_ID = 'community-sample';
const DOCS_URL = 'https://docs.example/plugin-guide';
const PROJECT_SITE_URL = 'https://plugins.example/home';

function sessionChangingSameOrigin(href: string): boolean {
  const url = new URL(href, window.location.href);
  if (url.origin !== window.location.origin) {
    return false;
  }
  const path = url.pathname.replace(/\/+$/, '') || '/';
  return path === '/logout' || /^\/profile\/switch-org\/\d+$/.test(path);
}

function fetchError(status: number): FetchError {
  return { status, data: {}, config: { url: '' } };
}

function installBackend(responses: (url: string) => unknown) {
  setBackendSrv({
    ...getBackendSrv(),
    get: jest.fn(async (url: string) => {
      const result = responses(url);
      if (result instanceof Error) {
        throw result;
      }
      return result;
    }),
  });
}

async function clickNavigationTargets(panel: HTMLElement): Promise<string[]> {
  const links = within(panel).getAllByRole('link', { hidden: true });
  const user = userEvent.setup();
  const targets: string[] = [];

  for (const link of links) {
    link.addEventListener('click', (event) => {
      targets.push((event.currentTarget as HTMLAnchorElement).href);
      event.preventDefault();
    });
    await user.click(link);
  }

  return targets;
}

describe('PluginDetailsPanel metadata links', () => {
  const info = [{ label: 'Author', value: 'Community author' }];

  beforeEach(() => {
    jest.spyOn(console, 'error').mockImplementation(() => undefined);
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('does not let catalog metadata send this server to logout or an organization switch', async () => {
    const origin = window.location.origin;
    const host = window.location.host;
    const remote = {
      slug: PLUGIN_ID,
      statusContext: '',
      signatureType: '',
      readme: '',
      changelog: '',
      repositoryUrl: '/logout',
      raiseAnIssueUrl: '/profile/switch-org/2',
      licenseUrl: `//${host}/logout`,
      sponsorshipUrl: `${origin}/profile/switch-org/4`,
      documentationUrl: DOCS_URL,
      json: {
        dependencies: { plugins: [] },
        info: { links: [{ name: 'Release notes', url: '/profile/switch-org/9' }] },
      },
    } as RemotePlugin;

    installBackend((url) => {
      if (url === `${GCOM_API_ROOT}/plugins/${PLUGIN_ID}`) {
        return remote;
      }
      if (url === `${GCOM_API_ROOT}/plugins/${PLUGIN_ID}/versions`) {
        return { items: [] };
      }
      if (url === API_ROOT) {
        return [];
      }
      if (url.startsWith(`${API_ROOT}/${PLUGIN_ID}/markdown/`)) {
        return '';
      }
      throw fetchError(404);
    });

    const details = await getPluginDetails(PLUGIN_ID);
    const plugin = getCatalogPluginMock({
      id: PLUGIN_ID,
      isInstalled: false,
      isCore: false,
      details,
    });

    render(<PluginDetailsPanel plugin={plugin} pluginExtentionsInfo={info} />);

    const documentation = screen.getByTestId('plugin-details-documentation-link');
    const documentationTarget = new URL((documentation as HTMLAnchorElement).href);
    expect(documentationTarget.protocol).toBe('https:');
    expect(documentationTarget.host).toBe('docs.example');
    expect(documentationTarget.pathname).toBe('/plugin-guide');

    const panel = screen.getByTestId('plugin-details-panel');
    const targets = await clickNavigationTargets(panel);
    expect(targets.filter(sessionChangingSameOrigin)).toEqual([]);
  });

  it('does not let an installed plugin manifest send this server to logout or an organization switch', async () => {
    const local = getLocalPluginMock({
      id: PLUGIN_ID,
      info: {
        ...getLocalPluginMock().info,
        links: [
          { name: 'Project site', url: PROJECT_SITE_URL },
          { name: 'Status', url: '/logout' },
          { name: 'Other organization', url: '/profile/switch-org/2' },
        ],
      },
    }) as LocalPlugin;

    installBackend((url) => {
      if (url === API_ROOT) {
        return [local];
      }
      if (url.startsWith(`${API_ROOT}/${PLUGIN_ID}/markdown/`)) {
        return '';
      }
      throw fetchError(404);
    });

    const details = await getPluginDetails(PLUGIN_ID);
    const plugin = getCatalogPluginMock({
      id: PLUGIN_ID,
      isInstalled: true,
      isPublished: false,
      isCore: false,
      details,
    });

    render(<PluginDetailsPanel plugin={plugin} pluginExtentionsInfo={info} />);

    const projectSite = screen.getByRole('link', { name: /Project site/ });
    const projectTarget = new URL((projectSite as HTMLAnchorElement).href);
    expect(projectTarget.protocol).toBe('https:');
    expect(projectTarget.host).toBe('plugins.example');
    expect(projectTarget.pathname).toBe('/home');

    const panel = screen.getByTestId('plugin-details-panel');
    const targets = await clickNavigationTargets(panel);
    expect(targets.filter(sessionChangingSameOrigin)).toEqual([]);
  });
});
