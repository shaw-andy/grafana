import { render, screen } from 'test/test-utils';

import { type DataSourcePluginMeta, PluginSignatureStatus, PluginType } from '@grafana/data';
import { getMockPlugin } from '@grafana/data/test';
import { config } from '@grafana/runtime';

import { buildCategories } from '../state/buildCategories';

import { DataSourceTypeCard } from './DataSourceTypeCard';

const originalAppUrl = config.appUrl;
const originalAppSubUrl = config.appSubUrl;

beforeEach(() => {
  config.appUrl = `${window.location.origin}/`;
  config.appSubUrl = '';
});

afterEach(() => {
  config.appUrl = originalAppUrl;
  config.appSubUrl = originalAppSubUrl;
});

/**
 * plugin.json info.links values that still refer to this Grafana server after the Learn more
 * button appends its query and sanitizeUrl runs. The browser resolves them against the open page.
 */
function pluginChosenServerUrls(): Array<[string, string]> {
  const { origin, host } = window.location;
  return [
    ['relative logout', '/logout'],
    ['relative organization switch', '/profile/switch-org/2'],
    ['relative logout that already has a query', '/logout?foo=1'],
    ['slash encoded as an html entity', '&#47;logout'],
    ['leading whitespace before logout', ' /logout'],
    ['leading newline before logout', '\n/logout'],
    ['protocol-relative logout', `//${host}/logout`],
    ['protocol-relative organization switch', `//${host}/profile/switch-org/2`],
    ['absolute logout', `${origin}/logout`],
    ['absolute organization switch', `${origin}/profile/switch-org/2`],
    ['uppercase scheme and host', `HTTP://${host.toUpperCase()}/logout`],
    ['userinfo before this host', `http://attacker@${host}/logout`],
    ['https on this host', `https://${host}/logout`],
    ['logout under a subpath', '/grafana/logout'],
    ['organization switch under a subpath', '/grafana/profile/switch-org/2'],
  ];
}

function datasourceWithFirstLink(url: string): DataSourcePluginMeta {
  const base = getMockPlugin({
    id: 'attacker-datasource',
    name: 'Attacker DS',
    type: PluginType.datasource,
  });

  return {
    ...base,
    category: 'sql',
    module: 'plugins/attacker-datasource/module.js',
    signature: PluginSignatureStatus.valid,
    info: {
      ...base.info,
      description: 'Installed datasource',
      author: { name: 'Plugin author' },
      logos: { small: 'logo.png', large: 'logo.png' },
      links: [
        { name: 'Project site', url },
        { name: 'Docs', url: 'https://docs.example.com/attacker-datasource' },
      ],
      screenshots: [],
      updated: '2024-01-01',
      version: '1.0.0',
    },
  };
}

function listedPlugin(url: string): DataSourcePluginMeta {
  const categories = buildCategories([datasourceWithFirstLink(url)]);
  const plugin = categories.flatMap((category) => category.plugins).find((item) => item.id === 'attacker-datasource');
  if (!plugin) {
    throw new Error('attacker datasource was dropped from the add data source categories');
  }
  return plugin;
}

/** Href values the browser would request on this Grafana server, or with a script scheme. */
function sameServerNavigations(root: ParentNode): string[] {
  const here = window.location.hostname;
  return Array.from(root.querySelectorAll('a')).flatMap((anchor) => {
    const raw = anchor.getAttribute('href');
    if (raw == null) {
      return [];
    }
    let resolved: URL;
    try {
      resolved = new URL(anchor.href);
    } catch {
      return [anchor.href];
    }
    if (resolved.protocol === 'javascript:' || resolved.protocol === 'data:' || resolved.protocol === 'vbscript:') {
      return [anchor.href];
    }
    if (resolved.hostname === here) {
      return [anchor.href];
    }
    return [];
  });
}

describe('DataSourceTypeCard plugin documentation link', () => {
  it.each(pluginChosenServerUrls())(
    'does not request this Grafana server when the first plugin link is a %s',
    async (_label, url) => {
      const onAddDataSource = jest.fn();
      const { user, container } = render(
        <DataSourceTypeCard dataSourcePlugin={listedPlugin(url)} onClick={onAddDataSource} />
      );

      expect(screen.getByText('Attacker DS')).toBeInTheDocument();

      const learnMore = screen.queryByRole('link', { name: /learn more/i });
      if (learnMore) {
        await user.click(learnMore);
        expect(onAddDataSource).not.toHaveBeenCalled();
      }

      expect(sameServerNavigations(container)).toEqual([]);
    }
  );

  it('keeps an external https documentation link off this Grafana server', async () => {
    const { user, container } = render(
      <DataSourceTypeCard
        dataSourcePlugin={listedPlugin('https://docs.example.com/attacker-datasource')}
        onClick={jest.fn()}
      />
    );

    const learnMore = screen.getByRole('link', { name: /learn more/i });
    expect(learnMore).toHaveTextContent('Learn more');
    await user.click(learnMore);

    expect(sameServerNavigations(container)).toEqual([]);
    expect(new URL((learnMore as HTMLAnchorElement).href).hostname).toBe('docs.example.com');
  });

  it('keeps an external https url whose path contains logout', () => {
    const { container } = render(
      <DataSourceTypeCard dataSourcePlugin={listedPlugin('https://docs.example.com/logout')} onClick={jest.fn()} />
    );

    const learnMore = screen.getByRole('link', { name: /learn more/i });
    expect(new URL((learnMore as HTMLAnchorElement).href).hostname).toBe('docs.example.com');
    expect(sameServerNavigations(container)).toEqual([]);
  });

  it('does not leave a javascript documentation link as a script url', () => {
    const { container } = render(
      <DataSourceTypeCard dataSourcePlugin={listedPlugin('javascript:alert(1)')} onClick={jest.fn()} />
    );

    expect(sameServerNavigations(container)).toEqual([]);
  });
});
