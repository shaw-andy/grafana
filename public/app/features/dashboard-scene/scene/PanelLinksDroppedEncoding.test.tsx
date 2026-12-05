import { initTemplateSrv } from 'test/helpers/initTemplateSrv';

import { type Field, FieldType, dateTime, type TimeRange } from '@grafana/data';
import { locationService, setTemplateSrv } from '@grafana/runtime';
import {
  CustomVariable,
  QueryVariable,
  type SceneVariable,
  SceneTimeRange,
  SceneVariableSet,
  TextBoxVariable,
  UrlSyncManager,
  VizPanel,
} from '@grafana/scenes';
import { interceptLinkClicks } from 'app/core/navigation/patch/interceptLinkClicks';
import { getFieldLinksForExplore } from 'app/features/explore/utils/links';
import { LinkSrv, setLinkSrv } from 'app/features/panel/panellinks/link_srv';

import { DashboardScene } from './DashboardScene';
import { VizPanelLinks, VizPanelLinksMenu } from './PanelLinks';
import { getPanelLinks } from './PanelMenuBehavior';
import { DefaultGridLayoutManager } from './layout-default/DefaultGridLayoutManager';

const DASHBOARD_PAGE = 'http://grafana.example/d/abc/overview';
const PATH_VALUE = '../../logout';
const QUERY_VALUE = 'web&orgId=2';

/**
 * Same-tab panel links are followed by the browser. A safe interpolation keeps the
 * variable inside the URL structure the dashboard author wrote.
 */
function expectPathValueContained(href: string, value: string) {
  const resolved = new URL(href, DASHBOARD_PAGE);
  // One path segment, percent-encoded, so ".." cannot resolve to /logout.
  expect(resolved.pathname).toBe(`/d/${encodeURIComponent(value)}`);
}

function expectQueryValueContained(href: string, value: string) {
  const resolved = new URL(href, DASHBOARD_PAGE);
  expect(resolved.pathname).toBe('/d/other');
  expect(resolved.searchParams.getAll('orgId')).toEqual([]);
  expect(resolved.searchParams.get('server')).toBe(value);
}

function variableFor(kind: 'custom' | 'textbox' | 'query', name: string): SceneVariable {
  if (kind === 'custom') {
    return new CustomVariable({
      name,
      query: 'web,db',
      value: 'web',
      text: 'web',
    });
  }
  if (kind === 'textbox') {
    return new TextBoxVariable({ name, value: 'web' });
  }
  return new QueryVariable({
    name,
    query: '',
    value: 'web',
    text: 'web',
  });
}

function panelWithLinks(urls: string[]) {
  const rawLinks = urls.map((url, index) => ({
    title: `Link ${index + 1}`,
    url,
    targetBlank: false,
  }));
  const panel = new VizPanel({
    title: 'Panel A',
    pluginId: 'text',
    key: 'panel-1',
    titleItems: [
      new VizPanelLinks({
        rawLinks,
        menu: new VizPanelLinksMenu({}),
      }),
    ],
  });
  return panel;
}

function sceneWith(variable: SceneVariable, urls: string[]) {
  const panel = panelWithLinks(urls);
  const scene = new DashboardScene({
    title: 'Dash',
    uid: 'abc',
    $timeRange: new SceneTimeRange({ from: 'now-6h', to: 'now' }),
    $variables: new SceneVariableSet({ variables: [variable] }),
    body: DefaultGridLayoutManager.fromVizPanels([panel]),
    meta: { canEdit: false },
  });
  return { scene, panel };
}

/**
 * Matches dashboard load: UrlSyncContextProvider applies the address before the scene
 * activates, so a value that is not one of the variable's options is kept.
 */
function loadFromAddress(scene: DashboardScene, values: Record<string, string>) {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(values)) {
    params.set(key, value);
  }
  locationService.push(`/d/abc/overview?${params.toString()}`);
  const manager = new UrlSyncManager({ updateUrlOnInit: true });
  manager.initSync(scene);
  scene.activate();
}

function sameTabClickIsNotIntercepted(href: string, target: string | undefined) {
  const anchor = document.createElement('a');
  anchor.setAttribute('href', href);
  if (target) {
    anchor.setAttribute('target', target);
  }
  anchor.addEventListener('click', interceptLinkClicks);
  const event = new MouseEvent('click', { bubbles: true, cancelable: true });
  anchor.dispatchEvent(event);
  expect(event.defaultPrevented).toBe(false);
}

describe.each(['custom', 'textbox', 'query'] as const)('%s variable panel links', (kind) => {
  afterEach(() => {
    window.__grafanaSceneContext = undefined;
    locationService.push('/d/abc/overview');
  });

  it('keeps a var- path value inside the saved path when the link opens in this tab', () => {
    const variable = variableFor(kind, 'slug');
    const { scene, panel } = sceneWith(variable, ['/d/${slug}']);
    loadFromAddress(scene, { 'var-slug': PATH_VALUE });

    const link = getPanelLinks(panel)[0];
    expect(link.target).toBe('_self');
    sameTabClickIsNotIntercepted(link.href, link.target);
    expectPathValueContained(link.href, PATH_VALUE);
  });

  it('keeps a var- query value inside the saved query parameter when the link opens in this tab', () => {
    const variable = variableFor(kind, 'server');
    const { scene, panel } = sceneWith(variable, ['/d/other?server=${server}', '/d/other?server=${server}']);
    loadFromAddress(scene, { 'var-server': QUERY_VALUE });

    const links = getPanelLinks(panel);
    expect(links).toHaveLength(2);
    for (const link of links) {
      expect(link.target).toBe('_self');
      expectQueryValueContained(link.href, QUERY_VALUE);
      sameTabClickIsNotIntercepted(link.href, link.target);
    }
  });
});

describe('ordinary panel link values', () => {
  it('still substitutes a listed custom value into the path', () => {
    const variable = variableFor('custom', 'slug');
    const { scene, panel } = sceneWith(variable, ['/d/${slug}']);
    loadFromAddress(scene, { 'var-slug': 'web' });

    const link = getPanelLinks(panel)[0];
    expect(new URL(link.href, DASHBOARD_PAGE).pathname).toBe('/d/web');
  });
});

describe('explore data links that drop the requested uri format', () => {
  const range: TimeRange = {
    from: dateTime('2020-10-14T00:00:00'),
    to: dateTime('2020-10-14T01:00:00'),
    raw: { from: 'now-1h', to: 'now' },
  };

  beforeEach(() => {
    window.__grafanaSceneContext = undefined;
    setLinkSrv(new LinkSrv());
  });

  it('keeps a template variable inside the saved path', () => {
    setTemplateSrv(
      initTemplateSrv('explore', [
        { type: 'custom', name: 'slug', current: { value: PATH_VALUE, text: PATH_VALUE } },
      ])
    );
    const field: Field<string> = {
      name: 'host',
      type: FieldType.string,
      values: ['web'],
      config: {
        links: [{ title: 'Dash', url: '/d/${slug}', targetBlank: false }],
      },
    };

    const links = getFieldLinksForExplore({ field, rowIndex: 0, range });

    expect(links).toHaveLength(1);
    expect(links[0].target).toBe('_self');
    expectPathValueContained(links[0].href, PATH_VALUE);
  });

  it('keeps a template variable inside the saved query parameter', () => {
    setTemplateSrv(
      initTemplateSrv('explore', [
        { type: 'custom', name: 'server', current: { value: QUERY_VALUE, text: QUERY_VALUE } },
      ])
    );
    const field: Field<string> = {
      name: 'host',
      type: FieldType.string,
      values: ['web'],
      config: {
        links: [{ title: 'Dash', url: '/d/other?server=${server}', targetBlank: false }],
      },
    };

    const links = getFieldLinksForExplore({ field, rowIndex: 0, range });

    expect(links).toHaveLength(1);
    expectQueryValueContained(links[0].href, QUERY_VALUE);
  });
});
