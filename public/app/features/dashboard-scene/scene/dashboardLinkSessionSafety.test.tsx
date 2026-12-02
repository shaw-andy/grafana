import { render as rtlRender, type RenderResult } from '@testing-library/react';
import { type ComponentProps, useState } from 'react';
import { initTemplateSrv } from 'test/helpers/initTemplateSrv';
import { render, screen } from 'test/test-utils';

import {
  createDataFrame,
  FieldType,
  type GrafanaConfig,
  getLinksSupplier,
  locationUtil,
  type DashboardLink,
} from '@grafana/data';
import { selectors } from '@grafana/e2e-selectors';
import { getTemplateSrv, setTemplateSrv } from '@grafana/runtime';
import { SceneTimeRange, SceneVariableSet, TestVariable, VizPanel } from '@grafana/scenes';
import { getConfig, updateConfig } from 'app/core/config';
import { interceptLinkClicks } from 'app/core/navigation/patch/interceptLinkClicks';
import { contextSrv } from 'app/core/services/context_srv';
import { TextMode } from 'app/plugins/panel/text/panelcfg.gen';
import { transformContent } from 'app/plugins/panel/text/v2/utils';

import { DataLinksCell } from '../../../../../packages/grafana-ui/src/components/Table/Cells/DataLinksCell';
import { updateDashboardSettingsCommand } from '../mutation-api/commands/updateDashboardSettings';
import { DashboardLinkForm } from '../settings/links/DashboardLinkForm';
import { LinkBooleanSwitch, LinkTextInput } from '../settings/links/LinkBasicOptions';
import { LinkEdit } from '../settings/links/LinkEdit';

import { DashboardLinkRenderer } from './DashboardLinkRenderer';
import { DashboardLinksControls } from './DashboardLinksControls';
import { DashboardScene } from './DashboardScene';
import { VizPanelLinks, VizPanelLinksMenu } from './PanelLinks';

const VIEWER_ORG_ID = 1;

/**
 * Mirrors the routes a document GET actually acts on.
 * Logout is registered as GET /logout and revokes the session token.
 * OrgRedirect updates the active org when orgId differs and the path is allowed.
 * Macaron strips one trailing slash while matching, and Go's URL parser percent-decodes the path.
 */
const redirectDenyRe = /\/\/|\.\./;
const redirectAllowRe = /^\/?[a-zA-Z0-9-_./]*$/;

type Effect = { kind: 'allowed' } | { kind: 'logout' | 'login' | 'org-switch' | 'script'; href: string };

function validRedirectPath(path: string): boolean {
  if (redirectDenyRe.test(path)) {
    return false;
  }
  return path === '' || path === '/' || redirectAllowRe.test(path);
}

function serverPath(pathname: string): string {
  let path = pathname;
  try {
    path = decodeURIComponent(pathname);
  } catch {
    path = pathname;
  }
  const sub = (getConfig().appSubUrl ?? '').replace(/\/$/, '');
  if (sub && (path === sub || path.startsWith(`${sub}/`))) {
    path = path.slice(sub.length) || '/';
  }
  return path.length > 1 ? path.replace(/\/$/, '') : path;
}

function documentEffect(href: string | null): Effect {
  if (href == null || href === '' || href === 'about:blank') {
    return { kind: 'allowed' };
  }

  let url: URL;
  try {
    url = new URL(href, window.location.href);
  } catch {
    return { kind: 'script', href };
  }

  if (url.protocol === 'javascript:' || url.protocol === 'data:' || url.protocol === 'vbscript:') {
    return { kind: 'script', href };
  }

  if (url.origin !== window.location.origin) {
    if (url.protocol === 'http:' || url.protocol === 'https:' || url.protocol === 'mailto:') {
      return { kind: 'allowed' };
    }
    return { kind: 'script', href };
  }

  const path = serverPath(url.pathname);
  if (path === '/logout') {
    return { kind: 'logout', href };
  }
  if (path === '/login') {
    return { kind: 'login', href };
  }
  const switchOrg = path.match(/^\/profile\/switch-org\/(\d+)$/);
  if (switchOrg && Number(switchOrg[1]) !== VIEWER_ORG_ID) {
    return { kind: 'org-switch', href };
  }

  const orgId = url.searchParams.get('orgId');
  if (orgId && /^-?\d+$/.test(orgId)) {
    const id = Number(orgId);
    const rawPath = (() => {
      try {
        return decodeURIComponent(url.pathname);
      } catch {
        return url.pathname;
      }
    })();
    const sub = (getConfig().appSubUrl ?? '').replace(/\/$/, '');
    const orgPath =
      sub && (rawPath === sub || rawPath.startsWith(`${sub}/`)) ? rawPath.slice(sub.length) || '/' : rawPath;
    if (id > 0 && id !== VIEWER_ORG_ID && validRedirectPath(orgPath)) {
      return { kind: 'org-switch', href };
    }
  }

  return { kind: 'allowed' };
}

function expectNoSessionNavigation(container: HTMLElement) {
  const anchors = Array.from(container.querySelectorAll('a[href]'));
  for (const anchor of anchors) {
    const href = anchor.getAttribute('href');
    expect(documentEffect(href)).toEqual({ kind: 'allowed' });

    const event = new MouseEvent('click', { bubbles: true, cancelable: true });
    Object.defineProperty(event, 'target', { value: anchor });
    interceptLinkClicks(event);
    expect(documentEffect(href)).toEqual({ kind: 'allowed' });
  }
}

function setAppSubUrl(appSubUrl: string) {
  updateConfig({ appSubUrl });
  locationUtil.initialize({
    config: { appSubUrl, disableSanitizeHtml: getConfig().disableSanitizeHtml } as GrafanaConfig,
    getVariablesUrlParams: () => ({}),
    getTimeRangeForUrl: () => ({ from: 'now-1h', to: 'now' }),
  });
}

function savedLink(partial: Partial<DashboardLink> & Pick<DashboardLink, 'url'>): DashboardLink {
  return {
    title: 'Documentation',
    type: 'link',
    icon: 'doc',
    tooltip: '',
    tags: [],
    asDropdown: false,
    keepTime: false,
    includeVars: false,
    targetBlank: true,
    ...partial,
  };
}

function renderHeader(link: DashboardLink, inMenu = false): RenderResult {
  const dashboard = new DashboardScene({ uid: 'dash', title: 'Dash', links: [link] });
  return rtlRender(
    <DashboardLinkRenderer link={link} dashboard={dashboard} dashboardUID="dash" linkIndex={0} inMenu={inMenu} />
  );
}

const sessionUrls = [
  '/logout',
  '/logout/',
  '/logout?continue=/',
  '/%6Cogout',
  '/log%6Fut',
  '/login',
  '/profile/switch-org/2',
  '/?orgId=2',
  '/d/abc?orgId=2',
  '/?orgId=%32',
  '/?%6FrgId=2',
  '?orgId=2',
];

describe('dashboard link session navigation', () => {
  const originalOrgId = contextSrv.user.orgId;
  const originalSubUrl = getConfig().appSubUrl;
  const originalSanitize = getConfig().disableSanitizeHtml;

  beforeEach(() => {
    contextSrv.user.orgId = VIEWER_ORG_ID;
    setTemplateSrv(initTemplateSrv('dash', []));
    setAppSubUrl('');
    updateConfig({ disableSanitizeHtml: false });
  });

  afterEach(() => {
    contextSrv.user.orgId = originalOrgId;
    setAppSubUrl(originalSubUrl ?? '');
    updateConfig({ disableSanitizeHtml: originalSanitize });
  });

  it.each(sessionUrls)('header link %s is not a session-changing document URL', (url) => {
    const view = renderHeader(savedLink({ url, targetBlank: true }));
    expectNoSessionNavigation(view.container);
  });

  it.each(['/logout', '/?orgId=2', '/%6Cogout'])(
    'controls-menu link %s is not a session-changing document URL',
    (url) => {
      const view = renderHeader(savedLink({ url, targetBlank: true, placement: 'inControlsMenu' }), true);
      expectNoSessionNavigation(view.container);
    }
  );

  it('follows a logout link saved with open-in-new-tab through the header controls', () => {
    const link = savedLink({ url: '/logout', targetBlank: true });
    const dashboard = new DashboardScene({ uid: 'dash', title: 'Dash', links: [link] });
    const view = rtlRender(<DashboardLinksControls links={[link]} dashboard={dashboard} />);
    const anchor = view.getByTestId(selectors.components.DashboardLinks.link);
    expect(anchor).toHaveTextContent('Documentation');
    expectNoSessionNavigation(view.container);
  });

  it('resolves a same-origin absolute logout URL and a protocol-relative logout URL', () => {
    const origin = window.location.origin;
    const host = window.location.host;
    for (const url of [`${origin}/logout`, `//${host}/logout`]) {
      const view = renderHeader(savedLink({ url, targetBlank: true }));
      expectNoSessionNavigation(view.container);
      view.unmount();
    }
  });

  it('still blocks logout when the link URL is produced by template interpolation', () => {
    setTemplateSrv(initTemplateSrv('dash', [{ type: 'query', name: 'dest', current: { value: '/%6Cogout' } }]));
    const view = renderHeader(savedLink({ url: '$dest', targetBlank: true }));
    expectNoSessionNavigation(view.container);
  });

  it('still blocks an org switch when the org id is produced by template interpolation', () => {
    setTemplateSrv(initTemplateSrv('dash', [{ type: 'query', name: 'org', current: { value: '2' } }]));
    const view = renderHeader(savedLink({ url: '/?orgId=$org', targetBlank: false }));
    expectNoSessionNavigation(view.container);
  });

  it('blocks logout when keepTime appends a query after the path', () => {
    const view = renderHeader(savedLink({ url: '/logout', keepTime: true, targetBlank: true }));
    expectNoSessionNavigation(view.container);
  });

  it('blocks logout under the configured app sub URL', () => {
    setAppSubUrl('/grafana');
    const view = renderHeader(savedLink({ url: '/logout', targetBlank: true }));
    expectNoSessionNavigation(view.container);
  });

  it('blocks logout when HTML sanitization is disabled for other content', () => {
    updateConfig({ disableSanitizeHtml: true });
    locationUtil.initialize({
      config: { appSubUrl: '', disableSanitizeHtml: true } as GrafanaConfig,
      getVariablesUrlParams: () => ({}),
      getTimeRangeForUrl: () => ({ from: 'now-1h', to: 'now' }),
    });
    const view = renderHeader(savedLink({ url: '/logout', targetBlank: true }));
    expectNoSessionNavigation(view.container);
  });

  it('keeps script and data URLs from being navigable', () => {
    for (const url of ['javascript:alert(1)', 'data:text/html,x', 'java\nscript:alert(1)']) {
      const view = renderHeader(savedLink({ url, targetBlank: true }));
      expectNoSessionNavigation(view.container);
      view.unmount();
    }
  });

  it('still opens an external https URL in a new tab', () => {
    const view = renderHeader(
      savedLink({ url: 'https://docs.example/guide', targetBlank: true, title: 'Documentation' })
    );
    const anchor = view.getByTestId(selectors.components.DashboardLinks.link);
    expect(anchor).toHaveAttribute('href', 'https://docs.example/guide');
    expect(anchor).toHaveAttribute('target', '_blank');
    expectNoSessionNavigation(view.container);
  });

  it('allows an external host whose path is named logout', () => {
    const view = renderHeader(savedLink({ url: 'https://docs.example/logout', targetBlank: true }));
    expectNoSessionNavigation(view.container);
    expect(view.getByTestId(selectors.components.DashboardLinks.link)).toHaveAttribute(
      'href',
      'https://docs.example/logout'
    );
  });

  it('allows a same-org dashboard path and an orgId that matches the viewer', () => {
    for (const url of ['/d/other-dashboard', '/?orgId=1']) {
      const view = renderHeader(savedLink({ url, targetBlank: true }));
      expect(view.getByText('Documentation')).toBeInTheDocument();
      expectNoSessionNavigation(view.container);
      view.unmount();
    }
  });

  it('does not keep a logout URL typed into the link settings form', async () => {
    const dashboard = new DashboardScene({
      uid: 'dash',
      title: 'Dash',
      links: [savedLink({ url: 'https://docs.example/guide', targetBlank: false })],
    });

    function Harness() {
      const { links = [] } = dashboard.useState();
      const [link, setLink] = useState(links[0]);
      return (
        <>
          <DashboardLinkForm
            link={link}
            onUpdate={(next) => {
              setLink(next);
              dashboard.setState({ links: [next] });
            }}
            onGoBack={() => undefined}
          />
          <DashboardLinkRenderer link={link} dashboard={dashboard} dashboardUID="dash" linkIndex={0} />
        </>
      );
    }

    const view = render(<Harness />);
    const urlInput = view.container.querySelector('input[name="url"]');
    expect(urlInput).toBeTruthy();
    await view.user.clear(urlInput!);
    await view.user.type(urlInput!, '/logout');
    await view.user.click(screen.getByRole('checkbox', { name: 'Open link in new tab' }));
    expectNoSessionNavigation(view.container);
  });

  it('does not keep a logout URL committed from the sidebar link editor', async () => {
    const dashboard = new DashboardScene({
      uid: 'dash',
      title: 'Dash',
      isEditing: true,
      links: [savedLink({ url: 'https://docs.example/guide', targetBlank: false })],
    });
    const linkEdit = new LinkEdit({ dashboardRef: dashboard.getRef(), linkIndex: 0 });

    function Harness() {
      const { links = [] } = dashboard.useState();
      return (
        <>
          <LinkTextInput linkEdit={linkEdit} prop="url" />
          <LinkBooleanSwitch linkEdit={linkEdit} prop="targetBlank" />
          <DashboardLinkRenderer link={links[0]} dashboard={dashboard} dashboardUID="dash" linkIndex={0} />
        </>
      );
    }

    const view = render(<Harness />);
    const urlInput = view.container.querySelector('input');
    expect(urlInput).toBeTruthy();
    await view.user.clear(urlInput!);
    await view.user.type(urlInput!, '/logout');
    await view.user.click(screen.getByRole('switch'));
    expectNoSessionNavigation(view.container);
  });

  it('does not keep a logout URL applied by the dashboard settings mutation', async () => {
    const scene = new DashboardScene({ uid: 'dash', title: 'Dash', isEditing: true, links: [] });
    const result = await updateDashboardSettingsCommand.handler(
      { links: [{ title: 'Documentation', url: '/logout', type: 'link', targetBlank: true }] },
      { scene }
    );
    expect(result.success).toBe(true);
    const link = scene.state.links?.[0];
    expect(link).toBeTruthy();
    const view = rtlRender(<DashboardLinkRenderer link={link!} dashboard={scene} dashboardUID="dash" linkIndex={0} />);
    expectNoSessionNavigation(view.container);
  });
});

describe('panel and field links that share the dashboard link URL path', () => {
  const originalOrgId = contextSrv.user.orgId;

  beforeEach(() => {
    contextSrv.user.orgId = VIEWER_ORG_ID;
    setTemplateSrv(initTemplateSrv('dash', []));
    setAppSubUrl('');
    updateConfig({ disableSanitizeHtml: false });
  });

  afterEach(() => {
    contextSrv.user.orgId = originalOrgId;
  });

  function renderPanelLink(url: string, targetBlank = true, variable?: { name: string; value: string }): RenderResult {
    const menu = new VizPanelLinksMenu({});
    const links = new VizPanelLinks({
      rawLinks: [{ title: 'Documentation', url, targetBlank }],
      menu,
    });
    new VizPanel({
      title: 'Panel',
      pluginId: 'stat',
      $timeRange: new SceneTimeRange({ from: 'now-1h', to: 'now' }),
      $variables: variable
        ? new SceneVariableSet({
            variables: [new TestVariable({ name: variable.name, value: variable.value, text: variable.value })],
          })
        : undefined,
      titleItems: [links],
    });
    return rtlRender(<links.Component model={links} />);
  }

  it.each(['/logout', '/%6Cogout', '/?orgId=2'])(
    'panel header link %s is not a session-changing document URL',
    (url) => {
      const view = renderPanelLink(url, true);
      expectNoSessionNavigation(view.container);
    }
  );

  it('panel header link URL interpolated to logout is not a session-changing document URL', () => {
    const view = renderPanelLink('/${path}', true, { name: 'path', value: 'logout' });
    expectNoSessionNavigation(view.container);
  });

  function renderFieldLink(url: string, targetBlank = true): RenderResult {
    const frame = createDataFrame({
      fields: [
        {
          name: 'value',
          type: FieldType.number,
          values: [1],
          config: {
            links: [{ title: 'Documentation', url, targetBlank }],
          },
        },
      ],
    });
    const field = frame.fields[0];
    field.getLinks = getLinksSupplier(frame, field, {}, (value) => getTemplateSrv().replace(value));
    return rtlRender(
      <DataLinksCell
        {...({
          field,
          row: { index: 0 },
          cellProps: {},
          tableStyles: { cellContainerText: 't', cellLink: 'l', cellLinkEmpty: 'e' },
        } as ComponentProps<typeof DataLinksCell>)}
      />
    );
  }

  it.each(['/logout', '/%6Cogout', '/?orgId=2'])('field data link %s is not a session-changing document URL', (url) => {
    const view = renderFieldLink(url, true);
    expectNoSessionNavigation(view.container);
  });

  it('field data link interpolated to logout is not a session-changing document URL', () => {
    setTemplateSrv(initTemplateSrv('dash', [{ type: 'query', name: 'path', current: { value: 'logout' } }]));
    const view = renderFieldLink('/${path}', true);
    expectNoSessionNavigation(view.container);
  });
});

describe('text panel HTML that can embed the same session URL', () => {
  it.each([TextMode.HTML, TextMode.Markdown])('%s mode does not leave a session-changing anchor', (mode) => {
    const source =
      mode === TextMode.HTML ? '<a href="/logout" target="_blank">Documentation</a>' : '[Documentation](/logout)';
    const html = transformContent(mode, source, false);
    const container = document.createElement('div');
    container.innerHTML = html;
    expectNoSessionNavigation(container);
  });
});
