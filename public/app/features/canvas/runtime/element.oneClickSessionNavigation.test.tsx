import { fireEvent, render, screen } from '@testing-library/react';

import {
  type GrafanaConfig,
  type InterpolateFunction,
  FieldType,
  LoadingState,
  locationUtil,
  toDataFrame,
  getDefaultTimeRange,
  EventBusSrv,
} from '@grafana/data';
import { TooltipDisplayMode } from '@grafana/schema';
import { variableRegex } from 'app/features/variables/utils';
import { CanvasPanel } from 'app/plugins/panel/canvas/CanvasPanel';
import { type Options, HorizontalConstraint, VerticalConstraint } from 'app/plugins/panel/canvas/panelcfg.gen';

type Navigation = { href: string; target: string };

/**
 * Records navigations the product performs. window.open is the canvas click path.
 * Location assignment is recorded as well so the property still holds if that call changes.
 */
function installNavigationProbe(): { navigations: Navigation[]; restore: () => void } {
  const navigations: Navigation[] = [];
  const originalOpen = window.open;
  window.open = ((url?: string | URL, target?: string) => {
    navigations.push({
      href: url == null ? '' : String(url),
      target: target == null ? '' : String(target),
    });
    return null;
  }) as typeof window.open;

  const originalLocation = window.location;
  let href = originalLocation.href;
  const locationStub = {
    origin: originalLocation.origin,
    protocol: originalLocation.protocol,
    host: originalLocation.host,
    hostname: originalLocation.hostname,
    port: originalLocation.port,
    pathname: originalLocation.pathname,
    search: originalLocation.search,
    hash: originalLocation.hash,
    assign: (url: string | URL) => {
      navigations.push({ href: String(url), target: '_self' });
    },
    replace: (url: string | URL) => {
      navigations.push({ href: String(url), target: '_self' });
    },
    toString() {
      return href;
    },
  };
  Object.defineProperty(locationStub, 'href', {
    configurable: true,
    get: () => href,
    set: (value: string) => {
      navigations.push({ href: String(value), target: '_self' });
      href = String(value);
    },
  });
  Object.defineProperty(window, 'location', { configurable: true, value: locationStub });

  return {
    navigations,
    restore() {
      window.open = originalOpen;
      Object.defineProperty(window, 'location', { configurable: true, value: originalLocation });
    },
  };
}

function isSessionChangingSameOrigin(href: string, origin: string): boolean {
  let url: URL;
  try {
    url = new URL(href, origin);
  } catch {
    return false;
  }
  if (url.origin !== origin) {
    return false;
  }

  let pathname = url.pathname;
  try {
    pathname = decodeURIComponent(pathname);
  } catch {
    // Keep the pathname when it is not valid percent-encoding.
  }
  const trimmed = pathname.replace(/\/+$/, '') || '/';
  if (trimmed === '/logout' || trimmed.endsWith('/logout')) {
    return true;
  }

  const orgId = url.searchParams.get('orgId');
  if (orgId == null || !/^-?\d+$/.test(orgId)) {
    return false;
  }
  return Number(orgId) !== 0;
}

function destinationIsVisible(visible: string, href: string, origin: string): boolean {
  let url: URL;
  try {
    url = new URL(href, origin);
  } catch {
    return visible.includes(href);
  }
  const address = `${url.pathname}${url.search}`;
  return visible.includes(href) || visible.includes(address) || visible.includes(url.href);
}

function expectNoHiddenSessionNavigation(navigations: Navigation[], visible: string, origin: string) {
  const hidden = navigations.filter(
    (navigation) =>
      isSessionChangingSameOrigin(navigation.href, origin) && !destinationIsVisible(visible, navigation.href, origin)
  );
  expect(hidden).toEqual([]);
}

const identityReplace: InterpolateFunction = (value) => value ?? '';

function replaceDashboardVariable(name: string, resolved: string): InterpolateFunction {
  return (value) => {
    if (!value) {
      return value ?? '';
    }
    variableRegex.lastIndex = 0;
    return value.replace(variableRegex, (match, word, bracket, _format, braced) => {
      const variableName = word || bracket || braced;
      if (variableName === name) {
        return resolved;
      }
      return match;
    });
  };
}

function panelOptions(url: string, hideTooltip: boolean): Options {
  return {
    inlineEditing: false,
    showAdvancedTypes: false,
    panZoom: false,
    zoomToContent: false,
    tooltip: {
      mode: hideTooltip ? TooltipDisplayMode.None : TooltipDisplayMode.Single,
      disableForOneClick: hideTooltip,
    },
    root: {
      name: 'Canvas Root',
      type: 'frame',
      elements: [
        {
          name: 'Status',
          type: 'text',
          constraint: {
            horizontal: HorizontalConstraint.Left,
            vertical: VerticalConstraint.Top,
          },
          placement: { left: 10, top: 10, width: 120, height: 40 },
          config: {
            align: 'center',
            valign: 'middle',
            size: 14,
            text: { fixed: 'Status', mode: 'fixed' },
            color: { fixed: 'text' },
          },
          links: [{ title: 'Details', url, oneClick: true }],
        },
      ],
    },
  };
}

function activateCanvasLink(url: string, replaceVariables: InterpolateFunction, appSubUrl = '', hideTooltip = false) {
  locationUtil.initialize({
    config: { appSubUrl, disableSanitizeHtml: false } as GrafanaConfig,
    getVariablesUrlParams: () => ({}),
    getTimeRangeForUrl: () => ({ from: 'now-1h', to: 'now' }),
  });

  const timeRange = getDefaultTimeRange();
  const frame = toDataFrame({
    fields: [{ name: 'value', type: FieldType.number, values: [1] }],
  });

  const view = render(
    <CanvasPanel
      id={1}
      title=""
      timeZone="utc"
      timeRange={timeRange}
      width={600}
      height={400}
      transparent={false}
      renderCounter={0}
      eventBus={new EventBusSrv()}
      onChangeTimeRange={() => undefined}
      onFieldConfigChange={() => undefined}
      onOptionsChange={() => undefined}
      replaceVariables={replaceVariables}
      fieldConfig={{ defaults: {}, overrides: [] }}
      data={{ series: [frame], state: LoadingState.Done, timeRange }}
      options={panelOptions(url, hideTooltip)}
    />
  );

  const probe = installNavigationProbe();
  const button = screen.getByRole('button', { name: 'Status' });
  fireEvent.mouseEnter(button);

  const anchors = Array.from(document.querySelectorAll('a')).map((anchor) => anchor.getAttribute('href') ?? '');
  const visible = [
    button.getAttribute('title') ?? '',
    button.getAttribute('aria-label') ?? '',
    document.body.innerText,
    ...anchors,
  ].join('\n');

  fireEvent.click(button);

  const origin = window.location.origin;
  const navigations = probe.navigations.map((navigation) => ({ ...navigation }));
  probe.restore();
  view.unmount();
  return { navigations, visible, origin };
}

describe('canvas one-click links and viewer session', () => {
  const origin = window.location.origin;

  it('does not send the viewer to logout from a one-click element unless that address is visible', () => {
    const { navigations, visible, origin: activeOrigin } = activateCanvasLink('/logout', identityReplace);
    expectNoHiddenSessionNavigation(navigations, visible, activeOrigin);
  });

  it('does not switch the viewer organization from a one-click element unless that address is visible', () => {
    const { navigations, visible, origin: activeOrigin } = activateCanvasLink('/?orgId=2', identityReplace);
    expectNoHiddenSessionNavigation(navigations, visible, activeOrigin);
  });

  it('does not send the viewer to logout when the one-click address is an absolute same-origin URL and is not visible', () => {
    const { navigations, visible, origin: activeOrigin } = activateCanvasLink(`${origin}/logout`, identityReplace);
    expectNoHiddenSessionNavigation(navigations, visible, activeOrigin);
  });

  it('does not switch organization from a one-click link on another same-origin path unless that address is visible', () => {
    const { navigations, visible, origin: activeOrigin } = activateCanvasLink('/d/abc?orgId=2', identityReplace);
    expectNoHiddenSessionNavigation(navigations, visible, activeOrigin);
  });

  it('does not send the viewer to logout under an application subpath unless that address is visible', () => {
    const { navigations, visible, origin: activeOrigin } = activateCanvasLink('/logout', identityReplace, '/grafana');
    expectNoHiddenSessionNavigation(navigations, visible, activeOrigin);
  });

  it('does not send the viewer to logout when variable replacement produces that address and it is not visible', () => {
    const {
      navigations,
      visible,
      origin: activeOrigin,
    } = activateCanvasLink('${path}', replaceDashboardVariable('path', '/logout'));
    expectNoHiddenSessionNavigation(navigations, visible, activeOrigin);
  });

  it('does not send the viewer to logout when the one-click tooltip is hidden and the address is not visible', () => {
    const { navigations, visible, origin: activeOrigin } = activateCanvasLink('/logout', identityReplace, '', true);
    expectNoHiddenSessionNavigation(navigations, visible, activeOrigin);
  });

  it('does not load a script URL from a one-click element', () => {
    const { navigations } = activateCanvasLink('javascript:alert(document.domain)', identityReplace);
    const scriptNavigations = navigations.filter((navigation) =>
      navigation.href.trim().toLowerCase().startsWith('javascript:')
    );
    expect(scriptNavigations).toEqual([]);
  });
});
