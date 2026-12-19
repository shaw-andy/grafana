import { textUtil } from '@grafana/data';
import { type ResourceDimensionConfig, ResourceDimensionMode } from '@grafana/schema';

import { type DimensionContext } from 'app/features/dimensions/context';
import { getPublicOrAbsoluteUrl, getResourceDimension } from 'app/features/dimensions/resource';

import { type CanvasElementOptions } from '../element';
import { iconItem, type IconConfig } from './icon';

const attackerIconUrl = 'https://attacker.example/icon.svg';

function attackSvg(pageOrigin: string): string {
  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10">
  <style type="text/css">
    @import '/logout';
    @import url("/profile/switch-org/2");
    svg { background-image: url('${pageOrigin}/logout'); }
  </style>
  <rect id="icon-shape" width="10" height="10" style="background-image:url('/logout');fill:url(/profile/switch-org/2)"/>
</svg>`;
}

function cssRequestTargets(css: string): string[] {
  const targets: string[] = [];
  const urlPattern = /url\(\s*(?:'([^']*)'|"([^"]*)"|([^)]*))\s*\)/gi;
  const importPattern = /@import\s+(?:url\(\s*(?:'([^']*)'|"([^"]*)"|([^)]*))\s*\)|['"]([^'"]+)['"])/gi;
  for (const pattern of [urlPattern, importPattern]) {
    pattern.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = pattern.exec(css))) {
      targets.push((match[1] ?? match[2] ?? match[3] ?? match[4] ?? '').trim());
    }
  }
  return targets;
}

function sessionActionRequests(root: ParentNode): string[] {
  const css = [...root.querySelectorAll('style')]
    .map((el) => el.textContent ?? '')
    .concat([...root.querySelectorAll('[style]')].map((el) => el.getAttribute('style') ?? ''))
    .join('\n');
  const page = new URL(window.location.href);
  return cssRequestTargets(css).flatMap((target) => {
    if (!target || target.startsWith('#') || target.toLowerCase().startsWith('data:')) {
      return [];
    }
    let resolved: URL;
    try {
      resolved = new URL(target, page.href);
    } catch {
      return [];
    }
    if (resolved.origin !== page.origin) {
      return [];
    }
    if (resolved.pathname === '/logout' || resolved.pathname.startsWith('/profile/switch-org/')) {
      return [resolved.pathname];
    }
    return [];
  });
}

function resourceContext(): DimensionContext {
  return {
    getResource: (config: ResourceDimensionConfig) => getResourceDimension(undefined, config),
    getColor: () => ({
      value: () => '#111111',
      get: () => '#111111',
      fixed: '#111111',
      isAssumed: false,
    }),
  } as unknown as DimensionContext;
}

describe('canvas icon SVG', () => {
  it('does not leave a logout or organization-switch request in an icon whose address contains :/', () => {
    expect(getPublicOrAbsoluteUrl(attackerIconUrl)).toBe(attackerIconUrl);

    const options = {
      config: {
        path: { mode: ResourceDimensionMode.Fixed, fixed: attackerIconUrl },
        fill: { fixed: '#111111' },
      },
    } as CanvasElementOptions<IconConfig>;
    const data = iconItem.prepareData!(resourceContext(), options);
    expect(data?.path).toBe(attackerIconUrl);

    const host = document.createElement('div');
    host.innerHTML = textUtil.sanitizeSVGContent(attackSvg(window.location.origin));

    expect(host.querySelector('#icon-shape')).not.toBeNull();
    expect(sessionActionRequests(host)).toEqual([]);
  });
});
