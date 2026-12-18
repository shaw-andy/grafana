import { render, screen } from '@testing-library/react';

import { MappingType, type StandardEditorsRegistryItem, type ValueMapping } from '@grafana/data';

import { MediaType, ResourceFolderName, ResourcePickerSize } from '../../types';
import { ResourcePicker } from '../ResourcePicker';

import { ValueMappingsEditor } from './ValueMappingsEditor';
import { ValueMappingsEditorModal } from './ValueMappingsEditorModal';

const ICON = 'img/icons/unicons/0-plus.svg';

// Colors a browser will request when they are assigned to an SVG fill.
// Same-document fragments (url(#id)) are not included: they do not hit the network.
const CREDENTIALED_PAINT_COLORS = ['url(/logout)', 'url("/logout")', "url('/logout')", 'url(/logout#paint)'];

/**
 * External CSS url() targets painted onto an element. A same-document fragment
 * is not a network request. Any other url() is fetched with the session cookie
 * when the browser resolves an SVG paint server.
 */
function externalPaintTargets(value: string | null | undefined): string[] {
  if (!value) {
    return [];
  }

  const targets: string[] = [];
  const pattern = /url\(\s*(['"]?)([^)'"]*)\1\s*\)/gi;
  for (const match of value.matchAll(pattern)) {
    const target = match[2].trim();
    if (target !== '' && !target.startsWith('#')) {
      targets.push(target);
    }
  }
  return targets;
}

function elementsIn(root: ParentNode): Element[] {
  if (!(root instanceof Element) && !(root instanceof Document)) {
    return [];
  }
  const elements = root instanceof Element ? [root] : [];
  elements.push(...root.querySelectorAll('*'));
  return elements;
}

function visitCssRules(ruleList: CSSRuleList, visit: (rule: CSSStyleRule) => void) {
  for (const rule of Array.from(ruleList)) {
    if (rule instanceof CSSStyleRule) {
      visit(rule);
    } else if ('cssRules' in rule) {
      visitCssRules((rule as CSSGroupingRule).cssRules, visit);
    }
  }
}

function paintTargetsIn(root: ParentNode): string[] {
  const targets: string[] = [];
  const elements = elementsIn(root);

  for (const element of elements) {
    targets.push(
      ...externalPaintTargets(element.getAttribute('style')),
      ...externalPaintTargets(element.getAttribute('fill')),
      ...externalPaintTargets(element.getAttribute('stroke'))
    );
    if (element instanceof HTMLElement || element instanceof SVGElement) {
      targets.push(...externalPaintTargets(element.style.cssText));
    }
  }

  // A color moved into a class rule on the same preview is still a paint the browser fetches.
  for (const sheet of Array.from(document.styleSheets)) {
    let rules: CSSRuleList;
    try {
      rules = sheet.cssRules;
    } catch {
      continue;
    }
    visitCssRules(rules, (rule) => {
      const applies = elements.some((element) => {
        try {
          return element.matches(rule.selectorText);
        } catch {
          return false;
        }
      });
      if (applies) {
        targets.push(...externalPaintTargets(rule.style.cssText));
      }
    });
  }

  return targets;
}

function mappingWithColor(color: string): ValueMapping[] {
  return [
    {
      type: MappingType.ValueToText,
      options: {
        '20': { text: 'Ok', color, icon: ICON, index: 0 },
      },
    },
  ];
}

function renderPicker(color: string, size: ResourcePickerSize) {
  return render(
    <ResourcePicker
      onChange={() => {}}
      value={ICON}
      size={size}
      folderName={ResourceFolderName.Icon}
      mediaType={MediaType.Icon}
      color={color}
    />
  );
}

describe('value mapping icon preview paint', () => {
  it.each(CREDENTIALED_PAINT_COLORS)('does not assign %s as the small icon preview fill', (color) => {
    const { container } = renderPicker(color, ResourcePickerSize.SMALL);

    // The preview button is on screen. A CSS url() fill on it is a request the browser sends with the session cookie.
    expect(container.querySelector('[role="button"]')).not.toBeNull();
    expect(paintTargetsIn(container)).toEqual([]);
  });

  it.each(CREDENTIALED_PAINT_COLORS)('does not assign %s as the normal icon preview fill', (color) => {
    const { container } = renderPicker(color, ResourcePickerSize.NORMAL);

    expect(container.querySelector('[role="button"]')).not.toBeNull();
    expect(paintTargetsIn(container)).toEqual([]);
  });

  it('still paints a single color token on the icon preview', () => {
    const { container } = renderPicker('red', ResourcePickerSize.SMALL);
    const svg = container.querySelector('svg');

    expect(svg).not.toBeNull();
    expect(paintTargetsIn(container)).toEqual([]);
    expect(svg?.style.fill.toLowerCase()).not.toContain('url(');
  });

  it.each(CREDENTIALED_PAINT_COLORS)('does not paint %s on the mapping list icon preview', (color) => {
    render(
      <ValueMappingsEditor
        onChange={() => {}}
        value={mappingWithColor(color)}
        item={{ settings: { icon: true } } as StandardEditorsRegistryItem}
        context={{ data: [] }}
      />
    );

    expect(paintTargetsIn(screen.getByTestId('iconPicker'))).toEqual([]);
  });

  it.each(CREDENTIALED_PAINT_COLORS)('does not paint %s on the mapping edit row icon preview', async (color) => {
    render(
      <ValueMappingsEditorModal
        value={mappingWithColor(color)}
        onChange={() => {}}
        onClose={() => {}}
        showIconPicker={true}
      />
    );

    // The edit row mounts after drag-and-drop is ready. The icon clear button is only there once the saved icon is shown.
    const removeIcon = await screen.findByRole('button', { name: /remove icon/i });
    const iconCell = removeIcon.closest('td');
    expect(iconCell).not.toBeNull();
    expect(paintTargetsIn(iconCell!)).toEqual([]);
  });
});
