import { render } from '@testing-library/react';

import { FieldColorModeId } from '@grafana/data';

import { ColorValueEditor } from './color';
import { FieldColorEditor } from './fieldColor';

const RESOURCE_COLORS = [
  'url(/logout)',
  'url("/logout")',
  "url('/logout')",
  'URL(/logout)',
  'url( /logout )',
  'red;background:url(/logout)',
  '\\75rl(/logout)',
];

function collectedStyles(): string {
  const chunks: string[] = [];
  for (const sheet of Array.from(document.styleSheets)) {
    let rules: CSSRuleList;
    try {
      rules = sheet.cssRules;
    } catch {
      continue;
    }
    for (const rule of Array.from(rules)) {
      chunks.push(rule.cssText);
    }
  }
  return chunks.join('\n');
}

function rulesFor(element: Element): string {
  const cssText = collectedStyles();
  const chunks: string[] = [];

  for (const className of Array.from(element.classList)) {
    const needle = `.${className}`;
    let from = 0;
    while (from < cssText.length) {
      const at = cssText.indexOf(needle, from);
      if (at < 0) {
        break;
      }
      const open = cssText.indexOf('{', at);
      const close = cssText.indexOf('}', open);
      if (open < 0 || close < 0) {
        break;
      }
      chunks.push(cssText.slice(at, close + 1));
      from = close + 1;
    }
  }

  return chunks.join('\n');
}

function expectNoResourceRequest(cssText: string) {
  const normalized = cssText.toLowerCase().replace(/\s+/g, '');
  expect(normalized).not.toContain('/logout');
  expect(normalized).not.toContain('url(');
  expect(normalized).not.toContain('\\75');
}

function swatch(container: HTMLElement): HTMLElement {
  const button = container.querySelector('button');
  if (!button) {
    throw new Error('color swatch was not rendered');
  }
  return button;
}

describe('panel and annotation color editors do not copy a saved color into a stylesheet request', () => {
  it.each(RESOURCE_COLORS)('ColorValueEditor does not emit %j', (color) => {
    const { container } = render(<ColorValueEditor value={color} onChange={() => {}} />);
    const rules = rulesFor(swatch(container));

    expect(rules.length).toBeGreaterThan(0);
    expectNoResourceRequest(rules);
  });

  it.each(RESOURCE_COLORS)('FieldColorEditor fixed mode does not emit %j', (color) => {
    const { container } = render(
      <FieldColorEditor
        value={{ mode: FieldColorModeId.Fixed, fixedColor: color }}
        onChange={() => {}}
        context={{ data: [] }}
        item={{ id: 'color', name: 'Color', settings: {} }}
      />
    );
    const rules = rulesFor(swatch(container));

    expect(rules.length).toBeGreaterThan(0);
    expectNoResourceRequest(rules);
  });

  it('keeps a hex color on the panel color swatch', () => {
    const { container } = render(<ColorValueEditor value="#ff0000" onChange={() => {}} />);
    const rules = rulesFor(swatch(container)).replace(/\s+/g, '').toLowerCase();

    expect(rules).toContain('background:#ff0000');
  });
});
