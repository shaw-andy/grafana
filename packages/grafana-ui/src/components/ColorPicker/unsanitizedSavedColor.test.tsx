import { render, screen } from '@testing-library/react';

import { ColorPicker } from './ColorPicker';
import { ColorSwatch } from './ColorSwatch';

// Strings an editor can store in a dashboard color field. A browser that applies any of
// these as a CSS background requests the logout path with the session cookie.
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

describe('saved colors are not copied into a stylesheet background', () => {
  it.each(RESOURCE_COLORS)('ColorSwatch does not emit %j', (color) => {
    const { container } = render(<ColorSwatch color={color} />);
    const rules = rulesFor(swatch(container));

    expect(rules.length).toBeGreaterThan(0);
    expectNoResourceRequest(rules);
  });

  it.each(RESOURCE_COLORS)('a selected ColorSwatch does not emit %j in the box shadow', (color) => {
    const { container } = render(<ColorSwatch color={color} isSelected />);
    const rules = rulesFor(swatch(container));

    expect(rules.length).toBeGreaterThan(0);
    expectNoResourceRequest(rules);
  });

  it.each(RESOURCE_COLORS)('ColorPicker trigger does not emit %j', (color) => {
    const { container } = render(<ColorPicker color={color} onChange={() => {}} />);
    const rules = rulesFor(swatch(container));

    expect(rules.length).toBeGreaterThan(0);
    expectNoResourceRequest(rules);
  });

  it('keeps a hex color on the swatch background', () => {
    const { container } = render(<ColorSwatch color="#ff0000" />);
    const rules = rulesFor(swatch(container)).replace(/\s+/g, '').toLowerCase();

    expect(rules).toContain('background:#ff0000');
  });

  it('keeps an rgb color on the swatch background', () => {
    const { container } = render(<ColorSwatch color="rgb(1, 2, 3)" />);
    const rules = rulesFor(swatch(container)).replace(/\s+/g, '').toLowerCase();

    expect(rules).toContain('background:rgb(1,2,3)');
  });

  it('keeps an rgba color on the swatch background', () => {
    const { container } = render(<ColorSwatch color="rgba(1, 2, 3, 0.5)" />);
    const rules = rulesFor(swatch(container)).replace(/\s+/g, '').toLowerCase();

    expect(rules).toContain('background:rgba(1,2,3,0.5)');
  });

  it('resolves a known named color before painting the picker trigger', () => {
    render(<ColorPicker color="green" onChange={() => {}} />);
    const rules = rulesFor(screen.getByRole('button')).replace(/\s+/g, '').toLowerCase();

    expect(rules).toContain('background:#73bf69');
    expectNoResourceRequest(rules);
  });
});
