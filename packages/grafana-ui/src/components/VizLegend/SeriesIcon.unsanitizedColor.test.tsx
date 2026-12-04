import { render } from '@testing-library/react';

import { SeriesIcon } from './SeriesIcon';

// Forms the DOM keeps when they are assigned as an inline background.
const RESOURCE_COLORS = ['url(/logout)', 'url("/logout")', "url('/logout')"];

function inlineStyle(container: HTMLElement): string {
  const icon = container.firstElementChild;
  if (!(icon instanceof HTMLElement)) {
    throw new Error('series icon was not rendered');
  }
  return icon.getAttribute('style') ?? '';
}

function expectNoResourceRequest(styleText: string) {
  const normalized = styleText.toLowerCase().replace(/\s+/g, '');
  expect(normalized).not.toContain('/logout');
  expect(normalized).not.toContain('url(');
  expect(normalized).not.toContain('\\75');
}

describe('series icon colors are not copied into a CSS background request', () => {
  it.each(RESOURCE_COLORS)('does not paint %j as the icon background', (color) => {
    const { container } = render(<SeriesIcon color={color} />);
    expectNoResourceRequest(inlineStyle(container));
  });

  it('still paints a hex color', () => {
    const { container } = render(<SeriesIcon color="#ff0000" />);
    const style = inlineStyle(container).replace(/\s+/g, '').toLowerCase();
    expect(style).toMatch(/background:(#ff0000|rgb\(255,0,0\))/);
    expectNoResourceRequest(style);
  });
});
