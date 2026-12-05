import { render } from '@testing-library/react';

import { createTheme } from '@grafana/data';

import { SeriesIcon } from './SeriesIcon';

describe('SeriesIcon', () => {
  it('renders gradient correctly', () => {
    const { container } = render(<SeriesIcon gradient={'continuous-GrYlRd'} />);
    const div = container.firstChild! as HTMLDivElement;
    // There is issue in JSDOM which means we cannot actually get the gradient value. I guess if it's empty at least
    // we know it is setting some gradient instead of a single color.
    // https://github.com/jsdom/jsdom/issues/2166
    expect(div.style.getPropertyValue('background')).toBe('');
  });

  it('renders color correctly', () => {
    const { container } = render(<SeriesIcon color={'red'} />);
    const div = container.firstChild! as HTMLDivElement;
    expect(div.style.getPropertyValue('background')).toBe('red');
  });

  it('does not paint a css url returned by the color helper', () => {
    const color = createTheme().visualization.getColorByName('url("/logout")');
    const { container } = render(<SeriesIcon color={color} />);
    const div = container.firstChild! as HTMLDivElement;
    const declared = `${div.style.cssText} ${div.getAttribute('style') ?? ''}`;
    expect(declared).not.toMatch(/url\s*\(/i);
  });

  it('still paints a hex color', () => {
    const { container } = render(<SeriesIcon color={'#204060'} />);
    const div = container.firstChild! as HTMLDivElement;
    expect(div.style.getPropertyValue('background').replace(/\s/g, '')).toMatch(/#204060|rgb\(32,64,96\)/i);
  });
});
