import { render } from 'test/test-utils';

import { type ColorDimensionConfig } from '@grafana/schema';
import { type DimensionContext } from 'app/features/dimensions/context';
import { getColorDimensionFromData } from 'app/features/dimensions/utils';

import { cloudItem } from './cloud';
import { ellipseItem } from './ellipse';
import { iconItem } from './icon';
import { parallelogramItem } from './parallelogram';
import { triangleItem } from './triangle';

const LOGOUT = 'url("/logout")';

const colorContext: DimensionContext = {
  getColor: (color: ColorDimensionConfig) => getColorDimensionFromData(undefined, color),
  getScale: () => {
    throw new Error('unused');
  },
  getScalar: () => {
    throw new Error('unused');
  },
  getText: () => {
    throw new Error('unused');
  },
  getResource: () => {
    throw new Error('unused');
  },
  getDirection: () => {
    throw new Error('unused');
  },
  getPanelData: () => undefined,
};

function paints(container: HTMLElement): string {
  return Array.from(container.querySelectorAll<HTMLElement>('*'))
    .map((el) => `${el.style.fill} ${el.style.background} ${el.style.backgroundImage}`)
    .join(' ');
}

describe('canvas color paint', () => {
  it.each([
    ['ellipse', ellipseItem],
    ['cloud', cloudItem],
    ['parallelogram', parallelogramItem],
    ['triangle', triangleItem],
  ] as const)('does not paint a css url as the %s fill', (_name, item) => {
    const data = item.prepareData(colorContext, {
      config: {},
      background: { color: { fixed: LOGOUT } },
    });
    const Display = item.display;
    const { container } = render(<Display config={{}} data={data} />);
    expect(paints(container)).not.toMatch(/url\s*\(\s*['"]?\s*\//i);
  });

  it('does not paint a css url as an icon fill', () => {
    const data = iconItem.prepareData(colorContext, {
      config: { fill: { fixed: LOGOUT } },
    });
    const Display = iconItem.display;
    const { container } = render(<Display config={{}} data={data} />);
    expect(paints(container)).not.toMatch(/url\s*\(\s*['"]?\s*\//i);
  });

  it('still paints a hex background color on an ellipse', () => {
    const data = ellipseItem.prepareData(colorContext, {
      config: {},
      background: { color: { fixed: '#204060' } },
    });
    const Display = ellipseItem.display;
    const { container } = render(<Display config={{}} data={data} />);
    expect(paints(container).replace(/\s/g, '')).toMatch(/#204060|rgb\(32,64,96\)/i);
  });
});
