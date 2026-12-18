import { render, waitFor } from '@testing-library/react';

import { ResourceDimensionMode, type ResourceDimensionConfig } from '@grafana/schema';
import { type CanvasElementOptions } from 'app/features/canvas/element';
import { type DimensionContext } from 'app/features/dimensions/context';
import { getColorDimensionFromData, getResourceDimensionFromData } from 'app/features/dimensions/utils';

import { iconItem, type IconConfig, type IconData } from './icon';

const iconPath = 'img/icons/unicons/question-circle.svg';

const savedResource: ResourceDimensionConfig = {
  mode: ResourceDimensionMode.Fixed,
  fixed: iconPath,
};

// Same dimension wiring the canvas scene uses when it prepares element data.
const dimensionContext: DimensionContext = {
  getColor: (color) => getColorDimensionFromData(undefined, color),
  getScale: (scale) => {
    throw new Error(`unused scale ${scale.field ?? ''}`);
  },
  getScalar: (scalar) => {
    throw new Error(`unused scalar ${scalar.field ?? ''}`);
  },
  getText: (text) => {
    throw new Error(`unused text ${text.field ?? ''}`);
  },
  getResource: (resource) => getResourceDimensionFromData(undefined, resource),
  getDirection: (direction) => {
    throw new Error(`unused direction ${direction.field ?? ''}`);
  },
  getPanelData: () => undefined,
};

const resourcePaints = [
  { label: 'url(/logout)', paint: 'url(/logout)' },
  { label: 'quoted url(/logout)', paint: 'url("/logout")' },
  { label: 'single-quoted url(/logout)', paint: "url('/logout')" },
  { label: 'uppercase URL(/logout)', paint: 'URL(/logout)' },
  { label: 'url( /logout )', paint: 'url( /logout )' },
  { label: 'url(/logout) with a color fallback', paint: 'url(/logout) #112233' },
];

function prepareIcon(config: IconConfig): IconData {
  const options: CanvasElementOptions<IconConfig> = {
    name: 'status',
    type: iconItem.id,
    config: {
      path: savedResource,
      ...config,
    },
  };
  const data = iconItem.prepareData?.(dimensionContext, options);
  if (!data) {
    throw new Error('icon prepareData returned no data');
  }
  return data;
}

function renderIcon(config: IconConfig) {
  const data = prepareIcon(config);
  return render(<iconItem.display config={config} data={data} />);
}

function paintDeclarations(container: HTMLElement): string[] {
  const values: string[] = [];
  container.querySelectorAll('*').forEach((element) => {
    const styleAttr = element.getAttribute('style');
    if (styleAttr) {
      values.push(styleAttr);
    }
    if (element instanceof SVGElement || element instanceof HTMLElement) {
      if (element.style.fill) {
        values.push(element.style.fill);
      }
      if (element.style.stroke) {
        values.push(element.style.stroke);
      }
      if (element.style.cssText) {
        values.push(element.style.cssText);
      }
    }
    for (const name of ['fill', 'stroke']) {
      const attr = element.getAttribute(name);
      if (attr) {
        values.push(attr);
      }
    }
  });
  return values;
}

function expectNoResourcePaint(container: HTMLElement) {
  for (const paint of paintDeclarations(container)) {
    expect(paint).not.toMatch(/url\s*\(/i);
    expect(paint).not.toContain('/logout');
  }
}

async function renderedIcon(container: HTMLElement): Promise<SVGSVGElement> {
  await waitFor(() => {
    expect(container.querySelector('svg')?.getAttribute('style')).toBeTruthy();
  });
  const svg = container.querySelector('svg');
  if (!(svg instanceof SVGSVGElement)) {
    throw new Error('icon svg was not rendered');
  }
  return svg;
}

function hexChannel(value: string): string | undefined {
  const normalized = value.trim().toLowerCase().replace(/\s+/g, '');
  const longHex = normalized.match(/^#([0-9a-f]{6})$/);
  if (longHex) {
    return longHex[1];
  }
  const shortHex = normalized.match(/^#([0-9a-f]{3})$/);
  if (shortHex) {
    return shortHex[1]
      .split('')
      .map((channel) => channel + channel)
      .join('');
  }
  const rgb = normalized.match(/^rgba?\((\d+),(\d+),(\d+)/);
  if (rgb) {
    return rgb
      .slice(1)
      .map((channel) => Number(channel).toString(16).padStart(2, '0'))
      .join('');
  }
  return undefined;
}

describe('canvas icon colors', () => {
  it('paints a saved hex fill on the icon svg', async () => {
    const { container } = renderIcon({ fill: { fixed: '#112233' } });
    const svg = await renderedIcon(container);

    expect(svg.id).toContain(iconPath);
    expect(hexChannel(svg.style.fill)).toBe('112233');
    expectNoResourcePaint(container);
  });

  it('paints a saved rgb fill on the icon svg', async () => {
    const { container } = renderIcon({ fill: { fixed: 'rgb(1, 2, 3)' } });
    const svg = await renderedIcon(container);

    expect(hexChannel(svg.style.fill)).toBe('010203');
    expectNoResourcePaint(container);
  });

  it('paints a saved named fill on the icon svg', async () => {
    const { container } = renderIcon({ fill: { fixed: 'red' } });
    const svg = await renderedIcon(container);

    // Palette red from createVisualizationColors, not the CSS keyword red.
    expect(hexChannel(svg.style.fill)).toBe('f2495c');
    expectNoResourcePaint(container);
  });

  it('paints a saved hsl fill on the icon svg', async () => {
    const { container } = renderIcon({ fill: { fixed: 'hsl(120, 100%, 50%)' } });
    const svg = await renderedIcon(container);

    // hsl(120, 100%, 50%) is pure green. A resolver may keep hsl or emit an equivalent color.
    const fill = svg.style.fill.toLowerCase().replace(/\s+/g, '');
    const equivalent = fill.includes('hsl(120,100%,50%)') || hexChannel(fill) === '00ff00';
    expect(equivalent).toBe(true);
    expectNoResourcePaint(container);
  });

  it.each(resourcePaints)(
    'does not let a saved fill of $label reach the icon svg as a paint the browser will load',
    async ({ paint }) => {
      const { container } = renderIcon({ fill: { fixed: paint } });
      const svg = await renderedIcon(container);

      expect(svg.id).toContain(iconPath);
      expectNoResourcePaint(container);
    }
  );

  it('paints a saved stroke color when the saved stroke width is positive', async () => {
    const { container } = renderIcon({
      fill: { fixed: '#112233' },
      stroke: { width: 4, color: { fixed: '#00ff00' } },
    });
    const svg = await renderedIcon(container);

    expect(hexChannel(svg.style.fill)).toBe('112233');
    expect(hexChannel(svg.style.stroke)).toBe('00ff00');
    expect(svg.style.strokeWidth).toBe('4');
    expectNoResourcePaint(container);
  });

  it.each(resourcePaints)(
    'does not let a saved stroke of $label reach the icon svg when the stroke width is positive',
    async ({ paint }) => {
      const { container } = renderIcon({
        fill: { fixed: '#112233' },
        stroke: { width: 4, color: { fixed: paint } },
      });
      const svg = await renderedIcon(container);

      expect(hexChannel(svg.style.fill)).toBe('112233');
      expectNoResourcePaint(container);
      expect(svg.style.strokeWidth === '' || Number(svg.style.strokeWidth) > 0).toBe(true);
    }
  );

  it('does not apply a stroke url saved with a non-positive stroke width', async () => {
    const { container } = renderIcon({
      fill: { fixed: '#112233' },
      stroke: { width: 0, color: { fixed: 'url(/logout)' } },
    });
    const svg = await renderedIcon(container);

    expect(hexChannel(svg.style.fill)).toBe('112233');
    expect(svg.style.stroke).toBe('');
    expectNoResourcePaint(container);
  });
});
