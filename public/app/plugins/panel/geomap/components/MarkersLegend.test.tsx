import { render, waitFor } from 'test/test-utils';

import { FieldType, ThresholdsMode, toDataFrame } from '@grafana/data';

import { defaultStyleConfig, type StyleConfigState } from '../style/types';
import { getStyleConfigState } from '../style/utils';

import { MarkersLegend } from './MarkersLegend';

// Same-origin CSS url() values. A browser loads these as paint requests and sends the session cookie.
const LOGOUT_COLORS = ['url("/logout")', 'url(/logout)', 'URL("/logout")', 'url( "/logout" )'];

async function fixedStyle(color: string): Promise<StyleConfigState> {
  return getStyleConfigState({
    ...defaultStyleConfig,
    color: { fixed: color },
  });
}

function declared(el: Element): string {
  const style = (el as HTMLElement).style;
  // jsdom drops some url() values from the CSSOM. The style React put on the node is still the paint request.
  const propsKey = Object.keys(el).find((key) => key.startsWith('__reactProps'));
  const props = propsKey ? JSON.stringify((el as unknown as Record<string, { style?: unknown }>)[propsKey]?.style) : '';
  return `${style.cssText} ${el.getAttribute('style') ?? ''} ${props}`;
}

function recordStyleAssignments() {
  const assigned: string[] = [];
  const original = CSSStyleDeclaration.prototype.setProperty;
  const spy = jest.spyOn(CSSStyleDeclaration.prototype, 'setProperty').mockImplementation(function (
    this: CSSStyleDeclaration,
    property: string,
    value: string | null,
    priority?: string
  ) {
    assigned.push(`${property}:${value ?? ''}`);
    return original.call(this, property, value, priority);
  });
  return {
    assigned,
    stop() {
      spy.mockRestore();
    },
  };
}

describe('MarkersLegend', () => {
  describe('fixed marker color', () => {
    it.each(LOGOUT_COLORS)('does not paint %s as the symbol fill', async (color) => {
      const styles = recordStyleAssignments();
      const styleConfig = await fixedStyle(color);
      const { container } = render(<MarkersLegend layerName="Markers" styleConfig={styleConfig} />);

      await waitFor(() => {
        expect(container.querySelector('svg')).not.toBeNull();
      });
      const painted = `${declared(container.querySelector('svg')!)} ${styles.assigned.join(' ')}`;
      styles.stop();
      expect(painted).not.toMatch(/url\s*\(/i);
    });

    it('still paints a hex color, an rgb function, an rgba function, and a theme color', async () => {
      const hex = await fixedStyle('#204060');
      const rgb = await fixedStyle('rgb(32, 64, 96)');
      const rgba = await fixedStyle('rgba(32, 64, 96, 0.4)');
      const named = await fixedStyle('dark-green');

      const { container, rerender } = render(<MarkersLegend layerName="Markers" styleConfig={hex} />);
      await waitFor(() => expect(container.querySelector('svg')).not.toBeNull());
      expect(declared(container.querySelector('svg')!).replace(/\s/g, '')).toMatch(/#204060|rgb\(32,64,96\)/i);

      rerender(<MarkersLegend layerName="Markers" styleConfig={rgb} />);
      expect(declared(container.querySelector('svg')!).replace(/\s/g, '')).toMatch(/rgb\(32,64,96\)/i);

      rerender(<MarkersLegend layerName="Markers" styleConfig={rgba} />);
      expect(declared(container.querySelector('svg')!).replace(/\s/g, '')).toMatch(/rgba\(32,64,96,0\.4\)/i);

      rerender(<MarkersLegend layerName="Markers" styleConfig={named} />);
      // Dark theme shade for dark-green.
      expect(declared(container.querySelector('svg')!).toLowerCase()).toContain('#37872d');
    });
  });

  describe('threshold swatches', () => {
    async function renderThresholds(stepColor: string) {
      const styleConfig = await getStyleConfigState({
        ...defaultStyleConfig,
        color: { field: 'metric', fixed: 'dark-green' },
      });
      const frame = toDataFrame({
        fields: [
          {
            name: 'metric',
            type: FieldType.number,
            values: [1],
            config: {
              thresholds: {
                mode: ThresholdsMode.Absolute,
                steps: [
                  { color: stepColor, value: -Infinity },
                  { color: '#112233', value: 1 },
                ],
              },
            },
          },
        ],
      });
      styleConfig.dims = {
        color: {
          field: frame.fields[0],
          get: () => stepColor,
          value: () => stepColor,
        },
      };
      return render(<MarkersLegend layerName="Markers" styleConfig={styleConfig} />);
    }

    it.each(LOGOUT_COLORS)('does not paint %s as a swatch background', async (color) => {
      const styles = recordStyleAssignments();
      const { container } = await renderThresholds(color);
      const swatches = container.querySelectorAll('i');
      expect(swatches.length).toBeGreaterThan(0);
      const painted = `${Array.from(swatches).map(declared).join(' ')} ${styles.assigned.join(' ')}`;
      styles.stop();
      expect(painted).not.toMatch(/url\s*\(/i);
      const paints = Array.from(swatches).map((swatch) => declared(swatch).replace(/\s/g, '').toLowerCase());
      expect(paints.some((paint) => paint.includes('#112233') || paint.includes('rgb(17,34,51)'))).toBe(true);
    });
  });
});
