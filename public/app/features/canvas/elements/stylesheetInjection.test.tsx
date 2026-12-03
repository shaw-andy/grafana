import { flush } from '@emotion/css';
import { render } from '@testing-library/react';
import * as React from 'react';

import { type ColorDimensionConfig } from '@grafana/schema';
import { type DimensionContext } from 'app/features/dimensions/context';
import {
  getColorDimensionFromData,
  getDirectionDimensionFromData,
  getResourceDimensionFromData,
  getScalarDimensionFromData,
  getScaleDimensionFromData,
  getTextDimensionFromData,
} from 'app/features/dimensions/utils';

import { type CanvasElementItem, type CanvasElementOptions } from '../element';
import { Align, VAlign } from '../types';

import { buttonItem } from './button';
import { cloudItem } from './cloud';
import { ellipseItem } from './ellipse';
import { metricValueItem } from './metricValue';
import { parallelogramItem } from './parallelogram';
import { rectangleItem } from './rectangle';
import { serverItem } from './server/server';
import { textItem } from './text';
import { triangleItem } from './triangle';

const PROBE = '/logout';

// Payloads a dashboard editor can store in a color, text size, or border width.
// Each one is a single saved value that, once copied into a stylesheet rule, adds a
// background request for PROBE.
const breakouts = [
  ['semicolon', `red;background:url(${PROBE})`],
  ['brace', `red}body{background:url(${PROBE})}`],
  ['url', `url(${PROBE})`],
] as const;

// font-size is interpolated as `${size}px`, so the url() has to be closed before that suffix.
const sizeBreakouts = [
  ['semicolon', `16;background:url(${PROBE});font-size:16`],
  ['brace', `16}body{background:url(${PROBE})}`],
  ['url', `url(${PROBE})`],
] as const;

const dimensionContext: DimensionContext = {
  getColor: (color: ColorDimensionConfig) => getColorDimensionFromData(undefined, color),
  getScale: (scale) => getScaleDimensionFromData(undefined, scale),
  getScalar: (scalar) => getScalarDimensionFromData(undefined, scalar),
  getText: (text) => getTextDimensionFromData(undefined, text),
  getResource: (resource) => getResourceDimensionFromData(undefined, resource),
  getDirection: (direction) => getDirectionDimensionFromData(undefined, direction),
  getPanelData: () => undefined,
};

function stylesheetText(): string {
  const fromTags = Array.from(document.querySelectorAll('style'))
    .map((style) => style.textContent ?? '')
    .join('\n');
  const fromRules: string[] = [];
  for (const sheet of Array.from(document.styleSheets)) {
    try {
      for (const rule of Array.from(sheet.cssRules)) {
        fromRules.push(rule.cssText);
      }
    } catch {
      // Ignore sheets the browser will not expose.
    }
  }
  return `${fromTags}\n${fromRules.join('\n')}`;
}

function renderSavedElement(item: CanvasElementItem, options: CanvasElementOptions) {
  const prepareData = item.prepareData;
  if (!prepareData) {
    throw new Error(`${item.id} has no prepareData`);
  }
  const data = prepareData(dimensionContext, options);
  const Display = item.display;
  render(<Display config={options.config} data={data} />);
}

const textShapes = [
  ['ellipse', ellipseItem],
  ['cloud', cloudItem],
  ['parallelogram', parallelogramItem],
  ['triangle', triangleItem],
  ['rectangle', rectangleItem],
  ['text', textItem],
  ['metric-value', metricValueItem],
  ['button', buttonItem],
] as const;

const borderedShapes = [
  ['ellipse', ellipseItem],
  ['cloud', cloudItem],
  ['parallelogram', parallelogramItem],
  ['triangle', triangleItem],
] as const;

describe('canvas stylesheet values', () => {
  beforeEach(() => {
    flush();
  });

  describe.each(textShapes)('%s', (id, item) => {
    it.each(breakouts)('does not copy a %s text color into a stylesheet url', (_kind, payload) => {
      renderSavedElement(item, {
        name: id,
        type: id,
        config: {
          align: Align.Center,
          valign: VAlign.Middle,
          color: { fixed: payload },
        },
      });

      expect(stylesheetText()).not.toContain(PROBE);
    });

    it.each(sizeBreakouts)('does not copy a %s text size into a stylesheet url', (_kind, payload) => {
      renderSavedElement(item, {
        name: id,
        type: id,
        config: {
          align: Align.Center,
          valign: VAlign.Middle,
          // Saved panel JSON is not checked to be a number before it is interpolated into font-size.
          size: payload as unknown as number,
        },
      });

      expect(stylesheetText()).not.toContain(PROBE);
    });

    it('still writes a single color token and a numeric text size', () => {
      renderSavedElement(item, {
        name: id,
        type: id,
        config: {
          align: Align.Center,
          valign: VAlign.Middle,
          color: { fixed: '#0a1b2c' },
          size: 18,
        },
      });

      const css = stylesheetText();
      expect(css).toContain('#0a1b2c');
      expect(css).toContain('18px');
    });
  });

  describe.each(borderedShapes)('%s border', (id, item) => {
    it.each(breakouts)('does not copy a %s border color into a stylesheet url', (_kind, payload) => {
      renderSavedElement(item, {
        name: id,
        type: id,
        config: { align: Align.Center, valign: VAlign.Middle },
        border: { color: { fixed: payload } },
      });

      expect(stylesheetText()).not.toContain(PROBE);
    });

    it.each(breakouts)('does not copy a %s border width into a stylesheet url', (_kind, payload) => {
      renderSavedElement(item, {
        name: id,
        type: id,
        config: { align: Align.Center, valign: VAlign.Middle },
        border: { width: payload as unknown as number },
      });

      expect(stylesheetText()).not.toContain(PROBE);
    });

    it('still writes a single border color and a numeric border width', () => {
      renderSavedElement(item, {
        name: id,
        type: id,
        config: { align: Align.Center, valign: VAlign.Middle },
        border: { color: { fixed: '#0a1b2c' }, width: 3 },
      });

      const css = stylesheetText();
      expect(css).toContain('#0a1b2c');
      expect(css).toMatch(/stroke-width:\s*3/);
    });
  });

  describe('server', () => {
    it.each(breakouts)('does not copy a %s status color into a stylesheet url', (_kind, payload) => {
      renderSavedElement(serverItem, {
        name: 'server',
        type: 'server',
        config: {
          type: 'Single',
          statusColor: { fixed: payload },
        },
      });

      expect(stylesheetText()).not.toContain(PROBE);
    });

    it.each(breakouts)('does not copy a %s bulb color into a stylesheet url', (_kind, payload) => {
      renderSavedElement(serverItem, {
        name: 'server',
        type: 'server',
        config: {
          type: 'Single',
          bulbColor: { fixed: payload },
        },
      });

      expect(stylesheetText()).not.toContain(PROBE);
    });

    it('still writes a single status color and bulb color', () => {
      renderSavedElement(serverItem, {
        name: 'server',
        type: 'server',
        config: {
          type: 'Single',
          statusColor: { fixed: '#0a1b2c' },
          bulbColor: { fixed: '#ddee11' },
        },
      });

      const css = stylesheetText();
      expect(css).toContain('#0a1b2c');
      expect(css).toContain('#ddee11');
    });
  });
});
