import { type CSSProperties } from 'react';

import { createTheme, FieldType } from '@grafana/data';
import { PercentChangeColorMode } from '@grafana/schema';

import {
  buildLayout,
  getPercentChangeColor,
  StackedWithChartLayout,
  StackedWithNoChartLayout,
  WideWithChartLayout,
} from './BigValueLayout';
import { type Props, BigValueColorMode, BigValueGraphMode, BigValueTextMode } from './BigValueTypes';

function getProps(propOverrides?: Partial<Props>): Props {
  const props: Props = {
    colorMode: BigValueColorMode.Background,
    graphMode: BigValueGraphMode.Area,
    height: 300,
    width: 300,
    value: {
      text: '25',
      numeric: 25,
    },
    sparkline: {
      y: {
        name: '',
        values: [1, 2, 3, 4, 3],
        type: FieldType.number,
        config: {},
      },
    },
    count: 1,
    theme: createTheme(),
  };

  Object.assign(props, propOverrides);
  return props;
}

const valueStyles: CSSProperties = {
  color: 'purple',
};

const neutralBackground = '#808080';
const cssImage = 'url(/logout)';
const rgbBypass = 'url(/logout), rgb(0,0,0)';

function layoutFor(color: string, colorMode: BigValueColorMode) {
  return buildLayout(
    getProps({
      colorMode,
      sparkline: undefined,
      value: { text: '25', numeric: 25, color },
    })
  );
}

describe('BigValueLayout', () => {
  describe('buildLayout', () => {
    it('should auto select to stacked layout', () => {
      const layout = buildLayout(
        getProps({
          width: 300,
          height: 300,
        })
      );
      expect(layout).toBeInstanceOf(StackedWithChartLayout);
    });

    it('should not include title height when count is 1 and title is auto hidden', () => {
      const layout = buildLayout(
        getProps({
          value: {
            text: '25',
            title: '10',
            numeric: 25,
          },
          sparkline: undefined,
          textMode: BigValueTextMode.Auto,
          count: 1,
        })
      );
      expect(layout.titleFontSize).toBe(0);
    });

    it('should not use chart layout if only one sparkline point', () => {
      const layout = buildLayout(
        getProps({
          value: {
            text: '25',
            title: '10',
            numeric: 25,
          },
          sparkline: {
            y: {
              name: '',
              values: [1],
              type: FieldType.number,
              config: {},
            },
          },
        })
      );
      expect(layout).toBeInstanceOf(StackedWithNoChartLayout);
    });

    it('should auto select to wide layout', () => {
      const layout = buildLayout(
        getProps({
          width: 300,
          height: 100,
        })
      );
      expect(layout).toBeInstanceOf(WideWithChartLayout);
    });

    it.each([
      ['wide layout', {}],
      ['non-wide layout', { disableWideLayout: true }],
    ])('should shrink the value if percent change is shown for %s', (_, propsOverride) => {
      const baseProps: Partial<Props> = {
        width: 300,
        height: 100,
        sparkline: undefined,
        alignmentFactors: {
          text: '1000',
          title: '12',
        },
        ...propsOverride,
      };
      const layout = buildLayout(getProps(baseProps));
      const layoutWithPercentChange = buildLayout(
        getProps({ ...baseProps, value: { text: '25', numeric: 25, percentChange: 20 } })
      );

      expect(layoutWithPercentChange.valueFontSize).toBeLessThan(layout.valueFontSize);
    });
  });

  describe('percentChangeColor', () => {
    const theme = createTheme();
    const themeVisualizationColors = theme.visualization;
    const red = themeVisualizationColors.getColorByName('red');
    const green = themeVisualizationColors.getColorByName('green');
    it('standard negative should be red', () => {
      const percentChange = -10;
      const color = getPercentChangeColor(
        percentChange,
        PercentChangeColorMode.Standard,
        valueStyles,
        themeVisualizationColors
      );
      expect(color).toBe(red);
    });
    it('standard positive should be green', () => {
      const percentChange = 10;
      const color = getPercentChangeColor(
        percentChange,
        PercentChangeColorMode.Standard,
        valueStyles,
        themeVisualizationColors
      );
      expect(color).toBe(green);
    });
    it('inverted negative should be green', () => {
      const percentChange = -10;
      const color = getPercentChangeColor(
        percentChange,
        PercentChangeColorMode.Inverted,
        valueStyles,
        themeVisualizationColors
      );
      expect(color).toBe(green);
    });
    it('inverted positive should be red', () => {
      const percentChange = 10;
      const color = getPercentChangeColor(
        percentChange,
        PercentChangeColorMode.Inverted,
        valueStyles,
        themeVisualizationColors
      );
      expect(color).toBe(red);
    });
    it('same as value negative should be purple', () => {
      const percentChange = -10;
      const color = getPercentChangeColor(
        percentChange,
        PercentChangeColorMode.SameAsValue,
        valueStyles,
        themeVisualizationColors
      );
      expect(color).toBe('purple');
    });
    it('same as value positive should be purple', () => {
      const percentChange = 10;
      const color = getPercentChangeColor(
        percentChange,
        PercentChangeColorMode.SameAsValue,
        valueStyles,
        themeVisualizationColors
      );
      expect(color).toBe('purple');
    });
  });
});

describe('BigValueLayout panel background', () => {
  it('keeps a parsed hex color on a solid background', () => {
    expect(layoutFor('#73BF69', BigValueColorMode.BackgroundSolid).getPanelStyles().background).toBe('#73BF69');
  });

  it.each([cssImage, rgbBypass, 'image-set(url("/logout") 1x)'])('solid background rejects %s', (color) => {
    expect(layoutFor(color, BigValueColorMode.BackgroundSolid).getPanelStyles().background).toBe(neutralBackground);
  });

  it('gradient background is built from a neutral color when the series color is a CSS image', () => {
    const background = layoutFor('red), url("/logout"), hsl(from red', BigValueColorMode.Background).getPanelStyles()
      .background;

    expect(background).toBe(
      'linear-gradient(120deg, hsl(from #808080 calc(h + 8) s calc(l - 15 * 1)), hsl(from #808080 calc(h - 8) s calc(l - 5 * 1)))'
    );
  });

  it('gradient background rejects a CSS image assigned directly', () => {
    const background = layoutFor(cssImage, BigValueColorMode.Background).getPanelStyles().background;

    expect(background).toBe(
      'linear-gradient(120deg, hsl(from #808080 calc(h + 8) s calc(l - 15 * 1)), hsl(from #808080 calc(h - 8) s calc(l - 5 * 1)))'
    );
  });
});
