import { render } from '@testing-library/react';

import {
  applyFieldOverrides,
  createTheme,
  FieldColorModeId,
  FieldConfigOptionsRegistry,
  type FieldConfig,
  FieldType,
  MappingType,
  ThresholdsMode,
  toDataFrame,
} from '@grafana/data';
import { TableCellBackgroundDisplayMode } from '@grafana/schema';
import { mockClientSize } from '@grafana/test-utils';

import { BigValue } from '../../BigValue/BigValue';
import { buildLayout } from '../../BigValue/BigValueLayout';
import { BigValueColorMode, BigValueGraphMode } from '../../BigValue/BigValueTypes';
import { getCellColors } from '../cellUtils';
import { TableCellDisplayMode } from '../types';

import { TableNG } from './TableNG';
import { getApplyToRowBgFn, getCellColorInlineStylesFactory, parseStyleJson } from './utils';

const theme = createTheme();
const getCellColorInlineStyles = getCellColorInlineStylesFactory(theme);

// Strings a signed-in viewer's browser loads as a background image, with the session cookie.
const SOLID_LOGOUT = '#ff0000 url(/logout)';
const SOLID_ORG = '#00ff00 url("/profile/switch-org/2")';
const GRADIENT_LOGOUT = '#ff0000),url(/logout)';
const GRADIENT_ORG = '#00ff00),URL(/profile/switch-org/2)';

type ColorSource = 'threshold' | 'mapping' | 'fixed' | 'enum';

function displayedColor(source: ColorSource, color: string): string | undefined {
  const config: FieldConfig = {};
  let type = FieldType.number;
  let value: unknown = 1;

  if (source === 'threshold') {
    config.color = { mode: FieldColorModeId.Thresholds };
    config.thresholds = {
      mode: ThresholdsMode.Absolute,
      steps: [{ value: -Infinity, color }],
    };
  } else if (source === 'mapping') {
    config.mappings = [
      {
        type: MappingType.ValueToText,
        options: { '1': { text: 'mapped', color } },
      },
    ];
  } else if (source === 'fixed') {
    config.color = { mode: FieldColorModeId.Fixed, fixedColor: color };
  } else {
    type = FieldType.enum;
    value = 0;
    config.type = { enum: { text: ['bad'], color: [color] } };
  }

  const frame = toDataFrame({
    fields: [{ name: 'Value', type, values: [value], config }],
  });
  const [overridden] = applyFieldOverrides({
    data: [frame],
    fieldConfig: { defaults: {}, overrides: [] },
    replaceVariables: (input) => input,
    theme,
    timeZone: 'utc',
    fieldConfigRegistry: new FieldConfigOptionsRegistry(),
  });

  return overridden.fields[0].display!(value).color;
}

function assertNotRequestable(value: unknown) {
  const text = value == null ? '' : String(value);
  expect(text.toLowerCase()).not.toContain('url(');
  expect(text).not.toContain('/logout');
  expect(text).not.toContain('/profile/switch-org/');
}

function cellBackground(source: ColorSource, color: string, mode?: TableCellBackgroundDisplayMode) {
  const displayColor = displayedColor(source, color);
  return getCellColorInlineStyles(
    {
      type: TableCellDisplayMode.ColorBackground,
      ...(mode ? { mode } : {}),
    },
    { text: '1', numeric: 1, color: displayColor },
    false
  ).background;
}

describe('table cell background colors', () => {
  describe('TableNG', () => {
    it.each([
      ['threshold', SOLID_LOGOUT, TableCellBackgroundDisplayMode.Basic],
      ['threshold', SOLID_ORG, TableCellBackgroundDisplayMode.Basic],
      ['mapping', SOLID_LOGOUT, TableCellBackgroundDisplayMode.Basic],
      ['fixed', SOLID_ORG, TableCellBackgroundDisplayMode.Basic],
      ['enum', SOLID_LOGOUT, TableCellBackgroundDisplayMode.Basic],
    ] as const)('drops a %s solid color that is a same-origin image (%s)', (source, color, mode) => {
      assertNotRequestable(cellBackground(source, color, mode));
    });

    it.each([
      ['threshold', GRADIENT_LOGOUT, TableCellBackgroundDisplayMode.Gradient],
      ['threshold', GRADIENT_ORG, TableCellBackgroundDisplayMode.Gradient],
      ['mapping', GRADIENT_LOGOUT, TableCellBackgroundDisplayMode.Gradient],
      ['fixed', GRADIENT_ORG, TableCellBackgroundDisplayMode.Gradient],
      ['enum', GRADIENT_LOGOUT, TableCellBackgroundDisplayMode.Gradient],
    ] as const)('drops a %s color closed out of the default gradient (%s)', (source, color, mode) => {
      assertNotRequestable(cellBackground(source, color, mode));
    });

    it('drops a gradient breakout when the cell mode is left at its default', () => {
      assertNotRequestable(cellBackground('threshold', GRADIENT_LOGOUT));
    });

    it('drops a bare url() color that is not a hex, rgb, or theme name', () => {
      assertNotRequestable(cellBackground('threshold', 'url(/logout)', TableCellBackgroundDisplayMode.Basic));
      assertNotRequestable(cellBackground('threshold', 'url(/logout)', TableCellBackgroundDisplayMode.Gradient));
    });

    it('still paints a hex threshold in solid and gradient modes', () => {
      expect(cellBackground('threshold', '#ff0000', TableCellBackgroundDisplayMode.Basic)).toBe('#ff0000');
      expect(cellBackground('threshold', '#ff0000', TableCellBackgroundDisplayMode.Gradient)).toBe(
        'linear-gradient(120deg, rgb(204, 17, 0), #ff0000)'
      );
    });

    it('still paints a named theme threshold color', () => {
      expect(cellBackground('threshold', 'red', TableCellBackgroundDisplayMode.Basic)).toBe('#F2495C');
    });

    it('does not copy a requestable color onto the row background', () => {
      const color = displayedColor('threshold', SOLID_LOGOUT);
      const field = {
        name: 'Value',
        type: FieldType.number,
        values: [1],
        config: {
          custom: {
            cellOptions: {
              type: TableCellDisplayMode.ColorBackground,
              mode: TableCellBackgroundDisplayMode.Basic,
              applyToRow: true,
            },
          },
        },
        display: () => ({ text: '1', numeric: 1, color }),
      };
      const rowBg = getApplyToRowBgFn([field], getCellColorInlineStyles);
      assertNotRequestable(rowBg?.(0).background);
    });
  });

  describe('legacy table', () => {
    it.each([
      [TableCellBackgroundDisplayMode.Basic, SOLID_LOGOUT],
      [TableCellBackgroundDisplayMode.Basic, SOLID_ORG],
      [TableCellBackgroundDisplayMode.Gradient, GRADIENT_LOGOUT],
      [TableCellBackgroundDisplayMode.Gradient, GRADIENT_ORG],
    ] as const)('drops a requestable color from %s cell colors (%s)', (mode, color) => {
      const displayColor = displayedColor('threshold', color);
      const colors = getCellColors(
        theme,
        { type: TableCellDisplayMode.ColorBackground, mode },
        { text: '1', numeric: 1, color: displayColor }
      );
      assertNotRequestable(colors.bgColor);
      assertNotRequestable(colors.bgHoverColor);
    });
  });

  describe('style field', () => {
    it.each([
      '{"background":"#ff0000 url(/logout)"}',
      '{"background":"linear-gradient(120deg, rgb(0, 0, 0), #ff0000),url(/profile/switch-org/2)"}',
    ])('does not return a requestable background from %s', (raw) => {
      assertNotRequestable(parseStyleJson(raw)?.background);
    });

    it('still returns a plain color from a style field', () => {
      expect(parseStyleJson('{"background":"#ff0000"}')?.background).toBe('#ff0000');
    });
  });
});

describe('rendered cell background', () => {
  beforeAll(() => {
    mockClientSize({ width: 800, height: 600 });
  });

  function renderColoredTable(color: string, mode: TableCellBackgroundDisplayMode) {
    const config: FieldConfig = {
      color: { mode: FieldColorModeId.Thresholds },
      thresholds: {
        mode: ThresholdsMode.Absolute,
        steps: [{ value: -Infinity, color }],
      },
      custom: {
        width: 150,
        cellOptions: { type: TableCellDisplayMode.ColorBackground, mode },
      },
    };
    const frame = toDataFrame({
      name: 'TestData',
      fields: [{ name: 'Value', type: FieldType.number, values: [1], config }],
    });
    const [data] = applyFieldOverrides({
      data: [frame],
      fieldConfig: { defaults: {}, overrides: [] },
      replaceVariables: (input) => input,
      theme,
      timeZone: 'utc',
      fieldConfigRegistry: new FieldConfigOptionsRegistry(),
    });
    return render(<TableNG data={data} width={800} height={600} />);
  }

  it('does not put a requestable solid background on the rendered cell', () => {
    const { container } = renderColoredTable(SOLID_LOGOUT, TableCellBackgroundDisplayMode.Basic);
    const cell = container.querySelector('[role="gridcell"]');
    expect(cell).not.toBeNull();
    assertNotRequestable(cell?.getAttribute('style'));
  });

  it('does not paint a style-field background image on the cell', () => {
    const frame = toDataFrame({
      name: 'TestData',
      fields: [
        {
          name: 'Value',
          type: FieldType.number,
          values: [1],
          config: {
            custom: {
              width: 150,
              cellOptions: { type: TableCellDisplayMode.Auto },
              styleField: 'Style',
            },
          },
        },
        {
          name: 'Style',
          type: FieldType.string,
          values: ['{"background":"#ff0000 url(/logout)"}'],
          config: { custom: { width: 150, hidden: true } },
        },
      ],
    });
    const [data] = applyFieldOverrides({
      data: [frame],
      fieldConfig: { defaults: {}, overrides: [] },
      replaceVariables: (input) => input,
      theme,
      timeZone: 'utc',
      fieldConfigRegistry: new FieldConfigOptionsRegistry(),
    });
    const { container } = render(<TableNG data={data} width={800} height={600} />);
    const cell = container.querySelector('[role="gridcell"]');
    expect(cell).not.toBeNull();
    assertNotRequestable(cell?.getAttribute('style'));
  });
});

describe('stat panel background', () => {
  it.each([SOLID_LOGOUT, SOLID_ORG])('does not paint a requestable solid stat background (%s)', (color) => {
    const displayColor = displayedColor('threshold', color);
    const { container } = render(
      <BigValue
        colorMode={BigValueColorMode.BackgroundSolid}
        graphMode={BigValueGraphMode.None}
        height={300}
        width={300}
        theme={theme}
        value={{ text: '1', numeric: 1, color: displayColor }}
      />
    );
    assertNotRequestable(container.firstElementChild?.getAttribute('style'));
  });

  it('does not place a gradient breakout in the stat panel background', () => {
    const displayColor = displayedColor('threshold', GRADIENT_LOGOUT);
    const background = buildLayout({
      colorMode: BigValueColorMode.Background,
      graphMode: BigValueGraphMode.None,
      height: 300,
      width: 300,
      theme,
      value: { text: '1', numeric: 1, color: displayColor },
    }).getPanelStyles().background;
    assertNotRequestable(background);
  });

  it('still paints a hex stat background', () => {
    const { container } = render(
      <BigValue
        colorMode={BigValueColorMode.BackgroundSolid}
        graphMode={BigValueGraphMode.None}
        height={300}
        width={300}
        theme={theme}
        value={{ text: '1', numeric: 1, color: '#ff0000' }}
      />
    );
    expect(container.firstElementChild?.getAttribute('style')).toContain('background: rgb(255, 0, 0)');
  });
});
