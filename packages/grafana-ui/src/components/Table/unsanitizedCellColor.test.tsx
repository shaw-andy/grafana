import { render } from '@testing-library/react';
import { type ReactNode } from 'react';

import {
  applyFieldOverrides,
  createDataFrame,
  createTheme,
  FieldColorModeId,
  FieldConfigOptionsRegistry,
  type FieldConfigPropertyItem,
  FieldType,
  identityOverrideProcessor,
  ThresholdsMode,
} from '@grafana/data';
import { TableCellBackgroundDisplayMode, TableCellDisplayMode, TableCellHeight } from '@grafana/schema';

import { buildLayout } from '../BigValue/BigValueLayout';
import { BigValueColorMode, BigValueGraphMode } from '../BigValue/BigValueTypes';

import { getCellColors } from './cellUtils';
import { getCellColorInlineStylesFactory } from './TableNG/utils';
import { useTableStyles } from './TableRT/styles';
import { type TableCellOptions } from './types';

/**
 * Colors an editor can store on a dashboard. The hash-prefixed forms pass through
 * getColorByName and asHexString unchanged. dateTimeFromNow skips asHexString, so the
 * raw url() form reaches the cell as well.
 */
const BASIC_SHORTHAND = '#fff url("/logout")';
const RAW_URL = 'url("/logout")';
const GRADIENT_BREAKOUT = '#f00), url("/profile/switch-org/2"';

const theme = createTheme();

function standardProperty(id: string, path = id): FieldConfigPropertyItem {
  return {
    id,
    path,
    name: id,
    process: identityOverrideProcessor,
    shouldApply: () => true,
    editor: () => null,
    override: () => null,
  };
}

function tableRegistry(): FieldConfigOptionsRegistry {
  const cellOptions: FieldConfigPropertyItem = {
    id: 'custom.cellOptions',
    path: 'cellOptions',
    name: 'Cell type',
    isCustom: true,
    process: identityOverrideProcessor,
    shouldApply: () => true,
    editor: () => null,
    override: () => null,
  };
  return new FieldConfigOptionsRegistry(() => [
    cellOptions,
    standardProperty('unit'),
    standardProperty('min'),
    standardProperty('max'),
    standardProperty('color'),
    standardProperty('thresholds'),
  ]);
}

function displayColorFromSavedConfig(color: string, cellOptions?: TableCellOptions, unit?: string) {
  const frames = applyFieldOverrides({
    data: [
      createDataFrame({
        fields: [{ name: 'Value', type: FieldType.number, values: [10], config: {} }],
      }),
    ],
    fieldConfig: {
      defaults: {
        unit,
        min: 0,
        max: 100,
        color: { mode: FieldColorModeId.Thresholds },
        thresholds: {
          mode: ThresholdsMode.Absolute,
          steps: [{ value: -Infinity, color }],
        },
        custom: cellOptions ? { cellOptions } : {},
      },
      overrides: [],
    },
    fieldConfigRegistry: tableRegistry(),
    replaceVariables: (value) => value,
    theme,
    timeZone: 'utc',
  });

  const field = frames[0].fields[0];
  return {
    field,
    displayValue: field.display!(10),
    cellOptions: (field.config.custom?.cellOptions ?? { type: TableCellDisplayMode.Auto }) as TableCellOptions,
  };
}

function stylesheetText(): string {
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

function LegacyCell({ cellOptions, color }: { cellOptions: TableCellOptions; color: string }) {
  const tableStyles = useTableStyles(theme, TableCellHeight.Sm);
  const colors = getCellColors(theme, cellOptions, { text: '10', numeric: 10, color });
  const className = tableStyles.buildCellContainerStyle(
    colors.textColor,
    colors.bgColor,
    colors.bgHoverColor,
    true,
    true
  );
  return <div className={className} />;
}

function renderLegacy(cellOptions: TableCellOptions, color: string) {
  const view = render(<LegacyCell cellOptions={cellOptions} color={color} />);
  const className = view.container.firstElementChild?.className ?? '';
  const token = className.split(/\s+/).find((name) => name.startsWith('css-')) ?? className;
  return stylesheetText()
    .split('\n')
    .filter((rule) => rule.includes(token))
    .join('\n');
}

function backgroundsOf(node: ReactNode): string {
  const { container } = render(<>{node}</>);
  return Array.from(container.querySelectorAll<HTMLElement>('*'))
    .map((element) => element.getAttribute('style') ?? '')
    .join('\n');
}

describe('saved threshold colors must not become CSS image requests', () => {
  const basicCell: TableCellOptions = {
    type: TableCellDisplayMode.ColorBackground,
    mode: TableCellBackgroundDisplayMode.Basic,
  };
  const gradientCell: TableCellOptions = {
    type: TableCellDisplayMode.ColorBackground,
    mode: TableCellBackgroundDisplayMode.Gradient,
  };

  it('does not put a hash-prefixed background shorthand into the legacy table stylesheet', () => {
    const saved = displayColorFromSavedConfig(BASIC_SHORTHAND, basicCell);
    const cssText = renderLegacy(saved.cellOptions, saved.displayValue.color!);
    expect(cssText).not.toMatch(/url\s*\(/i);
  });

  it('does not put a raw url() color into the legacy table stylesheet when the unit skips hex normalization', () => {
    const saved = displayColorFromSavedConfig(RAW_URL, basicCell, 'dateTimeFromNow');
    const cssText = renderLegacy(saved.cellOptions, saved.displayValue.color!);
    expect(cssText).not.toMatch(/url\s*\(/i);
  });

  it('does not put a gradient breakout into the legacy table stylesheet', () => {
    const saved = displayColorFromSavedConfig(GRADIENT_BREAKOUT, gradientCell);
    const cssText = renderLegacy(saved.cellOptions, saved.displayValue.color!);
    expect(cssText).not.toMatch(/url\s*\(/i);
  });

  it('does not put a saved color into the new table cell background', () => {
    const shorthand = displayColorFromSavedConfig(BASIC_SHORTHAND, basicCell);
    const breakout = displayColorFromSavedConfig(GRADIENT_BREAKOUT, gradientCell);
    const raw = displayColorFromSavedConfig(RAW_URL, basicCell, 'dateTimeFromNow');
    const stylesFor = getCellColorInlineStylesFactory(theme);

    const emitted = [shorthand, breakout, raw]
      .map(({ cellOptions, displayValue }) => stylesFor(cellOptions, displayValue, false))
      .map((style) => `${style.background ?? ''} ${style.color ?? ''}`)
      .join('\n');

    expect(emitted).not.toMatch(/url\s*\(/i);
  });

  it('does not paint a saved threshold color onto a stat panel background', () => {
    const solid = displayColorFromSavedConfig(BASIC_SHORTHAND);
    const gradient = displayColorFromSavedConfig(GRADIENT_BREAKOUT);
    const panels = [BigValueColorMode.BackgroundSolid, BigValueColorMode.Background].flatMap((colorMode) =>
      [solid, gradient].map(
        ({ displayValue }) =>
          buildLayout({
            colorMode,
            graphMode: BigValueGraphMode.None,
            height: 80,
            width: 80,
            value: displayValue,
            theme,
          }).getPanelStyles().background
      )
    );

    expect(panels.filter(Boolean).join('\n')).not.toMatch(/url\s*\(/i);
  });

  it('does not copy a row background color that contains a url into the inline row style', () => {
    const saved = displayColorFromSavedConfig(BASIC_SHORTHAND, {
      type: TableCellDisplayMode.ColorBackground,
      mode: TableCellBackgroundDisplayMode.Basic,
      applyToRow: true,
    });
    const colors = getCellColors(theme, saved.cellOptions, saved.displayValue);
    const rowStyle = backgroundsOf(
      <div style={{ background: colors.bgColor, borderLeft: `2px solid ${colors.bgColor}` }} />
    );
    expect(rowStyle).not.toMatch(/url\s*\(/i);
  });
});
