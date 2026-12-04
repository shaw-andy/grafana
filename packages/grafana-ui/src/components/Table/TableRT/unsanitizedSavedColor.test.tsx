import { render } from '@testing-library/react';

import { createTheme, type DisplayValue } from '@grafana/data';
import { TableCellBackgroundDisplayMode } from '@grafana/schema';

import { useTheme2 } from '../../../themes/ThemeContext';
import { getCellColors } from '../cellUtils';
import { TableCellDisplayMode, type TableCellOptions } from '../types';

import { useTableStyles } from './styles';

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

function Cell({ color }: { color: string }) {
  const theme = useTheme2();
  const styles = useTableStyles(theme, 'md');
  const cellOptions: TableCellOptions = {
    type: TableCellDisplayMode.ColorBackground,
    mode: TableCellBackgroundDisplayMode.Basic,
  };
  const displayValue: DisplayValue = { text: '1', numeric: 1, color };
  const colors = getCellColors(theme, cellOptions, displayValue);
  const className = styles.buildCellContainerStyle(colors.textColor, colors.bgColor, colors.bgHoverColor);

  return <div data-testid="cell" className={className} />;
}

describe('legacy table cell colors are not copied into a stylesheet background', () => {
  it.each(RESOURCE_COLORS)('does not emit %j', (color) => {
    const { getByTestId } = render(<Cell color={color} />);
    const rules = rulesFor(getByTestId('cell'));
    const theme = createTheme();
    const colors = getCellColors(
      theme,
      { type: TableCellDisplayMode.ColorBackground, mode: TableCellBackgroundDisplayMode.Basic },
      { text: '1', numeric: 1, color }
    );

    expect(rules.length).toBeGreaterThan(0);
    expectNoResourceRequest(rules);
    expectNoResourceRequest(colors.bgColor ?? '');
    expectNoResourceRequest(colors.bgHoverColor ?? '');
  });

  it('keeps a hex color on the cell background', () => {
    const { getByTestId } = render(<Cell color="#ff0000" />);
    const rules = rulesFor(getByTestId('cell')).replace(/\s+/g, '').toLowerCase();

    expect(rules).toContain('background:#ff0000');
  });
});
