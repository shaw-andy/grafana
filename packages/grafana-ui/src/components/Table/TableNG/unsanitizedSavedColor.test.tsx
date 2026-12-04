import { createTheme, type DisplayValue } from '@grafana/data';
import { TableCellBackgroundDisplayMode } from '@grafana/schema';

import { TableCellDisplayMode, type TableCellOptions } from '../types';

import { getCellColorInlineStylesFactory } from './utils';

const RESOURCE_COLORS = [
  'url(/logout)',
  'url("/logout")',
  "url('/logout')",
  'URL(/logout)',
  'url( /logout )',
  'red;background:url(/logout)',
  '\\75rl(/logout)',
];

const theme = createTheme();
const getCellColorInlineStyles = getCellColorInlineStylesFactory(theme);

function display(color: string): DisplayValue {
  return { text: '1', numeric: 1, color };
}

function expectNoResourceRequest(value: string | undefined) {
  const normalized = (value ?? '').toLowerCase().replace(/\s+/g, '');
  expect(normalized).not.toContain('/logout');
  expect(normalized).not.toContain('url(');
  expect(normalized).not.toContain('\\75');
}

describe('table cell colors are not copied into a CSS background request', () => {
  it.each(RESOURCE_COLORS)('basic background mode does not use %j', (color) => {
    const cellOptions: TableCellOptions = {
      type: TableCellDisplayMode.ColorBackground,
      mode: TableCellBackgroundDisplayMode.Basic,
    };
    const styles = getCellColorInlineStyles(cellOptions, display(color), false);

    expectNoResourceRequest(typeof styles.background === 'string' ? styles.background : undefined);
    expectNoResourceRequest(typeof styles.color === 'string' ? styles.color : undefined);
  });

  it.each(RESOURCE_COLORS)('gradient background mode does not use %j', (color) => {
    const cellOptions: TableCellOptions = {
      type: TableCellDisplayMode.ColorBackground,
      mode: TableCellBackgroundDisplayMode.Gradient,
    };
    const styles = getCellColorInlineStyles(cellOptions, display(color), false);

    expectNoResourceRequest(typeof styles.background === 'string' ? styles.background : undefined);
  });

  it('still paints a hex color in basic background mode', () => {
    const cellOptions: TableCellOptions = {
      type: TableCellDisplayMode.ColorBackground,
      mode: TableCellBackgroundDisplayMode.Basic,
    };
    const styles = getCellColorInlineStyles(cellOptions, display('#ff0000'), false);

    expect(styles.background).toBe('#ff0000');
  });
});
