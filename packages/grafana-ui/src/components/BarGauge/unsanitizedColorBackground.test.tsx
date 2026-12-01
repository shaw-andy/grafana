import { css, cache as emotionCache } from '@emotion/css';
import { render } from '@testing-library/react';
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';


import {
  createTheme,
  FieldColorModeId,
  FieldType,
  getDisplayProcessor,
  MappingType,
  ThresholdsMode,
  VizOrientation,
  type Field,
  type GrafanaTheme2,
  ThemeContext,
} from '@grafana/data';
import {
  BarGaugeDisplayMode,
  BarGaugeNamePlacement,
  TableCellBackgroundDisplayMode,
  TableCellDisplayMode,
} from '@grafana/schema';

import { BigValue } from '../BigValue/BigValue';
import { BigValueColorMode, BigValueGraphMode, BigValueTextMode } from '../BigValue/BigValueTypes';
import { getCellColorInlineStylesFactory } from '../Table/TableNG/utils';
import { getCellColors } from '../Table/cellUtils';
import { SeriesIcon } from '../VizLegend/SeriesIcon';

import { BarGauge, type Props } from './BarGauge';

const SESSION_COOKIE = 'grafana_session=placeholder';
const CONTROL_PATH = '/probe-harness-control';

type InlineStyle = { prop: 'background' | 'backgroundImage' | 'backgroundColor' | 'borderTop' | 'borderRight'; value: string };

type Declaration = {
  id: string;
  inline: InlineStyle[];
  stylesheet: string[];
};

type Hit = {
  method: string;
  path: string;
  cookie: string;
  origin: string;
  secFetchDest: string;
};

const CHROME = ['/opt/google/chrome/chrome', '/usr/bin/google-chrome'].find((path) => existsSync(path));

function displayed(color: string, overrides?: Partial<Field['config']> & { colorMode?: FieldColorModeId; numeric?: number }) {
  const theme = createTheme();
  const colorMode = overrides?.colorMode ?? FieldColorModeId.Thresholds;
  const field: Field = {
    name: 'value',
    type: FieldType.number,
    values: [],
    config: {
      min: 0,
      max: 100,
      color:
        colorMode === FieldColorModeId.Fixed
          ? { mode: FieldColorModeId.Fixed, fixedColor: color }
          : { mode: colorMode },
      thresholds: overrides?.thresholds ?? {
        mode: ThresholdsMode.Absolute,
        steps: [{ value: -Infinity, color: colorMode === FieldColorModeId.Fixed ? 'green' : color }],
      },
      mappings: overrides?.mappings,
    },
  };
  const display = getDisplayProcessor({ field, theme });
  return { theme, field, display, value: display(overrides?.numeric ?? 90) };
}

function barProps(
  displayedValue: ReturnType<typeof displayed>,
  displayMode: BarGaugeDisplayMode,
  orientation: Props['orientation']
): Props {
  return {
    displayMode,
    field: displayedValue.field.config,
    display: displayedValue.display,
    height: 300,
    width: 300,
    value: displayedValue.value,
    theme: displayedValue.theme,
    orientation,
    namePlacement: BarGaugeNamePlacement.Auto,
    isOverflow: false,
  };
}

function paintedStyles(node: HTMLElement): InlineStyle[] {
  const found: InlineStyle[] = [];
  const visit = (element: Element) => {
    const fiberKey = Object.keys(element).find((key) => key.startsWith('__reactFiber$'));
    const style = fiberKey ? (element as unknown as Record<string, { memoizedProps?: { style?: Record<string, unknown> } }>)[fiberKey]?.memoizedProps?.style : undefined;
    if (style) {
      for (const prop of ['background', 'backgroundImage', 'backgroundColor', 'borderTop', 'borderRight'] as const) {
        const value = style[prop];
        if (typeof value === 'string' && value.length > 0) {
          found.push({ prop, value });
        }
      }
    }
    for (const child of Array.from(element.children)) {
      visit(child);
    }
  };
  visit(node);
  return found;
}

function emotionRules(declarations: Array<Record<string, string>>): string[] {
  const before = new Set(Object.keys(emotionCache.inserted));
  for (const declaration of declarations) {
    css(declaration);
  }
  return Object.entries(emotionCache.inserted)
    .filter(([key]) => !before.has(key))
    .map(([, rule]) => rule)
    .filter((rule): rule is string => typeof rule === 'string');
}

function renderBar(props: Props): Declaration {
  const view = render(<BarGauge {...props} />);
  const inline = paintedStyles(view.container);
  view.unmount();
  if (inline.length === 0) {
    throw new Error('BarGauge rendered no background or border style');
  }
  return { id: 'bar', inline, stylesheet: [] };
}

function cases(): Declaration[] {
  const horizontal = displayed('#f00),url(/probe-gradient-h),linear-gradient(90deg,#f00');
  const vertical = displayed('#f00), url(/probe-gradient-v) /*', {
    numeric: 90,
    thresholds: {
      mode: ThresholdsMode.Absolute,
      steps: [
        { value: -Infinity, color: 'green' },
        { value: 40, color: '#f00), url(/probe-gradient-v) /*' },
      ],
    },
  });
  const percentage = displayed('#f00),url(/probe-gradient-pct),linear-gradient(0deg,#f00', {
    thresholds: {
      mode: ThresholdsMode.Percentage,
      steps: [{ value: -Infinity, color: '#f00),url(/probe-gradient-pct),linear-gradient(0deg,#f00' }],
    },
  });
  const basicH = displayed('#f00 r g b / 1) url(/probe-basic-h) /*');
  const basicV = displayed('#f00 r g b / 1) url(/probe-basic-v) /*');
  const lcd = displayed('#f00 r g b / 1)), url(/probe-lcd) /*');
  const fixed = displayed('url(/probe-fixed), #f00', { colorMode: FieldColorModeId.Fixed });
  const mapped = displayed('green', {
    mappings: [
      {
        type: MappingType.ValueToText,
        options: { '90': { color: '#f00 r g b / 1) url(/probe-mapping) /*', text: 'mapped' } },
      },
    ],
  });
  const statSolid = displayed('url(/probe-stat-solid), #f00');

  const tableBasic = displayed('url(/probe-table-basic), #f00');
  const tableNgBasic = displayed('url(/probe-table-ng-basic), #f00');
  const tableNgGradient = displayed('#f00), url(/probe-table-ng-gradient) /*');
  const legend = displayed('url(/probe-legend), #f00');

  const declarations: Declaration[] = [
    renderBar(barProps(horizontal, BarGaugeDisplayMode.Gradient, VizOrientation.Horizontal)),
    renderBar(barProps(vertical, BarGaugeDisplayMode.Gradient, VizOrientation.Vertical)),
    renderBar(barProps(percentage, BarGaugeDisplayMode.Gradient, VizOrientation.Vertical)),
    renderBar(barProps(basicH, BarGaugeDisplayMode.Basic, VizOrientation.Horizontal)),
    renderBar(barProps(basicV, BarGaugeDisplayMode.Basic, VizOrientation.Vertical)),
    renderBar(barProps(lcd, BarGaugeDisplayMode.Lcd, VizOrientation.Horizontal)),
    renderBar(barProps(fixed, BarGaugeDisplayMode.Gradient, VizOrientation.Horizontal)),
    renderBar(barProps(mapped, BarGaugeDisplayMode.Basic, VizOrientation.Horizontal)),
  ];

  const view = render(
    <BigValue
      theme={statSolid.theme}
      width={200}
      height={80}
      value={statSolid.value}
      colorMode={BigValueColorMode.BackgroundSolid}
      graphMode={BigValueGraphMode.None}
      textMode={BigValueTextMode.Value}
    />
  );
  declarations.push({ id: 'stat-solid', inline: paintedStyles(view.container), stylesheet: [] });
  view.unmount();

  const theme = createTheme();
  const basicOptions = { type: TableCellDisplayMode.ColorBackground, mode: TableCellBackgroundDisplayMode.Basic } as const;
  const gradientOptions = { type: TableCellDisplayMode.ColorBackground, mode: TableCellBackgroundDisplayMode.Gradient } as const;
  const legacyBasic = getCellColors(theme, basicOptions, tableBasic.value);
  const ng = getCellColorInlineStylesFactory(theme);
  const ngBasic = ng(basicOptions, tableNgBasic.value, false);
  const ngGradient = ng(gradientOptions, tableNgGradient.value, false);

  const tableInline = (styles: { background?: string; bgColor?: string; bgHoverColor?: string }): InlineStyle[] => {
    const inline: InlineStyle[] = [];
    for (const value of [styles.background, styles.bgColor, styles.bgHoverColor]) {
      if (value) {
        inline.push({ prop: 'background', value });
      }
    }
    return inline;
  };

  declarations.push({
    id: 'table-legacy',
    inline: tableInline(legacyBasic),
    stylesheet: emotionRules([{ background: legacyBasic.bgColor, '&:hover': { background: legacyBasic.bgHoverColor } }]),
  });
  declarations.push({
    id: 'table-ng',
    inline: [...tableInline(ngBasic), ...tableInline(ngGradient)],
    stylesheet: emotionRules([{ background: ngBasic.background }, { background: ngGradient.background }]),
  });

  {
    const view = render(
      <ThemeContext.Provider value={legend.theme as GrafanaTheme2}>
        <SeriesIcon color={legend.value.color} />
      </ThemeContext.Provider>
    );
    declarations.push({ id: 'legend', inline: paintedStyles(view.container), stylesheet: [] });
    view.unmount();
  }

  for (const declaration of declarations) {
    const painted = declaration.inline.length + declaration.stylesheet.length;
    if (painted === 0) {
      throw new Error(`${declaration.id} produced no CSS background`);
    }
  }
  return declarations;
}

function loadInChrome(declarations: Declaration[]): Hit[] {
  if (!CHROME) {
    throw new Error('Chrome is required to observe whether a CSS background fetches a URL');
  }

  const hits: Hit[] = [];
  const page = `<!doctype html>
<meta charset="utf-8">
<style>
${declarations.flatMap((declaration) => declaration.stylesheet).join('\n')}
</style>
<div id="root"></div>
<script>
const decls = ${JSON.stringify(declarations.map((declaration) => declaration.inline))};
const root = document.getElementById('root');
const control = document.createElement('div');
control.style.width = '40px';
control.style.height = '20px';
control.style.background = 'url(${CONTROL_PATH}), #fff';
root.appendChild(control);
for (const group of decls) {
  for (const item of group) {
    const el = document.createElement('div');
    el.style.width = '80px';
    el.style.height = '24px';
    el.style[item.prop] = item.value;
    root.appendChild(el);
  }
}
</script>`;

  const server = http.createServer((req, res) => {
    const path = (req.url || '/').split('?')[0];
    hits.push({
      method: req.method || '',
      path,
      cookie: req.headers.cookie || '',
      origin: req.headers.origin || '',
      secFetchDest: String(req.headers['sec-fetch-dest'] || ''),
    });
    if (path === '/') {
      res.setHeader('Set-Cookie', `${SESSION_COOKIE}; Path=/; HttpOnly; SameSite=Lax`);
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.end(page);
      return;
    }
    res.statusCode = 200;
    res.setHeader('Content-Type', 'text/plain');
    res.end('ok');
  });

  return new Promise((resolve, reject) => {
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address() as AddressInfo;
      const chrome = spawn(
        CHROME,
        [
          '--headless=new',
          '--no-sandbox',
          '--disable-gpu',
          '--disable-dev-shm-usage',
          `--user-data-dir=/tmp/grafana-color-probe-${port}`,
          '--virtual-time-budget=4000',
          '--dump-dom',
          `http://127.0.0.1:${port}/`,
        ],
        { stdio: 'ignore' }
      );
      const timer = setTimeout(() => chrome.kill('SIGKILL'), 15000);
      chrome.on('error', (error) => {
        clearTimeout(timer);
        server.close();
        reject(error);
      });
      chrome.on('exit', () => {
        clearTimeout(timer);
        server.close();
        resolve(hits);
      });
    });
  });
}

describe('unsanitized colors in CSS backgrounds', () => {
  it('does not let a saved color issue a same-origin GET with the viewer session', async () => {
    const hits = await loadInChrome(cases());
    const control = hits.find((hit) => hit.path === CONTROL_PATH);
    expect(control).toMatchObject({
      method: 'GET',
      cookie: SESSION_COOKIE,
      origin: '',
      secFetchDest: 'image',
    });

    const probes = hits.filter((hit) => hit.path.startsWith('/probe-') && hit.path !== CONTROL_PATH);
    expect(probes).toEqual([]);
  });
});
