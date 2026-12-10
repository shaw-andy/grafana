import { spawn } from 'node:child_process';
import http from 'node:http';
import type { AddressInfo } from 'node:net';

import { render } from '@testing-library/react';

import {
  createTheme,
  FieldType,
  type Field,
  type FieldDisplay,
  ThresholdsMode,
  type GrafanaTheme2,
} from '@grafana/data';
import {
  FieldColorModeId,
  TableCellBackgroundDisplayMode,
  TableCellDisplayMode,
  VizOrientation,
} from '@grafana/schema';

import { getBarGradient } from '../BarGauge/BarGauge';
import { BigValueColorMode, BigValueGraphMode } from '../BigValue/BigValueTypes';
import { buildLayout } from '../BigValue/BigValueLayout';
import { getCellColors } from '../Table/cellUtils';
import { getCellColorInlineStylesFactory } from '../Table/TableNG/utils';
import { SeriesIcon } from '../VizLegend/SeriesIcon';

import { buildGradientColors, getGradientCss } from './colors';
import { ARC_END, ARC_START } from './constants';

/**
 * These tests are expected to fail while threshold colors are copied into CSS
 * backgrounds unchanged. A fix should keep a single hex, rgb, or named color
 * and must not leave a URL the browser will request.
 */

const SESSION_COOKIE = 'grafana_session=placeholder-session';

interface BackgroundCase {
  name: string;
  css: string;
  property: 'background' | 'backgroundImage';
  path: string;
}

interface RecordedRequest {
  url: string;
  cookie: string;
}

function thresholdField(color: string): Field {
  return {
    type: FieldType.number,
    name: 'value',
    config: {
      min: 0,
      max: 100,
      color: { mode: FieldColorModeId.Thresholds },
      thresholds: {
        mode: ThresholdsMode.Absolute,
        steps: [{ value: -Infinity, color }],
      },
    },
    values: [40],
  };
}

function fieldDisplayFor(field: Field): FieldDisplay {
  return {
    field: field.config,
    display: { numeric: 40, text: '40', percent: 0.4 },
    view: undefined,
    colIndex: undefined,
    getLinks: undefined,
    hasLinks: false,
  } as FieldDisplay;
}

function gaugeBackground(theme: GrafanaTheme2, color: string, start: number, end: number): string {
  return getGradientCss(buildGradientColors(theme, fieldDisplayFor(thresholdField(color))), start, end);
}

function loadBackgrounds(cases: BackgroundCase[], safeCss: string): Promise<RecordedRequest[]> {
  const hits: RecordedRequest[] = [];
  const page = `<!doctype html><html><body>
<div id="control" style="width:80px;height:80px"></div>
<svg width="200" height="200"><foreignObject width="200" height="200">
<div id="control-fo" xmlns="http://www.w3.org/1999/xhtml" style="width:200px;height:200px"></div>
</foreignObject></svg>
<div id="cases"></div>
<script>
  const cases = ${JSON.stringify(cases)};
  const control = document.getElementById('control');
  control.style.backgroundImage = 'url("/control-probe")';
  document.getElementById('control-fo').style.backgroundImage = 'url("/control-probe")';
  const host = document.getElementById('cases');
  for (const item of cases) {
    const el = document.createElement('div');
    el.style.width = '120px';
    el.style.height = '120px';
    el.style[item.property] = item.css;
    host.appendChild(el);
    if (item.property === 'backgroundImage') {
      const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
      svg.setAttribute('width', '200');
      svg.setAttribute('height', '200');
      const fo = document.createElementNS('http://www.w3.org/2000/svg', 'foreignObject');
      fo.setAttribute('width', '200');
      fo.setAttribute('height', '200');
      const inner = document.createElement('div');
      inner.style.width = '200px';
      inner.style.height = '200px';
      inner.style.backgroundImage = item.css;
      fo.appendChild(inner);
      svg.appendChild(fo);
      host.appendChild(svg);
    }
  }
  const safe = document.createElement('div');
  safe.style.width = '80px';
  safe.style.height = '80px';
  safe.style.backgroundImage = ${JSON.stringify(safeCss)};
  host.appendChild(safe);
</script>
</body></html>`;

  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      hits.push({ url: req.url ?? '', cookie: req.headers.cookie ?? '' });
      if (req.url === '/') {
        res.setHeader('set-cookie', `${SESSION_COOKIE}; Path=/; SameSite=Lax; HttpOnly`);
        res.setHeader('content-type', 'text/html; charset=utf-8');
        res.end(page);
        return;
      }
      if (req.url?.startsWith('/probe-') || req.url === '/logout') {
        res.setHeader('set-cookie', 'grafana_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax');
      }
      res.statusCode = 204;
      res.end();
    });

    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address() as AddressInfo;
      const chrome = spawn(
        'google-chrome',
        [
          '--headless=new',
          '--disable-gpu',
          '--no-sandbox',
          `--user-data-dir=/tmp/chrome-threshold-color-${port}`,
          '--dump-dom',
          `http://127.0.0.1:${port}/`,
        ],
        { stdio: ['ignore', 'ignore', 'ignore'] }
      );
      const timer = setTimeout(() => chrome.kill('SIGKILL'), 5000);
      chrome.on('error', (err) => {
        clearTimeout(timer);
        server.close();
        reject(err);
      });
      chrome.on('close', () => {
        clearTimeout(timer);
        server.close();
        resolve(hits);
      });
    });
  });
}

describe('threshold colors in CSS backgrounds', () => {
  const theme = createTheme();

  it('does not request a same-origin address embedded in a threshold color', async () => {
    const hashGauge = '#fff),url("/probe-gauge-hash"),conic-gradient(red,blue';
    const rgbGauge = 'rgb(1,2,3)),url("/probe-gauge-rgb"),conic-gradient(red,blue';
    const namedGauge = 'red),url("/probe-gauge-name"),conic-gradient(red,blue';
    const hashBar = '#fff),url("/probe-bar"),linear-gradient(red,blue';
    const shorthand = (path: string) => `#fff url("${path}")`;

    const gaugeHashCss = gaugeBackground(theme, hashGauge, ARC_START, ARC_END);

    const iconColor = theme.visualization.getColorByName(shorthand('/probe-icon'));
    const icon = render(<SeriesIcon color={iconColor} />);
    const iconCss = icon.getByTestId('series-icon').style.background;

    const statCss = String(
      buildLayout({
        width: 200,
        height: 80,
        value: {
          text: '40',
          numeric: 40,
          color: theme.visualization.getColorByName(shorthand('/probe-stat')),
        },
        colorMode: BigValueColorMode.BackgroundSolid,
        graphMode: BigValueGraphMode.None,
        theme,
      }).getPanelStyles().background
    );

    const tableCss = String(
      getCellColors(
        theme,
        { type: TableCellDisplayMode.ColorBackground, mode: TableCellBackgroundDisplayMode.Basic },
        { text: '40', numeric: 40, color: theme.visualization.getColorByName(shorthand('/probe-table')) }
      ).bgColor
    );

    const tableNgCss = String(
      getCellColorInlineStylesFactory(theme)(
        { type: TableCellDisplayMode.ColorBackground, mode: TableCellBackgroundDisplayMode.Basic },
        { text: '40', numeric: 40, color: theme.visualization.getColorByName(shorthand('/probe-table-ng')) },
        false
      ).background
    );

    const cases: BackgroundCase[] = [
      { name: 'gauge arc hash', css: gaugeHashCss, property: 'backgroundImage', path: '/probe-gauge-hash' },
      {
        name: 'gauge arc rgb',
        css: gaugeBackground(theme, rgbGauge, ARC_START, ARC_END),
        property: 'backgroundImage',
        path: '/probe-gauge-rgb',
      },
      {
        name: 'gauge arc named',
        css: gaugeBackground(theme, namedGauge, ARC_START, ARC_END),
        property: 'backgroundImage',
        path: '/probe-gauge-name',
      },
      {
        name: 'gauge circle hash',
        css: gaugeBackground(theme, '#fff),url("/probe-gauge-circle"),conic-gradient(red,blue', 0, 360),
        property: 'backgroundImage',
        path: '/probe-gauge-circle',
      },
      {
        name: 'bar gauge gradient',
        css: getBarGradient(
          {
            field: thresholdField(hashBar).config,
            value: { numeric: 40, text: '40' },
            orientation: VizOrientation.Horizontal,
            theme,
          } as Parameters<typeof getBarGradient>[0],
          200
        ),
        property: 'background',
        path: '/probe-bar',
      },
      { name: 'stat solid background', css: statCss, property: 'background', path: '/probe-stat' },
      { name: 'table basic cell', css: tableCss, property: 'background', path: '/probe-table' },
      { name: 'table ng basic cell', css: tableNgCss, property: 'background', path: '/probe-table-ng' },
      { name: 'series icon', css: iconCss, property: 'background', path: '/probe-icon' },
    ];

    const safeCss = gaugeBackground(theme, '#00ff00', ARC_START, ARC_END);
    expect(safeCss).toContain('#00ff00');

    const hits = await loadBackgrounds(cases, safeCss);
    const control = hits.filter((hit) => hit.url === '/control-probe');
    expect(control.length).toBeGreaterThan(0);
    expect(control.some((hit) => hit.cookie.includes(SESSION_COOKIE))).toBe(true);

    const leaked = cases
      .map((item) => ({
        name: item.name,
        hits: hits.filter((hit) => hit.url === item.path),
      }))
      .filter((item) => item.hits.length > 0);

    expect(leaked).toEqual([]);
  }, 20000);
});
