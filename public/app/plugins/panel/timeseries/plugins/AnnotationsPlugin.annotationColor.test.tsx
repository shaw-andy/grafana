import { act, render, screen } from '@testing-library/react';
import React from 'react';
import uPlot from 'uplot';

import {
  applyFieldOverrides,
  type AnnotationEvent,
  type AnnotationQuery,
  createDataFrame,
  createTheme,
  FieldConfigOptionsRegistry,
  FieldType,
  type DataFrame,
} from '@grafana/data';
import { selectors } from '@grafana/e2e-selectors';
import { config } from '@grafana/runtime';
import { type UPlotConfigBuilder } from '@grafana/ui';
import { translateQueryResult } from 'app/features/query/state/DashboardQueryRunner/utils';
import { DEFAULT_CLUSTERING_ANNOTATION_SPACING } from 'app/plugins/panel/timeseries/plugins/annotations/constants';

import { AnnotationsPlugin } from './AnnotationsPlugin';

// Same window the existing annotation marker tests use, so valToPos lands inside the plot.
const minTime = 1759388895560;
const maxTime = 1759390250000 + 1;
const plotWidth = 600;

jest.mock('uplot', () => {
  const valToPos = jest.fn().mockImplementation((time: number) => {
    const dt = maxTime - minTime;
    const nt = (time - minTime) / dt;
    return Math.min(nt * plotWidth);
  });
  return jest.fn().mockImplementation((opts?: Partial<uPlot.Options>) => {
    return {
      ...jest.requireActual('uplot'),
      bbox: { show: true, left: 0, top: 0, width: plotWidth, height: plotWidth },
      scales: { x: { min: minTime, max: maxTime } },
      setData: jest.fn(),
      setSize: jest.fn(),
      initialize: jest.fn(),
      destroy: jest.fn(),
      valToPos,
      redraw: jest.fn(),
      rect: { width: plotWidth },
      root: {
        querySelector: jest.fn().mockImplementation(() => document.getElementById('grafana-portal-container')),
      },
      ...opts,
    };
  });
});

jest.mock('@grafana/ui', () => ({
  ...jest.requireActual('@grafana/ui'),
  usePanelContext: jest.fn().mockImplementation(() => ({
    canExecuteActions: () => false,
  })),
}));

jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  getBackendSrv: () => ({
    get: jest.fn().mockImplementation(() => ({ result: { tags: [] } })),
  }),
}));

const uplotMock = jest.requireMock('uplot');

/**
 * Colors the marker is allowed to paint. A CSS image (url, image-set, or a hex escape of
 * one) must not match: the browser loads that image with the viewer's cookies.
 */
const SAFE_CSS_COLOR =
  /^(?:#[0-9a-fA-F]{3,8}|rgba?\(\s*(?:\d+%?|\d*\.\d+%?)(?:\s*,\s*(?:\d+%?|\d*\.\d+%?|0?\.\d+|1|0)){2,3}\s*\)|[a-zA-Z][a-zA-Z0-9-]*)$/;

function expectPaintedSafeColor(value: string) {
  expect(value).toMatch(SAFE_CSS_COLOR);
}

const ATTACK_COLORS = [
  'url("/logout")',
  'URL(/logout)',
  'url( /logout )',
  "url('/logout')",
  // CSS hex escape of "url". Chrome requests this image; jsdom drops the declaration.
  String.raw`\75 rl("/logout")`,
  // Passes the color helper's "#" and "rgb" shortcuts, and is still a background image.
  '#fff url("/logout")',
  'red url("/logout")',
  'rgb(0,0,0) url("/logout")',
  'image-set(url("/logout") 1x)',
];

const SAFE_COLORS = ['#ff0000', 'red', 'rgb(0, 128, 0)', 'rgba(0, 128, 0, 0.4)'];

function annotationQuery(iconColor: string): AnnotationQuery {
  return {
    enable: true,
    hide: false,
    name: 'Annotations',
    iconColor,
    builtIn: true,
    datasource: { type: 'grafana', uid: '-- Grafana --' },
    target: { refId: 'Anno' },
  };
}

function eventsFor(iconColor: string, region: boolean): AnnotationEvent[] {
  const query = annotationQuery(iconColor);
  const start = minTime + 20_000;
  const end = minTime + 80_000;
  return translateQueryResult(query, [
    {
      time: start,
      timeEnd: region ? end : start,
      text: 'marker',
    },
    {
      time: start + 1_000,
      timeEnd: region ? end + 1_000 : start + 1_000,
      text: 'marker-2',
    },
  ]);
}

function frameFromEvents(events: AnnotationEvent[]): DataFrame {
  return createDataFrame({
    fields: [
      { name: 'time', type: FieldType.time, values: events.map((event) => event.time) },
      { name: 'timeEnd', type: FieldType.time, values: events.map((event) => event.timeEnd ?? null) },
      { name: 'isRegion', type: FieldType.boolean, values: events.map((event) => Boolean(event.isRegion)) },
      { name: 'text', type: FieldType.string, values: events.map((event) => event.text ?? '') },
      { name: 'color', type: FieldType.string, values: events.map((event) => event.color ?? '') },
    ],
  });
}

describe('annotation marker colors', () => {
  let hooks: Record<string, (u: uPlot) => void> = {};
  let configBuilder: UPlotConfigBuilder;

  const renderMarkers = (frames: DataFrame[], options?: { clustering?: number }) => {
    const withOverrides = applyFieldOverrides({
      data: frames,
      fieldConfig: { defaults: {}, overrides: [] },
      replaceVariables: (value) => value,
      theme: createTheme(),
      fieldConfigRegistry: new FieldConfigOptionsRegistry(),
    });

    render(
      <div>
        <AnnotationsPlugin
          options={options?.clustering != null ? { clustering: options.clustering } : {}}
          config={configBuilder}
          timeZone={'browser'}
          newRange={null}
          setNewRange={() => {}}
          replaceVariables={(value) => value}
          annotations={withOverrides}
        />
        <div id="grafana-portal-container"></div>
      </div>
    );

    act(() => {
      hooks.ready(uplotMock());
    });
    act(() => {
      hooks.drawAxes(uplotMock());
    });

    return screen.getAllByTestId(selectors.pages.Dashboard.Annotations.marker);
  };

  beforeEach(() => {
    hooks = {};
    uPlot.pxRatio = 2;
    configBuilder = {
      addHook: jest.fn((type: string, hook: (u: uPlot) => void) => {
        hooks[type] = hook;
      }),
      scales: [{ props: { scaleKey: 'x' } }, { props: { scaleKey: 'y' } }],
    } as unknown as UPlotConfigBuilder;
    // translateQueryResult reads the boot theme, which is the same helper the marker uses.
    expect(config.theme2.visualization.getColorByName).toEqual(expect.any(Function));
  });

  describe('region markers', () => {
    it.each(ATTACK_COLORS)('does not paint %j as the region background', (iconColor) => {
      const events = eventsFor(iconColor, true);
      // The query color survives the annotation worker unchanged when it is not a palette name.
      expect(events[0].isRegion).toBe(true);
      expect(events[0].color).toBe(config.theme2.visualization.getColorByName(iconColor));

      const markers = renderMarkers([frameFromEvents(events)]);
      expect(markers.length).toBeGreaterThan(0);

      for (const marker of markers) {
        expect(marker).toHaveAttribute('aria-label', 'Annotation region');
        expectPaintedSafeColor(marker.style.background);
      }
    });

    it.each(SAFE_COLORS)('still paints a real color for %j', (iconColor) => {
      const events = eventsFor(iconColor, true);
      const markers = renderMarkers([frameFromEvents(events)]);
      expect(markers.length).toBeGreaterThan(0);

      for (const marker of markers) {
        expectPaintedSafeColor(marker.style.background);
      }
    });
  });

  describe('clustered point markers', () => {
    it.each(ATTACK_COLORS)('does not paint %j on the cluster region', (iconColor) => {
      const events = eventsFor(iconColor, false);
      expect(events.every((event) => event.isRegion === false)).toBe(true);

      const markers = renderMarkers([frameFromEvents(events)], {
        clustering: DEFAULT_CLUSTERING_ANNOTATION_SPACING,
      });
      const regions = markers.filter((marker) => marker.getAttribute('aria-label') === 'Annotation region');
      expect(regions.length).toBeGreaterThan(0);

      for (const region of regions) {
        expectPaintedSafeColor(region.style.background);
      }
    });
  });
});
