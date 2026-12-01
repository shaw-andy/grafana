import { render, screen } from '@testing-library/react';
import { firstValueFrom } from 'rxjs';
import uPlot from 'uplot';

import {
  createTheme,
  type DataFrame,
  type DataQueryRequest,
  type DataSourceInstanceSettings,
  DataFrameType,
  FieldType,
} from '@grafana/data';
import type { TemplateSrv } from '@grafana/runtime';
import { HeatmapCellLayout, TooltipDisplayMode } from '@grafana/schema';

import type { TestDataDataQuery } from '../../datasource/grafana-testdata-datasource/dataquery';
import { TestDataDataSource } from '../../datasource/grafana-testdata-datasource/datasource';
import { pointWithin, Quadtree, type Rect } from '../barchart/quadtree';

import { HeatmapTooltip } from './HeatmapTooltip';
import { prepareHeatmapData, type HeatmapData } from './fields';
import { renderHistogram } from './renderHistogram';
import { defaultOptions } from './types';
import { heatmapPathsDense } from './utils';

jest.mock('app/features/dashboard/services/DashboardSrv', () => ({
  getDashboardSrv: () => ({
    getCurrent: () => ({
      formatDate: () => 'bucket',
    }),
  }),
}));

const theme = createTheme();

/**
 * uPlot 1.6.32 maps a value to a canvas pixel with getHPos/getVPos and a linear
 * valToPct (distr other than 3, 4, or 100). dir 1 is the default scale direction.
 * Horizontal: off + dim * pct. Vertical: off + dim * (1 - pct).
 */
function linearValToPos(val: number, min: number, max: number, dim: number, off: number, vertical: boolean) {
  const pct = (val - min) / (max - min);
  return off + dim * (vertical ? 1 - pct : pct);
}

/**
 * A real array returns undefined for every index outside 0..length-1, so a scan
 * that treats undefined as equal keeps walking. The guard allows the single slot
 * just outside either end (the read a finished comparison makes) and throws when
 * the scan takes another step, which is the hang.
 */
function guardXValues(values: unknown[]): unknown[] {
  return new Proxy(values, {
    get(target, prop, receiver) {
      if (typeof prop === 'string' && prop !== '' && Number.isInteger(Number(prop))) {
        const index = Number(prop);
        if (index < -1 || index > target.length) {
          throw new Error(`x scan left the array at ${index}`);
        }
      }
      const value = Reflect.get(target, prop, receiver);
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
}

function installPath2D() {
  class Path2DPolyfill {
    rect = () => {};
  }
  Object.defineProperty(global, 'Path2D', { value: Path2DPolyfill, configurable: true, writable: true });
}

const xScale = { min: 0, max: 3000, dim: 300, off: 0 };
const yScale = { min: 0, max: 2, dim: 100, off: 0 };

/**
 * Same hit test the heatmap cursor uses: heatmapPathsDense registers each cell,
 * then pointWithin keeps the cell under the pointer.
 */
function hitTestCell(frame: DataFrame, data: HeatmapData): number | null {
  installPath2D();
  const xs = frame.fields[0].values as number[];
  const ys = frame.fields[1].values as number[];
  const counts = frame.fields[2].values as number[];
  const seriesData = [xs, ys, counts];

  const rects: Rect[] = [];
  const pathBuilder = heatmapPathsDense({
    each: (_u, _seriesIdx, dataIdx, x, y, w, h) => {
      rects.push({ x, y, w, h, sidx: 1, didx: dataIdx });
    },
    hideLE: defaultOptions.filterValues?.le,
    hideGE: defaultOptions.filterValues?.ge,
    xAlign: data.xLayout === HeatmapCellLayout.le ? -1 : data.xLayout === HeatmapCellLayout.ge ? 1 : 0,
    yAlign: data.yLayout === HeatmapCellLayout.le ? -1 : data.yLayout === HeatmapCellLayout.ge ? 1 : 0,
    disp: {
      fill: {
        values: () => data.heatmapColors?.values ?? [],
        index: data.heatmapColors?.palette ?? [],
      },
    },
  });

  const orientSpy = jest.spyOn(uPlot, 'orient').mockImplementation(((
    _u: uPlot,
    _seriesIdx: number,
    draw: (
      series: unknown,
      dataX: unknown,
      dataY: unknown,
      scaleX: unknown,
      scaleY: unknown,
      valToPosX: (v: number, scale: unknown, dim: number, off: number) => number,
      valToPosY: (v: number, scale: unknown, dim: number, off: number) => number,
      xOff: number,
      yOff: number,
      xDim: number,
      yDim: number,
      moveTo: () => void,
      lineTo: () => void,
      rect: () => void,
      arc: () => void,
      bezier: () => void
    ) => void
  ) => {
    draw(
      {},
      seriesData[0],
      seriesData[1],
      { distr: 1, min: xScale.min, max: xScale.max, log: 10 },
      { distr: 1, min: yScale.min, max: yScale.max, log: 10 },
      (v) => linearValToPos(v, xScale.min, xScale.max, xScale.dim, xScale.off, false),
      (v) => linearValToPos(v, yScale.min, yScale.max, yScale.dim, yScale.off, true),
      0,
      0,
      xScale.dim,
      yScale.dim,
      () => {},
      () => {},
      () => {},
      () => {},
      () => {}
    );
  }) as typeof uPlot.orient);

  const ctx = { save() {}, restore() {}, rect() {}, clip() {}, fill() {}, fillStyle: '' };
  pathBuilder(
    {
      data: { 1: seriesData },
      ctx,
      bbox: { left: 0, top: 0, width: xScale.dim, height: yScale.dim },
    } as unknown as uPlot,
    1
  );
  orientSpy.mockRestore();

  const finite = rects.filter(
    (rect) =>
      Number.isFinite(rect.x) &&
      Number.isFinite(rect.y) &&
      Number.isFinite(rect.w) &&
      Number.isFinite(rect.h) &&
      rect.w > 0 &&
      rect.h > 0
  );
  const undefinedCell = finite.find((rect) => xs[rect.didx as number] === undefined);
  if (undefinedCell == null) {
    return null;
  }

  const qt = new Quadtree(0, 0, xScale.dim, yScale.dim);
  for (const rect of finite) {
    qt.add({ ...rect, x: rect.x, y: rect.y });
  }

  const cx = undefinedCell.x + undefinedCell.w / 2;
  const cy = undefinedCell.y + undefinedCell.h / 2;
  let hRect: Rect | null = null;
  qt.get(cx, cy, 1, 1, (o) => {
    if (pointWithin(cx, cy, o.x, o.y, o.x + o.w, o.y + o.h)) {
      hRect = o;
    }
  });
  return hRect?.didx ?? null;
}

async function queryRawFrame(rawFrameContent: string): Promise<DataFrame> {
  const ds = new TestDataDataSource(
    {
      name: 'TestData',
      type: 'grafana-testdata-datasource',
      uid: 'testdata',
      meta: {},
    } as DataSourceInstanceSettings,
    { replace: (value: string) => value } as TemplateSrv
  );
  const response = await firstValueFrom(
    ds.query({
      targets: [{ refId: 'A', scenarioId: 'raw_frame', rawFrameContent }],
      scopedVars: {},
    } as DataQueryRequest<TestDataDataQuery>)
  );
  return response.data[0];
}

function prepare(frame: DataFrame): HeatmapData {
  return prepareHeatmapData({
    frames: [frame],
    options: { ...defaultOptions, tooltip: { ...defaultOptions.tooltip, mode: TooltipDisplayMode.Multi } },
    palette: ['#000000', '#ffffff'],
    theme,
  });
}

describe('heatmap tooltip x scan', () => {
  beforeEach(() => {
    Object.defineProperty(window, 'devicePixelRatio', { value: 1, configurable: true });
  });

  it('stops the all-mode scan on a hoverable cell whose x value was padded to undefined', async () => {
    // x is shorter than y and count. The decoder extends x with undefined.
    // y repeats every 3 rows, so the padded cells share the x position of the defined 2000 bucket.
    const raw = JSON.stringify([
      {
        schema: {
          meta: { type: DataFrameType.HeatmapCells },
          fields: [
            { name: 'x', type: FieldType.time },
            { name: 'y', type: FieldType.number },
            { name: 'count', type: FieldType.number },
          ],
        },
        data: {
          values: [
            [1000, 1000, 1000, 2000],
            [0, 1, 2, 0, 1, 2],
            [5, 10, 15, 4, 7, 9],
          ],
        },
      },
    ]);

    const frame = await queryRawFrame(raw);
    const xValues = frame.fields[0].values as unknown[];
    expect(xValues).toEqual([1000, 1000, 1000, 2000, undefined, undefined]);

    const prepared = prepare(frame);
    const hit = hitTestCell(frame, prepared);
    // Cell 4 is the first padded x value. Its bucket anchor x is 2000, so it is drawn and hoverable.
    expect(hit).toBe(4);

    frame.fields[0].values = guardXValues(xValues);
    const dataRef = { current: { ...prepared, heatmap: frame } };

    expect(() =>
      render(
        <HeatmapTooltip
          mode={TooltipDisplayMode.Multi}
          dataIdxs={[0, hit!, 0]}
          seriesIdx={1}
          dataRef={dataRef}
          isPinned={false}
          replaceVariables={(value) => value}
        />
      )
    ).not.toThrow();

    // Undefined does not match the neighboring padded cell (count 9) or the defined bucket (count 4).
    expect(screen.getByText('7')).toBeVisible();
    expect(screen.queryByText('9')).not.toBeInTheDocument();
    expect(screen.queryByText('4')).not.toBeInTheDocument();
  });

  it('still groups a defined x value with the cells that share it', async () => {
    const raw = JSON.stringify([
      {
        schema: {
          meta: { type: DataFrameType.HeatmapCells },
          fields: [
            { name: 'x', type: FieldType.time },
            { name: 'y', type: FieldType.number },
            { name: 'count', type: FieldType.number },
          ],
        },
        data: {
          values: [
            [1000, 1000, 1000, 2000],
            [0, 1, 2, 0, 1, 2],
            [5, 10, 15, 4, 7, 9],
          ],
        },
      },
    ]);

    const frame = await queryRawFrame(raw);
    const prepared = prepare(frame);

    render(
      <HeatmapTooltip
        mode={TooltipDisplayMode.Multi}
        dataIdxs={[0, 1, 0]}
        seriesIdx={1}
        dataRef={{ current: prepared }}
        isPinned={false}
        replaceVariables={(value) => value}
      />
    );

    expect(screen.getByText('5')).toBeVisible();
    expect(screen.getByText('10')).toBeVisible();
    expect(screen.getByText('15')).toBeVisible();
    expect(screen.queryByText('7')).not.toBeInTheDocument();
    expect(screen.queryByText('9')).not.toBeInTheDocument();
  });

  it('stops the backward scan when every x value is the padded undefined', async () => {
    const raw = JSON.stringify([
      {
        schema: {
          meta: { type: DataFrameType.HeatmapCells },
          fields: [
            { name: 'x', type: FieldType.time },
            { name: 'y', type: FieldType.number },
            { name: 'count', type: FieldType.number },
          ],
        },
        data: {
          values: [[], [0, 1, 2], [2, 3, 4]],
        },
      },
    ]);

    const frame = await queryRawFrame(raw);
    const xValues = frame.fields[0].values as unknown[];
    expect(xValues).toEqual([undefined, undefined, undefined]);

    const prepared = prepare(frame);
    frame.fields[0].values = guardXValues(xValues);

    expect(() =>
      render(
        <HeatmapTooltip
          mode={TooltipDisplayMode.Multi}
          dataIdxs={[0, 0, 0]}
          seriesIdx={1}
          dataRef={{ current: { ...prepared, heatmap: frame } }}
          isPinned={false}
          replaceVariables={(value) => value}
        />
      )
    ).not.toThrow();

    expect(screen.getByText('2')).toBeVisible();
    expect(screen.queryByText('3')).not.toBeInTheDocument();
    expect(screen.queryByText('4')).not.toBeInTheDocument();
  });

  it('stops the histogram scan when the hovered x value is undefined', async () => {
    const raw = JSON.stringify([
      {
        schema: {
          meta: { type: DataFrameType.HeatmapCells },
          fields: [
            { name: 'x', type: FieldType.time },
            { name: 'y', type: FieldType.number },
            { name: 'count', type: FieldType.number },
          ],
        },
        data: {
          values: [[], [0, 1, 2], [5, 0, 8]],
        },
      },
    ]);

    const frame = await queryRawFrame(raw);
    const xValues = guardXValues(frame.fields[0].values as unknown[]);
    const counts = frame.fields[2].values as number[];

    const rect = jest.fn();
    class Path2DPolyfill {
      rect = rect;
    }
    Object.defineProperty(global, 'Path2D', { value: Path2DPolyfill, configurable: true, writable: true });

    const canvas = document.createElement('canvas');
    const clearRect = jest.fn();
    jest.spyOn(canvas, 'getContext').mockReturnValue({
      clearRect,
      fillStyle: '',
      fill: jest.fn(),
    } as unknown as CanvasRenderingContext2D);

    expect(() => renderHistogram({ current: canvas }, 100, 50, xValues as number[], counts, 2, 3)).not.toThrow();
    expect(clearRect).toHaveBeenCalledWith(0, 0, 100, 50);
    // Only the hovered count (8) is drawn. Walking back through undefined would also draw 5.
    expect(rect).toHaveBeenCalledTimes(1);
  });
});
