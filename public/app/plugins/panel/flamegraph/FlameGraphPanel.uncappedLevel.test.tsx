import { OpenFeatureProvider } from '@openfeature/react-sdk';
import { render, waitFor } from '@testing-library/react';
import { useRef, type ReactNode } from 'react';
import { firstValueFrom } from 'rxjs';

import {
  type DataFrame,
  type DataFrameJSON,
  type DataQueryRequest,
  type DataSourceInstanceSettings,
  FieldType,
  LoadingState,
  getDefaultTimeRange,
} from '@grafana/data';
import { type TemplateSrv } from '@grafana/runtime';
import { getTestFeatureFlagClient } from '@grafana/test-utils/unstable';

import { GrafanaDatasource } from '../../datasource/grafana/datasource';
import { type GrafanaQuery, GrafanaQueryType } from '../../datasource/grafana/types';
import { TestDataDataSource } from '../../datasource/grafana-testdata-datasource/datasource';
import { type TestDataDataQuery, TestDataQueryType } from '../../datasource/grafana-testdata-datasource/dataquery';
import { getPanelProps } from '../test-utils';

import { FlameGraphPanel } from './FlameGraphPanel';
import { type Options } from './types';

jest.mock('react-use', () => {
  const reactUse = jest.requireActual('react-use');
  return {
    ...reactUse,
    useMeasure: () => {
      const ref = useRef(null);
      return [ref, { width: 1600 }];
    },
  };
});

// 500 levels at 22 CSS pixels and devicePixelRatio 1. Above this, a wide panel's canvas
// backing store is tens to hundreds of megabytes for a two-row frame.
const MAX_CANVAS_DIMENSION = 11000;
const MAX_BACKING_STORE_BYTES = 70_400_000;
const PANEL_WIDTH = 1600;

const templateSrv = {
  replace: (value: string) => value,
} as TemplateSrv;

function levelFrame(levels: number[]): DataFrameJSON {
  return {
    schema: {
      fields: [
        { name: 'label', type: FieldType.string },
        { name: 'level', type: FieldType.number },
        { name: 'value', type: FieldType.number },
        { name: 'self', type: FieldType.number },
      ],
    },
    data: {
      values: [
        levels.map((_, index) => (index === 0 ? 'root' : 'leaf')),
        levels,
        levels.map((_, index) => (index === 0 ? 10 : 1)),
        levels.map(() => 1),
      ],
    },
  };
}

function rawFrameContent(levels: number[]): string {
  const frame = levelFrame(levels);
  return JSON.stringify([
    {
      fields: frame.schema!.fields.map((field, index) => ({
        name: field.name,
        type: field.type,
        config: {},
        values: frame.data!.values[index],
      })),
      length: levels.length,
    },
  ]);
}

async function frameFromTestData(levels: number[]): Promise<DataFrame> {
  const datasource = new TestDataDataSource(
    {
      id: 1,
      uid: 'testdata',
      type: 'grafana-testdata-datasource',
      name: 'TestData',
      jsonData: {},
      meta: { id: 'grafana-testdata-datasource' },
    } as DataSourceInstanceSettings,
    templateSrv
  );
  const response = await firstValueFrom(
    datasource.query({
      targets: [
        {
          refId: 'A',
          scenarioId: TestDataQueryType.RawFrame,
          rawFrameContent: rawFrameContent(levels),
        },
      ],
    } as DataQueryRequest<TestDataDataQuery>)
  );
  return response.data[0];
}

async function frameFromGrafanaSnapshot(levels: number[]): Promise<DataFrame> {
  const datasource = new GrafanaDatasource({
    id: -1,
    uid: 'grafana',
    type: 'grafana',
    name: '-- Grafana --',
    jsonData: {},
    meta: { id: 'grafana' },
  } as DataSourceInstanceSettings);
  const response = await firstValueFrom(
    datasource.query({
      targets: [
        {
          refId: 'A',
          queryType: GrafanaQueryType.Snapshot,
          snapshot: [levelFrame(levels)],
        },
      ],
    } as DataQueryRequest<GrafanaQuery>)
  );
  return response.data[0];
}

function renderWithFlags(children: ReactNode) {
  return render(<OpenFeatureProvider client={getTestFeatureFlagClient()}>{children}</OpenFeatureProvider>);
}

function renderPanel(series: DataFrame[], options: Options = {}) {
  const props = getPanelProps<Options>(options, {
    data: {
      state: LoadingState.Done,
      series,
      timeRange: getDefaultTimeRange(),
    },
    width: PANEL_WIDTH,
    height: 400,
  });
  return renderWithFlags(<FlameGraphPanel {...props} />);
}

function assertCanvasesStayBounded() {
  for (const canvas of document.querySelectorAll('canvas')) {
    if (canvas.width === 300 && canvas.height === 150) {
      continue;
    }
    expect(canvas.height).toBeLessThanOrEqual(MAX_CANVAS_DIMENSION);
    expect(canvas.width).toBeLessThanOrEqual(MAX_CANVAS_DIMENSION);
    expect(canvas.width * canvas.height * 4).toBeLessThanOrEqual(MAX_BACKING_STORE_BYTES);
  }
}

async function expectNoOversizedCanvas(series: DataFrame[]) {
  let view: ReturnType<typeof renderPanel> | undefined;
  try {
    view = renderPanel(series);
  } catch (error) {
    const message = error instanceof Error ? error.message : '';
    if (message.includes('OpenFeature') || message.includes('MissingContext')) {
      throw error;
    }
    assertCanvasesStayBounded();
    return;
  }

  if (view) {
    await waitFor(() => {
      const canvases = [...view!.container.querySelectorAll('canvas')];
      const configured = canvases.some((canvas) => canvas.width !== 300 || canvas.height !== 150);
      const refused = view!.container.textContent?.includes('Unable to render data') === true;
      if (!configured && !refused) {
        throw new Error('flame graph canvas has not been sized yet');
      }
    });
  }

  assertCanvasesStayBounded();
}

beforeEach(() => {
  Object.defineProperty(window, 'devicePixelRatio', { configurable: true, value: 1 });
});

describe('flame graph level is not a canvas size', () => {
  it('sizes a four-level frame to 88 device pixels', async () => {
    const frame = await frameFromTestData([0, 1, 2, 3]);
    renderPanel([frame]);

    await waitFor(() => {
      const canvas = document.querySelector('canvas');
      expect(canvas).not.toBeNull();
      expect(canvas!.width).toBe(PANEL_WIDTH);
      expect(canvas!.height).toBe(88);
    });
  });

  it.each([1488, 1489])(
    'does not allocate a backing store for a test-data frame whose deepest level is %s',
    async (deepestLevel) => {
      const frame = await frameFromTestData([0, deepestLevel]);
      await expectNoOversizedCanvas([frame]);
    }
  );

  it.each([1488, 1489])(
    'does not allocate a backing store for a grafana snapshot frame whose deepest level is %s',
    async (deepestLevel) => {
      const frame = await frameFromGrafanaSnapshot([0, deepestLevel]);
      await expectNoOversizedCanvas([frame]);
    }
  );

  it('does not allocate a backing store per copy when the dashboard repeats the panel', async () => {
    const frame = await frameFromTestData([0, 1489]);
    let threw = false;
    try {
      const first = getPanelProps<Options>(
        {},
        {
          data: { state: LoadingState.Done, series: [frame], timeRange: getDefaultTimeRange() },
          width: PANEL_WIDTH,
          height: 400,
          id: 1,
        }
      );
      const second = getPanelProps<Options>(
        {},
        {
          data: { state: LoadingState.Done, series: [frame], timeRange: getDefaultTimeRange() },
          width: PANEL_WIDTH,
          height: 400,
          id: 2,
        }
      );
      renderWithFlags(
        <>
          <FlameGraphPanel {...first} />
          <FlameGraphPanel {...second} />
        </>
      );
    } catch (error) {
      const message = error instanceof Error ? error.message : '';
      if (message.includes('OpenFeature') || message.includes('MissingContext')) {
        throw error;
      }
      threw = true;
    }

    if (!threw) {
      await waitFor(() => {
        const configured = [...document.querySelectorAll('canvas')].filter(
          (canvas) => canvas.width !== 300 || canvas.height !== 150
        );
        const refused = document.body.textContent?.includes('Unable to render data') === true;
        if (configured.length < 2 && !refused) {
          throw new Error('both flame graph canvases have not been sized yet');
        }
      });
    }

    assertCanvasesStayBounded();
  });
});
