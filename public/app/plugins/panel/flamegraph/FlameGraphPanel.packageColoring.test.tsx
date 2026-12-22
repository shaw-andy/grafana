import { useRef } from 'react';
import { firstValueFrom } from 'rxjs';
import { render, waitFor } from 'test/test-utils';

import {
  type DataQueryRequest,
  type DataSourceInstanceSettings,
  FieldType,
  LoadingState,
  ThemeContext,
  createTheme,
  dateTime,
} from '@grafana/data';
import { type TemplateSrv as RuntimeTemplateSrv } from '@grafana/runtime';
import { TemplateSrv } from 'app/features/templating/template_srv';
import { type TestDataDataQuery } from 'app/plugins/datasource/grafana-testdata-datasource/dataquery';
import { TestDataDataSource } from 'app/plugins/datasource/grafana-testdata-datasource/datasource';
import { getPanelProps } from 'app/plugins/panel/test-utils';

import { ColorBarCell } from '../../../../../packages/grafana-flamegraph/src/CallTree/ColorBarCell';
import { buildAllCallTreeNodes, getRowBarColor } from '../../../../../packages/grafana-flamegraph/src/CallTree/utils';
import { getBarColorByPackage } from '../../../../../packages/grafana-flamegraph/src/FlameGraph/colors';
import {
  FlameGraphDataContainer,
  checkFields,
} from '../../../../../packages/grafana-flamegraph/src/FlameGraph/dataTransform';
import { useColorScheme } from '../../../../../packages/grafana-flamegraph/src/hooks';
import { ColorScheme } from '../../../../../packages/grafana-flamegraph/src/types';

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

// Long enough that the package-name matchers block for seconds, short enough to store in a
// dashboard raw frame. The budget is the hang: a linear scan finishes immediately, and the
// exact color or any particular length cap is not part of the contract.
const SLASH_LABEL_LENGTH = 28000;
const COLOR_BUDGET_MS = 1000;

const theme = createTheme();

function slashLabel(length = SLASH_LABEL_LENGTH) {
  return '/'.repeat(length);
}

function rawFrameContent(label: string) {
  return JSON.stringify([
    {
      refId: 'A',
      fields: [
        { name: 'label', type: FieldType.string, values: [label] },
        { name: 'level', type: FieldType.number, values: [0] },
        { name: 'value', type: FieldType.number, values: [10] },
        { name: 'self', type: FieldType.number, values: [10] },
      ],
    },
  ]);
}

function newTemplateSrv(): RuntimeTemplateSrv {
  return new TemplateSrv({
    getFilteredVariables: () => [],
    getVariables: () => [],
    getVariableWithName: () => undefined!,
  });
}

async function frameFromRawFrameQuery(label: string) {
  const ds = new TestDataDataSource(
    {
      uid: 'testdata',
      type: 'grafana-testdata-datasource',
      name: 'TestData',
      meta: {
        id: 'grafana-testdata-datasource',
        name: 'TestData',
        type: 'datasource',
        info: { author: { name: '' }, version: '' },
        module: '',
        baseUrl: '',
      },
      jsonData: {},
      access: 'proxy',
      readOnly: false,
    } as DataSourceInstanceSettings,
    newTemplateSrv()
  );

  const request = {
    requestId: 'package-coloring',
    interval: '1s',
    intervalMs: 1000,
    scopedVars: {},
    timezone: 'utc',
    app: 'dashboard',
    startTime: Date.now(),
    range: {
      from: dateTime('2020-01-01T00:00:00Z'),
      to: dateTime('2020-01-01T01:00:00Z'),
      raw: { from: '2020-01-01T00:00:00Z', to: '2020-01-01T01:00:00Z' },
    },
    targets: [
      {
        refId: 'A',
        scenarioId: 'raw_frame',
        rawFrameContent: rawFrameContent(label),
      },
    ],
  } as DataQueryRequest<TestDataDataQuery>;

  const response = await firstValueFrom(ds.query(request));
  expect(response.error).toBeUndefined();
  expect(response.data).toHaveLength(1);
  return response.data[0];
}

function expectColorWithinBudget(startedAt: number, color: string) {
  const elapsed = performance.now() - startedAt;
  expect(elapsed).toBeLessThan(COLOR_BUDGET_MS);
  expect(color).toMatch(/^(?:rgb|rgba|hsl|hsla)\(|^#/);
}

describe('flame graph package coloring', () => {
  beforeAll(() => {
    Object.defineProperty(window, 'devicePixelRatio', { configurable: true, value: 1 });
  });

  it('colors an ordinary symbol immediately', () => {
    const started = performance.now();
    const color = getBarColorByPackage('net/http.HandlerFunc.ServeHTTP', theme);
    expectColorWithinBudget(started, color.toHslString());
  });

  it('does not block while coloring a slash-only label from a raw frame for the call tree', async () => {
    const label = slashLabel();
    const frame = await frameFromRawFrameQuery(label);
    expect(checkFields(frame)).toBeUndefined();

    const container = new FlameGraphDataContainer(frame, { collapsing: false }, theme);
    expect(container.getLabel(0)).toBe(label);
    const [node] = buildAllCallTreeNodes(container);
    expect(node.label).toBe(label);

    const started = performance.now();
    const color = getRowBarColor(node, container, ColorScheme.PackageBased, theme);
    expectColorWithinBudget(started, color);

    const renderStarted = performance.now();
    render(
      <ThemeContext.Provider value={theme}>
        <ColorBarCell node={node} data={container} colorScheme={ColorScheme.PackageBased} theme={theme} />
      </ThemeContext.Provider>
    );
    expect(performance.now() - renderStarted).toBeLessThan(COLOR_BUDGET_MS);
  });

  it('does not block the panel while painting a slash-only raw-frame label with the default scheme', async () => {
    const label = slashLabel();
    const frame = await frameFromRawFrameQuery(label);
    expect(checkFields(frame)).toBeUndefined();

    function SchemeProbe({ data }: { data: typeof frame }) {
      const container = new FlameGraphDataContainer(data, { collapsing: false }, theme);
      const [scheme] = useColorScheme(container);
      return <span data-testid="color-scheme">{scheme}</span>;
    }

    const schemeRender = render(
      <ThemeContext.Provider value={theme}>
        <SchemeProbe data={frame} />
      </ThemeContext.Provider>
    );
    expect(schemeRender.getByTestId('color-scheme').textContent).toBe(ColorScheme.PackageBased);
    schemeRender.unmount();

    const started = performance.now();
    render(
      <ThemeContext.Provider value={theme}>
        <FlameGraphPanel
          {...getPanelProps<Options>(
            {},
            {
              width: 1600,
              height: 600,
              data: {
                state: LoadingState.Done,
                series: [frame],
                timeRange: getPanelProps<Options>({}).timeRange,
              },
            }
          )}
        />
      </ThemeContext.Provider>
    );

    await waitFor(
      () => {
        const canvas = document.querySelector('canvas');
        expect(canvas).toBeTruthy();
        const ctx = canvas!.getContext('2d') as { __getEvents?: () => Array<{ type: string }> };
        const events = ctx.__getEvents?.() ?? [];
        expect(events.some((event) => event.type === 'fill')).toBe(true);
      },
      { timeout: 20000 }
    );

    expect(performance.now() - started).toBeLessThan(COLOR_BUDGET_MS);
  });
});
