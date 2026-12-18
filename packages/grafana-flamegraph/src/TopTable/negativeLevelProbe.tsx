import { InMemoryProvider, OpenFeature, OpenFeatureProvider } from '@openfeature/react-sdk';
import { createRoot } from 'react-dom/client';
import { act } from 'react';
import { firstValueFrom } from 'rxjs';

import {
  createTheme,
  dateTime,
  LoadingState,
  type DataQueryRequest,
  type DataFrame,
} from '@grafana/data';
import { ThemeContext } from '@grafana/ui';

import {
  type TestDataDataQuery,
  TestDataQueryType,
} from '../../../../public/app/plugins/datasource/grafana-testdata-datasource/dataquery';
import { TestDataDataSource } from '../../../../public/app/plugins/datasource/grafana-testdata-datasource/datasource';
import { FlameGraphPanel } from '../../../../public/app/plugins/panel/flamegraph/FlameGraphPanel';
import { checkFields } from '../FlameGraph/dataTransform';
import { MIN_WIDTH_FOR_SPLIT_VIEW } from '../constants';

export type ProbeResult = {
  ok: true;
  // True when the panel refused the frame (threw or rendered an error) instead of walking the stack.
  rejected: boolean;
  levelType?: string;
  levelValues: number[];
  fieldCheckPassed: boolean;
  bodyText: string;
};

// Runs the dashboard path: TestData raw-frame query, then the flame graph panel at split-view width.
export async function probe(rawFrameContent: string): Promise<ProbeResult> {
  const datasource = new TestDataDataSource(
    {
      id: 1,
      uid: 'testdata',
      type: 'grafana-testdata-datasource',
      name: 'TestData',
      access: 'proxy',
      jsonData: {},
      meta: {
        id: 'grafana-testdata-datasource',
        name: 'TestData',
        type: 'datasource',
        module: '',
        info: { author: { name: '' }, version: '1' },
      },
    } as ConstructorParameters<typeof TestDataDataSource>[0],
    { replace: (value: string) => value } as ConstructorParameters<typeof TestDataDataSource>[1]
  );

  const request = {
    requestId: 'negative-level',
    targets: [
      {
        refId: 'A',
        scenarioId: TestDataQueryType.RawFrame,
        rawFrameContent,
      },
    ],
    scopedVars: {},
  } as DataQueryRequest<TestDataDataQuery>;

  const response = await firstValueFrom(datasource.query(request));
  const frame = response.data[0] as DataFrame;
  const levelField = frame.fields.find((field) => field.name === 'level');
  const levelValues = levelField ? Array.from(levelField.values as ArrayLike<number>) : [];

  const host = document.createElement('div');
  document.body.appendChild(host);
  const root = createRoot(host);
  const theme = createTheme();
  OpenFeature.setProvider(new InMemoryProvider());

  let rejected = false;
  try {
    await act(async () => {
      root.render(
        <OpenFeatureProvider client={OpenFeature.getClient()}>
          <ThemeContext.Provider value={theme}>
            <FlameGraphPanel
              id={1}
              title="flame graph"
              width={MIN_WIDTH_FOR_SPLIT_VIEW}
              height={600}
              data={{
                state: LoadingState.Done,
                series: [frame],
                timeRange: { from: dateTime(0), to: dateTime(1), raw: { from: '0', to: '1' } },
              }}
              options={{}}
              eventBus={{ publish: () => {}, subscribe: () => ({ unsubscribe: () => {} }) } as never}
              fieldConfig={{ defaults: {}, overrides: [] }}
              timeRange={{ from: dateTime(0), to: dateTime(1), raw: { from: '0', to: '1' } }}
              timeZone="utc"
              onChangeTimeRange={() => {}}
              onFieldConfigChange={() => {}}
              onOptionsChange={() => {}}
              replaceVariables={(value) => value}
              renderCounter={1}
              transparent={false}
            />
          </ThemeContext.Provider>
        </OpenFeatureProvider>
      );
    });
  } catch {
    // A refusal during render stops the walk. A hang never reaches this catch.
    rejected = true;
  }

  return {
    ok: true,
    rejected,
    levelType: levelField?.type,
    levelValues,
    fieldCheckPassed: checkFields(frame) === undefined,
    bodyText: document.body.textContent ?? '',
  };
}
