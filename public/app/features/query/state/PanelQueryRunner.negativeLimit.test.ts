import { filter, firstValueFrom } from 'rxjs';

import {
  type DataSourceApi,
  DataTransformerID,
  dateTime,
  FieldType,
  LoadingState,
  ReducerID,
  standardTransformers,
  toDataFrame,
} from '@grafana/data';
import { CalculateFieldMode, mockTransformationsRegistry } from '@grafana/data/internal';

import { PanelQueryRunner, type QueryRunnerOptions } from './PanelQueryRunner';

jest.mock('app/core/services/backend_srv');
jest.mock('app/core/config', () => ({
  config: { featureToggles: {} },
  getConfig: () => ({ featureToggles: {} }),
}));
jest.mock('app/features/dashboard/services/DashboardSrv', () => ({
  getDashboardSrv: () => ({ getCurrent: () => undefined }),
}));
jest.mock('app/features/templating/template_srv', () => ({
  getTemplateSrv: () => ({
    replace: (value: string) => value,
    getAdhocFilters: () => [],
  }),
}));

const QUERY_VALUES = [1, 2];

describe('PanelQueryRunner negative limit', () => {
  beforeAll(() => {
    mockTransformationsRegistry([
      standardTransformers.limitTransformer,
      standardTransformers.calculateFieldTransformer,
    ]);
  });

  it('applies a saved negative limit without inflating the frame a viewer renders', async () => {
    const datasource = {
      name: 'TestDB',
      uid: 'TestDB-uid',
      query: () =>
        Promise.resolve({
          data: [
            toDataFrame({
              refId: 'A',
              name: 'A',
              fields: [
                { name: 'time', type: FieldType.time, values: [1000, 2000] },
                { name: 'value', type: FieldType.number, values: [...QUERY_VALUES] },
              ],
            }),
          ],
        }),
      getRef: () => ({ type: 'test', uid: 'TestDB-uid' }),
    } as unknown as DataSourceApi;

    const runner = new PanelQueryRunner({
      getFieldOverrideOptions: () => undefined,
      getTransformations: () => [
        {
          id: DataTransformerID.limit,
          options: { limitField: -5000 },
        },
        {
          id: DataTransformerID.calculateField,
          options: {
            mode: CalculateFieldMode.CumulativeFunctions,
            cumulative: { reducer: ReducerID.sum, field: 'value' },
          },
        },
      ],
      getDataSupport: () => ({ annotations: false, alertStates: false }),
    });

    const done = firstValueFrom(
      runner
        .getData({ withTransforms: true, withFieldConfig: false })
        .pipe(filter((data) => data.state === LoadingState.Done))
    );

    const args = {
      datasource,
      queries: [{ refId: 'A' }],
      timezone: 'browser',
      timeRange: {
        from: dateTime('2023-01-01T12:00:00Z'),
        to: dateTime('2023-01-02T12:00:00Z'),
        raw: { from: 'now-1d', to: 'now' },
      },
      maxDataPoints: 100,
      minInterval: undefined,
      panelId: 1,
      panelName: 'Panel',
    } as QueryRunnerOptions;

    await runner.run(args);
    const panelData = await done;

    expect(panelData.series).toHaveLength(1);
    const frame = panelData.series[0];
    const values = Array.from(frame.fields.find((field) => field.name === 'value')!.values);
    expect(values).toEqual(QUERY_VALUES);
    expect(frame.length).toBe(values.length);
    for (const field of frame.fields) {
      expect(Array.from(field.values).length).toBe(values.length);
    }
  });
});
