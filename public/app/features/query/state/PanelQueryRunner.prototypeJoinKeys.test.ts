import { filter, firstValueFrom, Subject, timeout } from 'rxjs';

import { type DataSourceApi, DataTransformerID, dateTime, FieldType, LoadingState, toDataFrame } from '@grafana/data';
import { JoinMode, joinByFieldTransformer, mockTransformationsRegistry } from '@grafana/data/internal';
import { type DataSourceSrv, setDataSourceSrv, setEchoSrv } from '@grafana/runtime';
import { TemplateSrvMock } from 'app/features/templating/template_srv.mock';

import { Echo } from '../../../core/services/echo/Echo';
import { createDashboardModelFixture } from '../../dashboard/state/__fixtures__/dashboardFixtures';

import { setDashboardQueryRunnerFactory } from './DashboardQueryRunner/DashboardQueryRunner';
import { emptyResult } from './DashboardQueryRunner/utils';
import { PanelQueryRunner } from './PanelQueryRunner';

jest.mock('app/core/services/backend_srv');
jest.mock('app/core/config', () => ({
  config: { featureToggles: { transformations: true } },
  getConfig: () => ({
    featureToggles: {},
  }),
}));

const dashboardModel = createDashboardModelFixture({
  panels: [{ id: 1, type: 'graph' }],
});

jest.mock('app/features/dashboard/services/DashboardSrv', () => ({
  getDashboardSrv: () => ({
    getCurrent: () => dashboardModel,
  }),
}));

jest.mock('app/features/templating/template_srv', () => ({
  ...jest.requireActual('app/features/templating/template_srv'),
  getTemplateSrv: () => new TemplateSrvMock([]),
}));

function table(refId: string, hosts: string[], lines: string[]) {
  return toDataFrame({
    refId,
    name: refId,
    fields: [
      { name: 'host', type: FieldType.string, config: {}, values: hosts },
      { name: refId === 'A' ? 'lineA' : 'lineB', type: FieldType.string, config: {}, values: lines },
    ],
  });
}

function column(frame: { fields: Array<{ name: string; values: unknown[] | ArrayLike<unknown> }> }, name: string) {
  const field = frame.fields.find((item) => item.name === name);
  if (!field) {
    throw new Error(`missing field ${name}`);
  }
  return Array.from(field.values as ArrayLike<unknown>);
}

// A viewer runs a panel whose join field is filled by datasource rows. Values that
// already exist on Object.prototype have to join like any other cell, and the panel
// has to stay in the done state with those rows.
describe('PanelQueryRunner prototype join keys', () => {
  beforeEach(() => {
    jest.spyOn(console, 'warn').mockImplementation(() => {});
    jest.spyOn(console, 'error').mockImplementation(() => {});
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  beforeAll(() => {
    mockTransformationsRegistry([joinByFieldTransformer]);
    setEchoSrv(new Echo());
    setDataSourceSrv({} as DataSourceSrv);
    setDashboardQueryRunnerFactory(() => ({
      getResult: emptyResult,
      run: () => undefined,
      cancel: () => undefined,
      cancellations: () => new Subject(),
      destroy: () => undefined,
    }));
  });

  async function runPanel(transformerId: string, mode: JoinMode, frames: Array<ReturnType<typeof table>>) {
    const runner = new PanelQueryRunner({
      getFieldOverrideOptions: () => undefined,
      getTransformations: () => [{ id: transformerId, options: { byField: 'host', mode } }],
      getDataSupport: () => ({ annotations: false, alertStates: false }),
    });

    const datasource = {
      name: 'TestDB',
      uid: 'TestDB-uid',
      query: () => Promise.resolve({ data: frames }),
      getRef: () => ({ type: 'test', uid: 'TestDB-uid' }),
      testDatasource: jest.fn(),
    } as unknown as DataSourceApi;

    const panel = firstValueFrom(
      runner.getData({ withTransforms: true, withFieldConfig: false }).pipe(
        filter((data) => data.state === LoadingState.Done || data.state === LoadingState.Error),
        timeout(5000)
      )
    );

    await runner.run({
      datasource,
      queries: [{ refId: 'A' }],
      timezone: 'utc',
      maxDataPoints: 200,
      minInterval: null,
      scopedVars: {},
      timeRange: {
        from: dateTime('2023-01-01T12:00:00Z'),
        to: dateTime('2023-01-02T12:00:00Z'),
        raw: { from: '1d', to: 'now' },
      },
      panelId: 1,
      panelName: 'Joined',
    });

    const result = await panel;
    runner.destroy();
    return result;
  }

  it('keeps rendering an inner join when a datasource row uses constructor as the join value', async () => {
    const result = await runPanel(DataTransformerID.joinByField, JoinMode.inner, [
      table('A', ['constructor', 'plain'], ['from-left', 'plain-left']),
      table('B', ['constructor', 'constructor', 'only-right'], ['r1', 'r2', 'right-only']),
    ]);

    expect(result.state).toBe(LoadingState.Done);
    expect(result.errors).toBeUndefined();
    expect(result.series).toHaveLength(1);
    expect(result.series[0].length).toBe(2);
    expect(column(result.series[0], 'host')).toEqual(['constructor', 'constructor']);
    expect(column(result.series[0], 'lineA')).toEqual(['from-left', 'from-left']);
    expect(column(result.series[0], 'lineB')).toEqual(['r1', 'r2']);
  });

  it('keeps rendering a series-to-columns outer tabular join when a row uses __proto__', async () => {
    const result = await runPanel(DataTransformerID.seriesToColumns, JoinMode.outerTabular, [
      table('A', ['__proto__', 'plain'], ['from-left', 'plain-left']),
      table('B', ['__proto__', '__proto__', 'only-right'], ['r1', 'r2', 'right-only']),
    ]);

    expect(result.state).toBe(LoadingState.Done);
    expect(result.errors).toBeUndefined();
    expect(result.series).toHaveLength(1);
    expect(result.series[0].length).toBe(4);
    expect(column(result.series[0], 'host')).toEqual(['__proto__', '__proto__', 'plain', 'only-right']);
    expect(column(result.series[0], 'lineA')).toEqual(['from-left', 'from-left', 'plain-left', null]);
    expect(column(result.series[0], 'lineB')).toEqual(['r1', 'r2', null, 'right-only']);
  });
});
