import { firstValueFrom } from 'rxjs';

import {
  type DataQueryRequest,
  type DataSourceInstanceSettings,
  dateTime,
  LoadingState,
  type PanelData,
} from '@grafana/data';
import { SceneDataTransformer, SceneQueryRunner } from '@grafana/scenes';
import { PanelModel } from 'app/features/dashboard/state/PanelModel';
import { createPanelDataProvider } from 'app/features/dashboard-scene/utils/createPanelDataProvider';
import { runRequest } from 'app/features/query/state/runRequest';

import { GrafanaDatasource } from './datasource';
import { type GrafanaQuery, GrafanaQueryType } from './types';

jest.mock('app/core/services/backend_srv');

const grafanaDatasourceRef = { type: 'grafana', uid: '-- Grafana --' };

// Both counts are far past any series a panel can render. They are not a
// required cap: a fix may refuse the query or stop at a lower count. The
// saved count must not change how much data the viewer has to allocate.
const lowerSeriesCount = 200;
const upperSeriesCount = 20_000;

interface SeriesWork {
  refused: boolean;
  frameCount: number;
  pointCount: number;
}

function savedDashboardPanel(query: GrafanaQuery) {
  return new PanelModel({
    id: 1,
    type: 'timeseries',
    datasource: grafanaDatasourceRef,
    targets: [query],
  });
}

function queriesFromSavedPanel(panel: PanelModel): GrafanaQuery[] {
  const provider = createPanelDataProvider(panel, {});
  if (!(provider instanceof SceneDataTransformer)) {
    throw new Error('saved panel did not produce a query runner');
  }
  const runner = provider.state.$data;
  if (!(runner instanceof SceneQueryRunner)) {
    throw new Error('saved panel targets were not kept as queries');
  }
  return runner.state.queries as GrafanaQuery[];
}

function viewerRequest(targets: GrafanaQuery[]): DataQueryRequest<GrafanaQuery> {
  return {
    app: 'dashboard',
    requestId: 'viewer-open',
    timezone: 'browser',
    range: {
      from: dateTime('2024-01-01T00:00:00Z'),
      to: dateTime('2024-01-01T00:00:01Z'),
      raw: { from: '2024-01-01T00:00:00Z', to: '2024-01-01T00:00:01Z' },
    },
    interval: '1s',
    intervalMs: 1000,
    targets,
    maxDataPoints: 100,
    scopedVars: {},
    startTime: Date.now(),
  };
}

async function workForSavedQuery(query: GrafanaQuery): Promise<SeriesWork> {
  const targets = queriesFromSavedPanel(savedDashboardPanel(query));
  const datasource = new GrafanaDatasource({} as DataSourceInstanceSettings);
  let panelData: PanelData;
  try {
    panelData = await firstValueFrom(runRequest(datasource, viewerRequest(targets)));
  } catch {
    return { refused: true, frameCount: 0, pointCount: 0 };
  }

  const frames = panelData.series ?? [];
  const pointCount = frames.reduce((total, frame) => total + (frame.length ?? 0), 0);
  return {
    refused: frames.length === 0 && (panelData.state === LoadingState.Error || (panelData.errors?.length ?? 0) > 0),
    frameCount: frames.length,
    pointCount,
  };
}

function expectViewerWorkDoesNotFollowSeriesCount(lower: SeriesWork, upper: SeriesWork) {
  expect(lower.refused).toBe(upper.refused);
  expect(upper.frameCount).toBe(lower.frameCount);
  expect(upper.pointCount).toBe(lower.pointCount);
  if (!lower.refused) {
    expect(lower.frameCount).toBeLessThan(lowerSeriesCount);
    expect(lower.pointCount).toBeLessThan(lowerSeriesCount);
  }
}

describe('saved grafana random walk seriesCount', () => {
  it('does not allocate one frame per seriesCount when a viewer opens a random walk panel', async () => {
    const lower = await workForSavedQuery({
      refId: 'A',
      datasource: grafanaDatasourceRef,
      queryType: GrafanaQueryType.RandomWalk,
      seriesCount: lowerSeriesCount,
    });
    const upper = await workForSavedQuery({
      refId: 'A',
      datasource: grafanaDatasourceRef,
      queryType: GrafanaQueryType.RandomWalk,
      seriesCount: upperSeriesCount,
    });

    expectViewerWorkDoesNotFollowSeriesCount(lower, upper);
  });

  it('does not allocate one frame per seriesCount when the saved query omits queryType', async () => {
    const lower = await workForSavedQuery({
      refId: 'A',
      datasource: grafanaDatasourceRef,
      seriesCount: lowerSeriesCount,
    } as GrafanaQuery);
    const upper = await workForSavedQuery({
      refId: 'A',
      datasource: grafanaDatasourceRef,
      seriesCount: upperSeriesCount,
    } as GrafanaQuery);

    expectViewerWorkDoesNotFollowSeriesCount(lower, upper);
  });
});
