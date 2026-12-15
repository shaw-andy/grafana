import {
  type AnnotationQueryRequest,
  type DataQueryRequest,
  type DataQueryResponse,
  type DataSourceInstanceSettings,
  dateTime,
  LoadingState,
  type TimeRange,
} from '@grafana/data';
import { backendSrv } from 'app/core/services/backend_srv';
import { type TimeRegionConfig } from 'app/core/utils/timeRegions';

import { GrafanaDatasource } from './datasource';
import { type GrafanaQuery, GrafanaQueryType } from './types';

jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  getBackendSrv: () => backendSrv,
  getTemplateSrv: () => ({
    replace: (val: string) => val,
  }),
}));

// One visible hour. The saved duration, not this window, is what the cron walk subtracts from the start.
const visibleHour: TimeRange = {
  from: dateTime(Date.parse('2024-06-03T00:00:00.000Z')),
  to: dateTime(Date.parse('2024-06-03T01:00:00.000Z')),
  raw: { from: '2024-06-03T00:00:00.000Z', to: '2024-06-03T01:00:00.000Z' },
};

const visibleWeek: TimeRange = {
  from: dateTime(Date.parse('2024-06-03T00:00:00.000Z')),
  to: dateTime(Date.parse('2024-06-10T00:00:00.000Z')),
  raw: { from: '2024-06-03T00:00:00.000Z', to: '2024-06-10T00:00:00.000Z' },
};

interface ExpansionOutcome {
  count: number;
  refused: boolean;
}

function everyMinute(duration: string): TimeRegionConfig {
  return {
    mode: 'cron',
    cronExpr: '* * * * *',
    duration,
    timezone: 'utc',
  };
}

function countFromResponse(response: DataQueryResponse | undefined): ExpansionOutcome {
  if (!response || response.state === LoadingState.Error || response.error) {
    return { count: 0, refused: true };
  }
  const frame = response.data?.[0];
  return { count: frame?.length ?? 0, refused: false };
}

function runPanelQuery(ds: GrafanaDatasource, region: TimeRegionConfig, range: TimeRange): ExpansionOutcome {
  const request = {
    targets: [
      {
        refId: 'A',
        queryType: GrafanaQueryType.TimeRegions,
        timeRegion: region,
      },
    ],
    range,
    intervalMs: 60_000,
    maxDataPoints: 100,
    requestId: 'time-region-expansion',
  } as DataQueryRequest<GrafanaQuery>;

  let response: DataQueryResponse | undefined;
  let refused = false;
  try {
    ds.query(request).subscribe({
      next: (next) => {
        response = next;
      },
      error: () => {
        refused = true;
      },
    });
  } catch {
    return { count: 0, refused: true };
  }
  if (refused) {
    return { count: 0, refused: true };
  }
  return countFromResponse(response);
}

async function runAnnotationQuery(
  ds: GrafanaDatasource,
  region: TimeRegionConfig,
  range: TimeRange
): Promise<ExpansionOutcome> {
  try {
    const response = await ds.getAnnotations({
      annotation: {
        name: 'region',
        enable: true,
        datasource: { type: 'grafana', uid: 'grafana' },
        target: {
          refId: 'A',
          queryType: GrafanaQueryType.TimeRegions,
          timeRegion: region,
        },
      },
      range,
      rangeRaw: range.raw,
      dashboard: { uid: 'viewer-dashboard' },
    } as unknown as AnnotationQueryRequest<GrafanaQuery>);
    return countFromResponse(response);
  } catch {
    return { count: 0, refused: true };
  }
}

describe('time region cron expansion', () => {
  const ds = new GrafanaDatasource({} as DataSourceInstanceSettings);

  it('still expands a weekday cron across the visible week', () => {
    const outcome = runPanelQuery(
      ds,
      { mode: 'cron', cronExpr: '0 9 * * 1-5', duration: '8h', timezone: 'utc' },
      visibleWeek
    );
    expect(outcome.refused).toBe(false);
    expect(outcome.count).toBe(5);
  });

  it('does not let a panel time-region query grow one range per minute as the saved duration grows', () => {
    const shorter = runPanelQuery(ds, everyMinute('10d'), visibleHour);
    const longer = runPanelQuery(ds, everyMinute('20d'), visibleHour);

    // Both durations already cover many days before the one-hour window. A capped or rejected
    // expansion stays flat. An uncapped walk adds another range for every extra minute.
    expect(longer.count).toBeLessThanOrEqual(shorter.count);
  }, 120_000);

  it('does not let an annotation time-region query grow one range per minute as the saved duration grows', async () => {
    const shorter = await runAnnotationQuery(ds, everyMinute('10d'), visibleHour);
    const longer = await runAnnotationQuery(ds, everyMinute('20d'), visibleHour);

    expect(longer.count).toBeLessThanOrEqual(shorter.count);
  }, 120_000);
});
