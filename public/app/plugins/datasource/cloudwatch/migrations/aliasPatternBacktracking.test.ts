import { renderHook } from '@testing-library/react';
import { lastValueFrom } from 'rxjs';

import { DashboardLoadedEvent } from '@grafana/data';
import { reportInteraction } from '@grafana/runtime';

import { type CloudWatchMetricsQuery } from '../dataquery.gen';
import { setupMockedDataSource } from '../mocks/CloudWatchDataSource';
import { validMetricSearchBuilderQuery } from '../mocks/queries';
import { TimeRangeMock } from '../mocks/timeRange';
import { onDashboardLoadedHandler } from '../tracking';

import { migrateAliasPatterns } from './metricQueryMigrations';
import useMigratedMetricsQuery from './useMigratedMetricsQuery';

jest.mock('@grafana/runtime', () => ({
  ...jest.requireActual('@grafana/runtime'),
  reportInteraction: jest.fn(),
}));

/**
 * Saved CloudWatch metrics targets with no `label` are rewritten on every query and on
 * dashboard load. The rewrite must stay linear in the alias length, including an alias
 * that opens `{{` and never closes it. A normal `{{metric}}` alias still becomes the
 * dynamic label, and an alias with no complete pair is copied through unchanged.
 *
 * Doubling a space run is cubic, and tripling a brace run is quadratic, while the
 * matcher below is vulnerable. A single left-to-right scan stays under the bound.
 */

const requestBase = {
  requestId: 'alias-backtracking',
  interval: '',
  intervalMs: 0,
  range: TimeRangeMock,
  scopedVars: {},
  timezone: 'utc',
  app: 'dashboard',
  startTime: 0,
};

function savedQuery(alias: string): CloudWatchMetricsQuery {
  // No `label` key. `label: undefined` would still count as present and skip migration.
  return { ...validMetricSearchBuilderQuery, alias };
}

function time(run: () => void): number {
  const started = performance.now();
  run();
  return performance.now() - started;
}

/**
 * `long` is `factor` times as much alias text as `short`. Linear work stays near
 * `factor`; the overlapping matcher grows faster than that. The additive slack covers
 * timer noise once the matcher is a straight scan.
 */
function expectNearLinear(shortMs: number, longMs: number, factor: number) {
  expect(longMs).toBeLessThan(shortMs * (factor + 1) + 15);
}

describe('CloudWatch alias migration backtracking', () => {
  jest.setTimeout(30000);

  beforeEach(() => {
    jest.mocked(reportInteraction).mockClear();
  });

  it('rewrites a normal metric alias and leaves an already migrated label untouched', () => {
    const migrated = migrateAliasPatterns(savedQuery('{{metric}}'));
    expect(migrated.label).toBe("${PROP('MetricName')}");
    expect(migrated.alias).toBe('{{metric}}');

    const trimmed = migrateAliasPatterns(savedQuery('{{  metric     }}'));
    expect(trimmed.label).toBe("${PROP('MetricName')}");

    const already = migrateAliasPatterns({ ...savedQuery('{{' + ' '.repeat(4000)), label: 'kept' });
    expect(already.label).toBe('kept');
    expect(already).toEqual({ ...savedQuery('{{' + ' '.repeat(4000)), label: 'kept' });
  });

  it('copies an unclosed brace alias in linear time', () => {
    const measure = (count: number) => {
      const alias = '{'.repeat(count);
      let label = '';
      const elapsed = time(() => {
        label = migrateAliasPatterns(savedQuery(alias)).label ?? '';
      });
      expect(label).toBe(alias);
      return elapsed;
    };

    measure(64);
    const shortMs = measure(16000);
    const longMs = measure(48000);
    expectNearLinear(shortMs, longMs, 3);
  });

  it('copies an unclosed spaced alias in linear time', () => {
    const measure = (count: number) => {
      const alias = '{{' + ' '.repeat(count);
      let label = '';
      const elapsed = time(() => {
        label = migrateAliasPatterns(savedQuery(alias)).label ?? '';
      });
      expect(label).toBe(alias);
      return elapsed;
    };

    measure(32);
    const shortMs = measure(1000);
    const longMs = measure(2000);
    expectNearLinear(shortMs, longMs, 2);
  });

  it('sends a panel refresh for an unclosed spaced alias without quadratic migration', async () => {
    const { datasource, queryMock } = setupMockedDataSource();

    const measure = (count: number) => {
      const alias = '{{' + ' '.repeat(count);
      queryMock.mockClear();
      let elapsed = 0;
      const run = () => {
        elapsed = time(() => {
          datasource.query({ ...requestBase, targets: [savedQuery(alias)] });
        });
      };
      run();
      expect(queryMock).toHaveBeenCalledTimes(1);
      const sent = queryMock.mock.calls[0][0];
      expect(sent.targets[0].label).toBe(alias);
      expect(sent.targets[0].alias).toBe(alias);
      return elapsed;
    };

    measure(32);
    const shortMs = measure(1000);
    const longMs = measure(2000);
    expectNearLinear(shortMs, longMs, 2);

    await lastValueFrom(datasource.query({ ...requestBase, targets: [savedQuery('{{metric}}')] }));
    const migrated = queryMock.mock.calls.at(-1)?.[0];
    expect(migrated.targets[0].label).toBe("${PROP('MetricName')}");
  });

  it('counts dashboard-load metrics queries with an unclosed spaced alias in linear time', () => {
    const measure = (count: number) => {
      const alias = '{{' + ' '.repeat(count);
      jest.mocked(reportInteraction).mockClear();
      const elapsed = time(() => {
        onDashboardLoadedHandler(
          new DashboardLoadedEvent({
            dashboardId: 'dash',
            orgId: 1,
            userId: 1,
            grafanaVersion: 'test',
            queries: { cloudwatch: [savedQuery(alias)] },
          })
        );
      });
      expect(reportInteraction).toHaveBeenCalledWith(
        'grafana_ds_cloudwatch_dashboard_loaded',
        expect.objectContaining({ metrics_queries_count: 1 })
      );
      return elapsed;
    };

    measure(32);
    const shortMs = measure(1000);
    const longMs = measure(2000);
    expectNearLinear(shortMs, longMs, 2);
  });

  it('migrates the metrics editor query for an unclosed spaced alias in linear time', () => {
    const measure = (count: number) => {
      const alias = '{{' + ' '.repeat(count);
      const onChangeQuery = jest.fn();
      const elapsed = time(() => {
        renderHook(() => useMigratedMetricsQuery(savedQuery(alias), onChangeQuery));
      });
      expect(onChangeQuery).toHaveBeenCalledWith(expect.objectContaining({ alias, label: alias }));
      return elapsed;
    };

    measure(32);
    const shortMs = measure(1000);
    const longMs = measure(2000);
    expectNearLinear(shortMs, longMs, 2);
  });
});
