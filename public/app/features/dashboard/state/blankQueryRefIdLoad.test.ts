import { type DataQuery } from '@grafana/data';
import { VizPanel } from '@grafana/scenes';
import { defaultDataQueryKind, type PanelQueryKind } from '@grafana/schema/apis/dashboard.grafana.app/v2';
import { ensureQueries } from 'app/core/utils/explore';
import { getQueryRunnerFor } from 'app/features/dashboard-scene/utils/getQueryRunnerFor';
import { type DashboardDataDTO } from 'app/types/dashboard';

import { DashboardGridItem } from '../../dashboard-scene/scene/layout-default/DashboardGridItem';
import { DefaultGridLayoutManager } from '../../dashboard-scene/scene/layout-default/DefaultGridLayoutManager';
import { ensureUniqueRefIds } from '../../dashboard-scene/serialization/layoutSerializers/utils';
import { transformSaveModelToScene } from '../../dashboard-scene/serialization/transformSaveModelToScene';

import { DASHBOARD_SCHEMA_VERSION } from './DashboardMigrator';
import { DashboardModel } from './DashboardModel';

/**
 * A few thousand queries with no refId are a few kilobytes, under the 16MiB
 * dashboard body limit. Assigning those ids must stay a single pass: the load
 * path used to restart from "A" and scan every query on each try.
 */
const ATTACK_QUERY_COUNT = 2000;
const MAX_ASSIGNMENT_MS = 1000;
const MAX_DASHBOARD_BODY_BYTES = 16 * 1024 * 1024;

jest.setTimeout(120000);

function omittedRefIdQueries(count: number): DataQuery[] {
  return Array.from({ length: count }, () => ({}) as DataQuery);
}

function emptyRefIdQueries(count: number): DataQuery[] {
  return Array.from({ length: count }, () => ({ refId: '' }) as DataQuery);
}

function assignedRefIdQueries(count: number): DataQuery[] {
  return Array.from({ length: count }, (_, index) => ({ refId: `kept-${index}` }) as DataQuery);
}

function dashboardWithTargets(targets: DataQuery[]) {
  return {
    uid: 'blank-refids',
    title: 'blank ref ids',
    schemaVersion: DASHBOARD_SCHEMA_VERSION,
    panels: [
      {
        id: 1,
        type: 'timeseries',
        title: 'panel',
        gridPos: { x: 0, y: 0, w: 12, h: 8 },
        targets,
      },
    ],
  };
}

function expectSequentialRefIds(refIds: string[]) {
  expect(refIds).toHaveLength(ATTACK_QUERY_COUNT);
  expect(new Set(refIds).size).toBe(ATTACK_QUERY_COUNT);
  expect(refIds[0]).toBe('A');
  expect(refIds[25]).toBe('Z');
  expect(refIds[26]).toBe('AA');
  expect(refIds[ATTACK_QUERY_COUNT - 1]).toBe('BXX');
  expect(refIds.every((refId) => refId.length > 0)).toBe(true);
}

function sceneQueryRefIds(dashboard: ReturnType<typeof dashboardWithTargets>): string[] {
  const scene = transformSaveModelToScene({
    dashboard: dashboard as unknown as DashboardDataDTO,
    meta: {},
  });
  const layout = scene.state.body as DefaultGridLayoutManager;
  const gridItem = layout.state.grid.state.children[0] as DashboardGridItem;
  const vizPanel = gridItem.state.body as VizPanel;
  const queries = getQueryRunnerFor(vizPanel)!.state.queries;
  return queries.map((query) => query.refId);
}

function panelQuery(refId: string): PanelQueryKind {
  return {
    kind: 'PanelQuery',
    spec: {
      refId,
      hidden: false,
      query: {
        kind: 'DataQuery',
        version: defaultDataQueryKind().version,
        group: 'prometheus',
        spec: {},
      },
    },
  };
}

describe('blank query refId assignment', () => {
  it('builds a dashboard of blank queries inside the request body limit', () => {
    const body = JSON.stringify(dashboardWithTargets(omittedRefIdQueries(ATTACK_QUERY_COUNT)));
    expect(body.length).toBeGreaterThan(1000);
    expect(body.length).toBeLessThan(MAX_DASHBOARD_BODY_BYTES);
  });

  it('constructs a dashboard whose queries already have ids without scanning for new ones', () => {
    const started = performance.now();
    const model = new DashboardModel(dashboardWithTargets(assignedRefIdQueries(ATTACK_QUERY_COUNT)));
    const elapsed = performance.now() - started;

    expect(model.panels[0].targets.map((query) => query.refId)).toEqual(
      assignedRefIdQueries(ATTACK_QUERY_COUNT).map((query) => query.refId)
    );
    expect(elapsed).toBeLessThan(MAX_ASSIGNMENT_MS);
  });

  it('assigns ids in one pass when a saved v1 dashboard omits query refIds', () => {
    const dashboard = dashboardWithTargets(omittedRefIdQueries(ATTACK_QUERY_COUNT));
    const started = performance.now();
    const model = new DashboardModel(dashboard);
    const elapsed = performance.now() - started;

    expectSequentialRefIds(model.panels[0].targets.map((query) => query.refId));
    expect(elapsed).toBeLessThan(MAX_ASSIGNMENT_MS);
  });

  it('assigns ids in one pass when saved query refIds are empty strings', () => {
    const dashboard = dashboardWithTargets(emptyRefIdQueries(ATTACK_QUERY_COUNT));
    const started = performance.now();
    const model = new DashboardModel(dashboard);
    const elapsed = performance.now() - started;

    expectSequentialRefIds(model.panels[0].targets.map((query) => query.refId));
    expect(elapsed).toBeLessThan(MAX_ASSIGNMENT_MS);
  });

  it('assigns ids in one pass when the v1 scene loader opens that dashboard', () => {
    const dashboard = dashboardWithTargets(omittedRefIdQueries(ATTACK_QUERY_COUNT));
    const started = performance.now();
    const refIds = sceneQueryRefIds(dashboard);
    const elapsed = performance.now() - started;

    expectSequentialRefIds(refIds);
    expect(elapsed).toBeLessThan(MAX_ASSIGNMENT_MS);
  });

  it('keeps an existing refId and fills only the blanks', () => {
    const model = new DashboardModel(
      dashboardWithTargets([
        { refId: '' } as DataQuery,
        { refId: 'A' } as DataQuery,
        {} as DataQuery,
      ])
    );

    expect(model.panels[0].targets.map((query) => query.refId)).toEqual(['B', 'A', 'C']);
  });

  it('assigns v2 panel query ids in one pass when refIds are empty', () => {
    const queries = Array.from({ length: ATTACK_QUERY_COUNT }, () => panelQuery(''));
    const started = performance.now();
    const result = ensureUniqueRefIds(queries);
    const elapsed = performance.now() - started;

    expectSequentialRefIds(result.map((query) => query.spec.refId));
    expect(elapsed).toBeLessThan(MAX_ASSIGNMENT_MS);
  });

  it('keeps existing v2 refIds and fills the empty ones in order', () => {
    const result = ensureUniqueRefIds([panelQuery('A'), panelQuery(''), panelQuery('C')]);

    expect(result.map((query) => query.spec.refId)).toEqual(['A', 'B', 'C']);
  });

  it('assigns explore queries in one pass when imported queries have no refId', async () => {
    const queries = omittedRefIdQueries(ATTACK_QUERY_COUNT);
    const started = performance.now();
    const result = await ensureQueries(queries);
    const elapsed = performance.now() - started;

    expectSequentialRefIds(result.map((query) => query.refId));
    expect(elapsed).toBeLessThan(MAX_ASSIGNMENT_MS);
  });
});
