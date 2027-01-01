import { type SceneObject, type SceneQueryRunner, VizPanel } from '@grafana/scenes';
import { SHARED_DASHBOARD_QUERY } from 'app/plugins/datasource/dashboard/constants';
import { MIXED_DATASOURCE_NAME } from 'app/plugins/datasource/mixed/MixedDataSource';

import { findVizPanelByKey } from './findVizPanel';
import { getQueryRunnerFor } from './getQueryRunnerFor';
import { getPanelIdForVizPanel, getVizPanelKeyForPanelId } from './utils-panels';

/**
 * Returns the ids of the panels a query runner reads from through the dashboard datasource.
 */
export function getDashboardDatasourcePanelIds(queryRunner: SceneQueryRunner): number[] {
  const runnerDsUid = queryRunner.state.datasource?.uid;
  const ids: number[] = [];

  for (const query of queryRunner.state.queries) {
    if (typeof query.panelId !== 'number') {
      continue;
    }

    const isDashboardQuery =
      runnerDsUid === SHARED_DASHBOARD_QUERY ||
      (runnerDsUid === MIXED_DATASOURCE_NAME && query.datasource?.uid === SHARED_DASHBOARD_QUERY);

    if (isDashboardQuery) {
      ids.push(query.panelId);
    }
  }

  return ids;
}

/**
 * Returns the id of the panel that owns the given scene object, if any.
 */
export function getOwningPanelId(sceneObject: SceneObject): number | undefined {
  let current: SceneObject | undefined = sceneObject;

  while (current && !(current instanceof VizPanel)) {
    current = current.parent;
  }

  if (!current) {
    return undefined;
  }

  const id = getPanelIdForVizPanel(current);
  return Number.isNaN(id) ? undefined : id;
}

/**
 * Follows dashboard datasource references starting at `sourcePanelId` and reports whether they
 * loop back, either to `consumerPanelId` or to any panel already on the followed path. Following
 * such a loop makes every completed run trigger the next one, so callers must not run or re-run it.
 */
export function isDashboardDatasourceCycle(
  root: SceneObject,
  consumerPanelId: number | undefined,
  sourcePanelId: number
): boolean {
  const onPath = new Set<number>();
  const acyclic = new Set<number>();

  if (consumerPanelId !== undefined) {
    onPath.add(consumerPanelId);
  }

  const visit = (panelId: number): boolean => {
    if (onPath.has(panelId)) {
      return true;
    }
    if (acyclic.has(panelId)) {
      return false;
    }

    const panel = findVizPanelByKey(root, getVizPanelKeyForPanelId(panelId));
    const queryRunner = panel instanceof VizPanel ? getQueryRunnerFor(panel) : undefined;

    if (!queryRunner) {
      acyclic.add(panelId);
      return false;
    }

    onPath.add(panelId);
    const cyclic = getDashboardDatasourcePanelIds(queryRunner).some(visit);
    onPath.delete(panelId);

    if (!cyclic) {
      acyclic.add(panelId);
    }
    return cyclic;
  };

  return visit(sourcePanelId);
}
