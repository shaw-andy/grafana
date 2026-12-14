import { type SceneObject, type VizPanel } from '@grafana/scenes';
import { type Dashboard, type VariableType } from '@grafana/schema';
import { DashboardModel } from 'app/features/dashboard/state/DashboardModel';
import { createPanelSaveModel } from 'app/features/dashboard/state/__fixtures__/dashboardFixtures';
import { type DashboardDataDTO } from 'app/types/dashboard';

import { createDashboardSceneFromDashboardModel } from '../serialization/transformSaveModelToScene';
import { renderMatchingSoloPanels } from '../solo/SoloPanelContext';

import { type DashboardScene } from './DashboardScene';
import { SoloPanelContextValueWithSearchStringFilter } from './PanelSearchLayout';

// Nested quantifier. Against a run of the same character plus one rejected
// character, the browser regular-expression engine backtracks until the call
// returns. 27 repetitions is enough for that backtracking to take far longer
// than a panel-title comparison, and it is under the 5000-character title cap
// applied when a saved dashboard is loaded.
const NESTED_PATTERN = '(a+)+b';
const NON_MATCHING_TITLE = `${'a'.repeat(27)}!`;
// A panel-title comparison that does not compile the filter as a regular
// expression returns in well under this. The nested pattern above does not.
const MAIN_THREAD_BUDGET_MS = 200;

function savedDashboard(type: VariableType, value: string, title: string): Dashboard {
  return {
    title: 'Saved dashboard',
    uid: 'dash-panel-filter',
    schemaVersion: 40,
    panels: [
      createPanelSaveModel({
        id: 1,
        title,
        gridPos: { x: 0, y: 0, h: 8, w: 12 },
      }),
    ],
    templating: {
      list: [
        {
          name: 'systemPanelFilterVar',
          type,
          query: value,
          current: { text: value, value },
          hide: 2,
          skipUrlSync: false,
          label: '',
          description: '',
        },
      ],
    },
  } as Dashboard;
}

function openSavedDashboard(type: VariableType, value: string, title: string): DashboardScene {
  const dashboard = savedDashboard(type, value, title);
  const model = new DashboardModel(dashboard);
  // The built-in annotation query is not part of panel filtering. Leaving it in
  // starts a datasource lookup when the scene activates.
  model.annotations.list = [];
  return createDashboardSceneFromDashboardModel(model, dashboard as unknown as DashboardDataDTO);
}

function collectVizPanels(root: SceneObject): VizPanel[] {
  const panels: VizPanel[] = [];
  const visit = (object: SceneObject) => {
    if ('pluginId' in object.state && typeof object.state.title === 'string' && 'interpolate' in object) {
      panels.push(object as VizPanel);
    }
    object.forEachChild(visit);
  };
  visit(root);
  return panels;
}

/**
 * Same decision DashboardSceneRenderer makes, then the same match the grid item
 * renderers run for every panel while that layout is active.
 */
function matchPanelsLikeTheViewer(scene: DashboardScene): { filtered: boolean; matched: boolean; elapsedMs: number } {
  const { panelSearch, viewPanel, panelsPerRow } = scene.state;
  const panels = collectVizPanels(scene);
  if (viewPanel || (!panelSearch && panelsPerRow == null)) {
    return { filtered: false, matched: false, elapsedMs: 0 };
  }

  const filter = new SoloPanelContextValueWithSearchStringFilter(panelSearch ?? '');
  const started = performance.now();
  renderMatchingSoloPanels(filter, panels, false);
  return { filtered: true, matched: filter.matchFound, elapsedMs: performance.now() - started };
}

describe('saved systemPanelFilterVar panel filter', () => {
  let deactivate: (() => void) | undefined;

  afterEach(() => {
    deactivate?.();
    deactivate = undefined;
  });

  it('does not block the caller when a saved constant variable is a nested pattern', () => {
    const scene = openSavedDashboard('constant', NESTED_PATTERN, NON_MATCHING_TITLE);
    deactivate = scene.activate();

    const result = matchPanelsLikeTheViewer(scene);
    expect(result.filtered).toBe(true);
    expect(result.matched).toBe(false);
    expect(result.elapsedMs).toBeLessThan(MAIN_THREAD_BUDGET_MS);
  });

  it('does not block the caller when a saved textbox variable is a nested pattern', () => {
    const scene = openSavedDashboard('textbox', NESTED_PATTERN, NON_MATCHING_TITLE);
    deactivate = scene.activate();

    const result = matchPanelsLikeTheViewer(scene);
    expect(result.filtered).toBe(true);
    expect(result.matched).toBe(false);
    expect(result.elapsedMs).toBeLessThan(MAIN_THREAD_BUDGET_MS);
  });

  it('does not block the caller when the variable changes to a nested pattern after the dashboard is open', () => {
    const scene = openSavedDashboard('constant', 'cpu', NON_MATCHING_TITLE);
    deactivate = scene.activate();

    const variable = scene.state.$variables?.getByName('systemPanelFilterVar');
    expect(variable).toBeDefined();
    variable!.setState({ value: NESTED_PATTERN });
    variable!.validateAndUpdate?.().subscribe();

    const result = matchPanelsLikeTheViewer(scene);
    expect(result.filtered).toBe(true);
    expect(result.matched).toBe(false);
    expect(result.elapsedMs).toBeLessThan(MAIN_THREAD_BUDGET_MS);
  });

  it('still matches a panel title by case-insensitive substring', () => {
    const scene = openSavedDashboard('constant', 'cpu', 'CPU Usage');
    deactivate = scene.activate();

    const result = matchPanelsLikeTheViewer(scene);
    expect(result.filtered).toBe(true);
    expect(result.matched).toBe(true);
    expect(result.elapsedMs).toBeLessThan(MAIN_THREAD_BUDGET_MS);
  });
});
