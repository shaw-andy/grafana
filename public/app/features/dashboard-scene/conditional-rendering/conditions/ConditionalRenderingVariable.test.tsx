import { CustomVariable, SceneVariableSet, VizPanel, type SceneVariable } from '@grafana/scenes';

import { DashboardScene } from '../../scene/DashboardScene';
import { AutoGridItem } from '../../scene/layout-auto-grid/AutoGridItem';
import { AutoGridLayout } from '../../scene/layout-auto-grid/AutoGridLayout';
import { AutoGridLayoutManager } from '../../scene/layout-auto-grid/AutoGridLayoutManager';
import { RowItem } from '../../scene/layout-rows/RowItem';
import { RowsLayoutManager } from '../../scene/layout-rows/RowsLayoutManager';
import { TabItem } from '../../scene/layout-tabs/TabItem';
import { TabsLayoutManager } from '../../scene/layout-tabs/TabsLayoutManager';
import { activateFullSceneTree } from '../../utils/test-utils';
import { ConditionalRenderingGroup } from '../group/ConditionalRenderingGroup';

import { ConditionalRenderingVariable } from './ConditionalRenderingVariable';

function buildScene(variable: SceneVariable, condition: ConditionalRenderingVariable) {
  const group = new ConditionalRenderingGroup({
    condition: 'and',
    visibility: 'show',
    conditions: [condition],
    result: true,
    renderHidden: false,
  });

  const row = new RowItem({
    conditionalRendering: group,
    layout: AutoGridLayoutManager.createEmpty(),
  });

  const scene = new DashboardScene({
    $variables: new SceneVariableSet({ variables: [variable] }),
    body: new RowsLayoutManager({ rows: [row] }),
  });

  activateFullSceneTree(scene);

  return condition;
}

describe('ConditionalRenderingVariable regex matching', () => {
  it('matches using the RE2-style (?i) inline case-insensitivity flag', () => {
    const variable = new CustomVariable({ name: 'env', query: 'PROD', value: 'PROD', text: 'PROD' });
    const condition = new ConditionalRenderingVariable({
      variable: 'env',
      operator: '=~',
      value: '(?i)prod',
      result: undefined,
    });

    buildScene(variable, condition);

    expect(condition.state.result).toBe(true);
  });

  it('does not match a non-matching (?i) pattern instead of erroring out', () => {
    const variable = new CustomVariable({ name: 'env', query: 'PROD', value: 'PROD', text: 'PROD' });
    const condition = new ConditionalRenderingVariable({
      variable: 'env',
      operator: '=~',
      value: '(?i)staging',
      result: undefined,
    });

    buildScene(variable, condition);

    // Before (?i) was supported, the invalid-in-JS pattern threw and the catch
    // block fell back to `true`, wrongly showing the object.
    expect(condition.state.result).toBe(false);
  });

  it('evaluates a plain regex without inline flags case-sensitively', () => {
    const variable = new CustomVariable({ name: 'env', query: 'prod', value: 'prod', text: 'prod' });
    const condition = new ConditionalRenderingVariable({
      variable: 'env',
      operator: '=~',
      value: 'PROD',
      result: undefined,
    });

    buildScene(variable, condition);

    expect(condition.state.result).toBe(false);
  });
});

// Nested quantifier that JavaScript accepts. A non-matching subject makes the
// engine backtrack. Six extra characters is about 2^6 more work when that happens.
const NESTED_QUANTIFIER = '(a+)+$';
const SHORT_SUBJECT = 16;
const LONG_SUBJECT = 22;

type MatchOperator = 'matches' | 'notMatches';
type RuleSurface = 'row' | 'panel' | 'tab';

function nonMatchingSubject(length: number): string {
  return `${'a'.repeat(length)}!`;
}

function median(samples: number[]): number {
  const sorted = [...samples].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
}

/**
 * Builds the scene a viewer gets after a saved show/hide rule is loaded, and
 * returns the layout object whose activation runs the rule. The scene is not
 * activated here so the caller can time that activation on its own.
 */
function buildSavedRule(surface: RuleSurface, operator: MatchOperator, variable: CustomVariable) {
  const group = ConditionalRenderingGroup.deserialize({
    kind: 'ConditionalRenderingGroup',
    spec: {
      visibility: 'show',
      condition: 'and',
      items: [
        {
          kind: 'ConditionalRenderingVariable',
          spec: {
            variable: variable.state.name,
            operator,
            value: NESTED_QUANTIFIER,
          },
        },
      ],
    },
  });

  const variables = new SceneVariableSet({ variables: [variable] });

  if (surface === 'row') {
    const host = new RowItem({
      conditionalRendering: group,
      layout: AutoGridLayoutManager.createEmpty(),
    });
    new DashboardScene({
      $variables: variables,
      body: new RowsLayoutManager({ rows: [host] }),
    });
    return host;
  }

  if (surface === 'tab') {
    const host = new TabItem({
      conditionalRendering: group,
      layout: AutoGridLayoutManager.createEmpty(),
    });
    new DashboardScene({
      $variables: variables,
      body: new TabsLayoutManager({ tabs: [host] }),
    });
    return host;
  }

  const host = new AutoGridItem({
    body: new VizPanel({ title: 'Panel', pluginId: 'text' }),
    conditionalRendering: group,
  });
  new DashboardScene({
    $variables: variables,
    body: new AutoGridLayoutManager({
      layout: new AutoGridLayout({ children: [host] }),
    }),
  });
  return host;
}

function timeRuleActivation(surface: RuleSurface, operator: MatchOperator, isMulti: boolean, length: number): number {
  const subject = nonMatchingSubject(length);
  const variable = new CustomVariable({
    name: 'payload',
    query: subject,
    text: isMulti ? [subject] : subject,
    value: isMulti ? [subject] : subject,
    isMulti,
  });
  const host = buildSavedRule(surface, operator, variable);
  const started = performance.now();
  const deactivate = host.activate();
  const elapsed = performance.now() - started;
  deactivate();
  return elapsed;
}

function expectActivationStaysBounded(surface: RuleSurface, operator: MatchOperator, isMulti = false) {
  // Warm the engine so the first measured activation is not paying for compile.
  timeRuleActivation(surface, operator, isMulti, 12);

  const shortMs = median([0, 1, 2].map(() => timeRuleActivation(surface, operator, isMulti, SHORT_SUBJECT)));
  const longMs = median([0, 1, 2].map(() => timeRuleActivation(surface, operator, isMulti, LONG_SUBJECT)));

  // Same rule, six more characters. Bounded matching stays near the length ratio.
  // Backtracking multiplies the work instead, which freezes the viewer tab.
  expect(longMs).toBeLessThan(Math.max(shortMs, 1) * 8);
}

describe('conditional rendering match rules stay responsive for viewers', () => {
  it('does not spend exponentially more time when a row match rule fails a longer value', () => {
    expectActivationStaysBounded('row', 'matches');
  });

  it('does not spend exponentially more time when a row not-matches rule fails a longer value', () => {
    expectActivationStaysBounded('row', 'notMatches');
  });

  it('does not spend exponentially more time when a panel match rule fails a longer value', () => {
    expectActivationStaysBounded('panel', 'matches');
  });

  it('does not spend exponentially more time when a tab match rule fails a longer value', () => {
    expectActivationStaysBounded('tab', 'matches');
  });

  it('does not spend exponentially more time when a multi-value variable fails a match rule', () => {
    expectActivationStaysBounded('row', 'matches', true);
  });
});
