import { type BaseVariableModel, DataLinkBuiltInVars } from '@grafana/data';
import { t } from '@grafana/i18n';
import { type Graph } from 'app/core/utils/dag';
import { mapSet } from 'app/core/utils/set';
import { stringifyPanelModel } from 'app/features/dashboard/state/PanelModel';

import { safeStringifyValue } from '../../../core/utils/explore';
import { type DashboardModel } from '../../dashboard/state/DashboardModel';
import { PanelModel } from '../../dashboard/state/PanelModel';
import { variableAdapters } from '../adapters';
import { isAdHoc } from '../guard';
import { containsVariable, variableRegex, variableRegexExec } from '../utils';

import {
  type GraphEdge,
  type GraphNode,
  type UsagesToNetwork,
  type VariableUsages,
  type VariableUsageTree,
} from './types';

export const createDependencyNodes = (variables: BaseVariableModel[]): GraphNode[] => {
  const nodes: GraphNode[] = [];

  for (const variable of variables) {
    nodes.push({ id: variable.id, label: `${variable.id}` });
  }

  return nodes;
};

export const filterNodesWithDependencies = (nodes: GraphNode[], edges: GraphEdge[]): GraphNode[] => {
  return nodes.filter((node) => edges.some((edge) => edge.from === node.id || edge.to === node.id));
};

export const createDependencyEdges = (variables: BaseVariableModel[]): GraphEdge[] => {
  const edges: GraphEdge[] = [];

  for (const variable of variables) {
    for (const other of variables) {
      if (variable === other) {
        continue;
      }

      const dependsOn = variableAdapters.get(variable.type).dependsOn(variable, other);

      if (dependsOn) {
        edges.push({ from: variable.id, to: other.id });
      }
    }
  }

  return edges;
};

export function getVariableName(expression: string) {
  const match = variableRegexExec(expression);
  if (!match) {
    return undefined;
  }
  const variableName = match.slice(1).find((match) => match !== undefined);

  // ignore variables that match inherited object prop names
  if (variableName! in {}) {
    return undefined;
  }

  return variableName;
}

export const getUnknownVariableStrings = (variables: BaseVariableModel[], model: DashboardModel) => {
  variableRegex.lastIndex = 0;
  const unknownVariableNames: string[] = [];
  const modelAsString = safeStringifyValue(model, 2);
  const matches = modelAsString.match(variableRegex);

  if (!matches) {
    return unknownVariableNames;
  }

  for (const match of matches) {
    if (!match) {
      continue;
    }

    if (match.indexOf('$__') !== -1) {
      // ignore builtin variables
      continue;
    }

    if (match.indexOf('${__') !== -1) {
      // ignore builtin variables
      continue;
    }

    if (match.indexOf('$hashKey') !== -1) {
      // ignore Angular props
      continue;
    }

    const variableName = getVariableName(match);

    if (variables.some((variable) => variable.id === variableName)) {
      // ignore defined variables
      continue;
    }

    if (unknownVariableNames.find((name) => name === variableName)) {
      continue;
    }

    if (variableName) {
      unknownVariableNames.push(variableName);
    }
  }

  return unknownVariableNames;
};

const validVariableNames: Record<string, RegExp[]> = {
  alias: [/^m$/, /^measurement$/, /^col$/, /^tag_(\w+|\d+)$/],
  query: [/^timeFilter$/],
};

// Dashboard models are user-supplied, so walks over them and over the usage trees built from them are
// bounded to keep the variables settings page responsive. Past these limits results are partial.
export const MAX_USAGE_WALK_DEPTH = 64;
export const MAX_USAGE_WALK_NODES = 500_000;
export const MAX_USAGE_TREE_NODES = 10_000;

export interface UsageWalkBudget {
  remaining: number;
}

export const createUsageWalkBudget = (): UsageWalkBudget => ({ remaining: MAX_USAGE_WALK_NODES });

/**
 * Returns the parts of `parent.value` that reference `variableId`. Pass the same `budget` to every call
 * made for one dashboard so the total work stays bounded regardless of the number of variables.
 */
export const getPropsWithVariable = (
  variableId: string,
  parent: { key: string; value: any },
  result: any,
  budget: UsageWalkBudget = createUsageWalkBudget()
) => {
  const props = collectPropsWithVariable(variableId, parent, budget, 0);

  if (Object.keys(props).length) {
    return { ...result, ...props };
  }

  return result;
};

function collectPropsWithVariable(
  variableId: string,
  parent: { key: string; value: object },
  budget: UsageWalkBudget,
  depth: number
): Record<string, unknown> {
  const stringValues: Record<string, string> = Object.create(null);
  const objectValues: Record<string, object> = Object.create(null);

  for (const [key, value] of Object.entries(parent.value)) {
    if (budget.remaining <= 0) {
      break;
    }
    budget.remaining--;

    if (value && typeof value === 'string') {
      const isValidName = Object.prototype.hasOwnProperty.call(validVariableNames, key)
        ? validVariableNames[key].find((regex: RegExp) => regex.test(variableId))
        : undefined;

      let hasVariable = containsVariable(value, variableId);
      if (key === 'repeat' && value === variableId) {
        // repeat stores value without variable format
        hasVariable = true;
      }

      if (!isValidName && hasVariable) {
        stringValues[key] = value;
      }
      continue;
    }

    if (value && typeof value === 'object' && depth < MAX_USAGE_WALK_DEPTH) {
      const newResult = collectPropsWithVariable(variableId, { key, value }, budget, depth + 1);

      if (Object.keys(newResult).length) {
        let id = value.title || value.name || value.id || key;
        if (Array.isArray(parent.value) && parent.key === 'panels') {
          id = `${id}[${value.id}]`;
        }

        objectValues[id] = newResult;
      }
    }
  }

  return { ...stringValues, ...objectValues };
}

export const createUsagesNetwork = (
  variables: BaseVariableModel[],
  dashboard: DashboardModel | null
): VariableUsages => {
  if (!dashboard) {
    return { unUsed: [], usages: [] };
  }

  const unUsed: BaseVariableModel[] = [];
  let usages: VariableUsageTree[] = [];
  const model = dashboard.getSaveModelCloneOld();
  const budget = createUsageWalkBudget();

  for (const variable of variables) {
    const variableId = variable.id;
    const props = getPropsWithVariable(variableId, { key: 'model', value: model }, {}, budget);
    if (!Object.keys(props).length && !isAdHoc(variable)) {
      unUsed.push(variable);
    }

    if (Object.keys(props).length) {
      usages.push({ variable, tree: props });
    }
  }

  return { unUsed, usages };
};

export async function getUnknownsNetwork(
  variables: BaseVariableModel[],
  dashboard: DashboardModel | null
): Promise<UsagesToNetwork[]> {
  return new Promise((resolve, reject) => {
    // can be an expensive call so we avoid blocking the main thread
    setTimeout(() => {
      try {
        const unknowns = createUnknownsNetwork(variables, dashboard);
        resolve(transformUsagesToNetwork(unknowns));
      } catch (e) {
        reject(e);
      }
    }, 200);
  });
}

function createUnknownsNetwork(variables: BaseVariableModel[], dashboard: DashboardModel | null): VariableUsageTree[] {
  if (!dashboard) {
    return [];
  }

  let unknown: VariableUsageTree[] = [];
  const model = dashboard.getSaveModelCloneOld();

  const unknownVariables = getUnknownVariableStrings(variables, model);
  const budget = createUsageWalkBudget();
  for (const unknownVariable of unknownVariables) {
    const props = getPropsWithVariable(unknownVariable, { key: 'model', value: model }, {}, budget);
    if (Object.keys(props).length) {
      const variable = { id: unknownVariable, name: unknownVariable } as unknown as BaseVariableModel;
      unknown.push({ variable, tree: props });
    }
  }

  return unknown;
}

/*
  getAllAffectedPanelIdsForVariableChange is a function that extracts all the panel ids that are affected by a single variable
  change. It will traverse all chained variables to identify all cascading changes too.

  This is done entirely by parsing the current dashboard json and doesn't take under consideration a user cancelling
  a variable query or any faulty variable queries.

  This doesn't take circular dependencies in consideration.
 */

export function getAllAffectedPanelIdsForVariableChange(
  variableIds: string[],
  variableGraph: Graph,
  panelsByVar: Record<string, Set<number>>
): Set<number> {
  const allDependencies = mapSet(variableGraph.descendants(variableIds), (n) => n.name);
  allDependencies.add(DataLinkBuiltInVars.includeVars);
  for (const id of variableIds) {
    allDependencies.add(id);
  }

  const affectedPanelIds = getDependentPanels([...allDependencies], panelsByVar);
  return affectedPanelIds;
}

// Return an array of panel IDs depending on variables
export function getDependentPanels(variables: string[], panelsByVarUsage: Record<string, Set<number>>) {
  const thePanels: number[] = [];
  for (const varId of variables) {
    if (panelsByVarUsage[varId]) {
      thePanels.push(...panelsByVarUsage[varId]);
    }
  }

  return new Set(thePanels);
}

export const traverseTree = (
  usage: UsagesToNetwork,
  parent: { id: string; value: any },
  depth = 0
): UsagesToNetwork => {
  const { id, value } = parent;
  const { nodes, edges } = usage;

  if (nodes.length >= MAX_USAGE_TREE_NODES) {
    return usage;
  }

  if (value && typeof value === 'string') {
    const leafId = `${parent.id}-${value}`;
    nodes.push({ id: leafId, label: value });
    edges.push({ from: leafId, to: id });

    return usage;
  }

  if (value && typeof value === 'object' && depth < MAX_USAGE_WALK_DEPTH) {
    const keys = Object.keys(value);
    for (const key of keys) {
      if (nodes.length >= MAX_USAGE_TREE_NODES) {
        break;
      }
      const leafId = `${parent.id}-${key}`;
      nodes.push({ id: leafId, label: key });
      edges.push({ from: leafId, to: id });
      usage = traverseTree(usage, { id: leafId, value: value[key] }, depth + 1);
    }

    return usage;
  }

  return usage;
};

export const transformUsagesToNetwork = (usages: VariableUsageTree[]): UsagesToNetwork[] => {
  const results: UsagesToNetwork[] = [];

  for (const usage of usages) {
    const { variable, tree } = usage;
    const result: UsagesToNetwork = {
      variable,
      nodes: [
        { id: 'dashboard', label: t('variables.transform-usages-to-network.result.label.dashboard', 'dashboard') },
      ],
      edges: [],
      showGraph: false,
    };
    results.push(traverseTree(result, { id: 'dashboard', value: tree }));
  }

  return results;
};

export const countLeaves = (
  object: object,
  budget: UsageWalkBudget = { remaining: MAX_USAGE_TREE_NODES },
  depth = 0
): number => {
  let count = 0;

  for (const value of Object.values(object)) {
    if (budget.remaining <= 0) {
      break;
    }
    budget.remaining--;

    if (typeof value !== 'object') {
      count++;
    } else if (value && depth < MAX_USAGE_WALK_DEPTH) {
      count += countLeaves(value, budget, depth + 1);
    }
  }

  return count;
};

export const getVariableUsages = (variableId: string, usages: VariableUsageTree[]): number => {
  const usage = usages.find((usage) => usage.variable.id === variableId);
  if (!usage) {
    return 0;
  }

  return countLeaves(usage.tree);
};

export function flattenPanels(panels: PanelModel[]): PanelModel[] {
  const result: PanelModel[] = [];

  for (const panel of panels) {
    result.push(panel);
    if (panel.panels?.length) {
      result.push(...flattenPanels(panel.panels.map((p: PanelModel) => new PanelModel(p))));
    }
  }

  return result;
}

// Accepts an array of panel models, and returns an array of panel IDs paired with
// the names of any template variables found
export function getPanelVars(panels: PanelModel[]) {
  const panelsByVar: Record<string, Set<number>> = {};
  for (const p of panels) {
    const jsonString = stringifyPanelModel(p);
    const repeats = [...jsonString.matchAll(/"repeat":"([^"]+)"/g)].map((m) => m[1]);
    const varRegexMatches = jsonString.match(variableRegex)?.map((m) => getVariableName(m)) ?? [];
    const varNames = [...repeats, ...varRegexMatches];
    for (const varName of varNames) {
      if (varName! in panelsByVar) {
        panelsByVar[varName!].add(p.id);
      } else {
        panelsByVar[varName!] = new Set([p.id]);
      }
    }
  }

  return panelsByVar;
}
