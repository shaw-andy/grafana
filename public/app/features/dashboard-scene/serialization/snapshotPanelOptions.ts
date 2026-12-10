import { cloneDeep } from 'lodash';

import { type FieldConfigSource } from '@grafana/data';

type UnknownRecord = Record<string, unknown>;

function isRecord(value: unknown): value is UnknownRecord {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function stripCanvasElementRequests(element: unknown) {
  if (!isRecord(element)) {
    return;
  }

  // Button `config.api` and element `actions` hold the method, URL, headers, query and body that a
  // click sends with the viewer's session. Snapshots are readable by anyone with the link.
  if (isRecord(element.config)) {
    delete element.config.api;
  }
  delete element.actions;

  if (Array.isArray(element.elements)) {
    element.elements.forEach(stripCanvasElementRequests);
  }
}

/**
 * Returns a copy of panel options without saved HTTP requests (canvas button API calls and element actions),
 * so that a published snapshot cannot replay them from a viewer's browser.
 */
export function removeRequestsFromSnapshotOptions<T>(options: T): T {
  if (!isRecord(options)) {
    return options;
  }

  const result = cloneDeep(options);
  stripCanvasElementRequests(result.root);
  return result;
}

/**
 * Returns a copy of a field config without data actions, which can send saved HTTP requests.
 */
export function removeRequestsFromSnapshotFieldConfig<T extends Partial<FieldConfigSource> | undefined>(
  fieldConfig: T
): T {
  if (!fieldConfig) {
    return fieldConfig;
  }

  const result = cloneDeep(fieldConfig);
  if (result.defaults) {
    delete result.defaults.actions;
  }
  if (Array.isArray(result.overrides)) {
    result.overrides = result.overrides.map((override) => ({
      ...override,
      properties: (override.properties ?? []).filter((property) => property.id !== 'actions'),
    }));
  }
  return result;
}
