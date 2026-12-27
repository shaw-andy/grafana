import { type DataSourceInstanceSettings } from '@grafana/data';

/**
 * @internal
 */
export interface DataSourceKeyMaps {
  byUid: Record<string, DataSourceInstanceSettings>;
  byName: Record<string, DataSourceInstanceSettings>;
  byId: Record<string, DataSourceInstanceSettings>;
}

/**
 * Resolve a string that may be a data source uid, name, or legacy numeric id.
 *
 * The three namespaces overlap, so one key can match several data sources. When it does, the
 * data source created first (lowest id) keeps the key, so a data source added later can never
 * take over references that already pointed at another one. Built-in and runtime data sources
 * have no database id and are treated as the oldest.
 *
 * @internal
 */
export function resolveDataSourceKey(key: string, maps: DataSourceKeyMaps): DataSourceInstanceSettings | undefined {
  let resolved: DataSourceInstanceSettings | undefined;
  for (const candidate of [maps.byId[key], maps.byName[key], maps.byUid[key]]) {
    if (candidate && (!resolved || creationOrder(candidate) < creationOrder(resolved))) {
      resolved = candidate;
    }
  }
  return resolved;
}

function creationOrder(settings: DataSourceInstanceSettings): number {
  return settings.id !== undefined && settings.id > 0 ? settings.id : 0;
}
