import { store } from '@grafana/data';
import { contextSrv } from 'app/core/services/context_srv';

const STORAGE_PREFIX = 'grafana.recentQueries.filterDefaults';

export type FilterDefaultsOwner = {
  userId: number;
  orgId: number;
};

type StoredFilterDefaults<T> = FilterDefaultsOwner & {
  filters: Partial<T>;
};

export function getFilterDefaultsOwner(): FilterDefaultsOwner {
  return { userId: contextSrv.user.id, orgId: contextSrv.user.orgId };
}

function storageKey(namespace: string, owner: FilterDefaultsOwner): string {
  return `${STORAGE_PREFIX}.${namespace}.${owner.orgId}.${owner.userId}`;
}

function isOwnedBy(value: unknown, owner: FilterDefaultsOwner): value is StoredFilterDefaults<unknown> {
  if (typeof value !== 'object' || value === null || !('filters' in value)) {
    return false;
  }
  return (
    'userId' in value &&
    value.userId === owner.userId &&
    'orgId' in value &&
    value.orgId === owner.orgId &&
    typeof value.filters === 'object' &&
    value.filters !== null
  );
}

export function getStoredFilterDefaults<T>(
  namespace: string,
  owner: FilterDefaultsOwner = getFilterDefaultsOwner()
): Partial<T> {
  // Entries written before keys were scoped to a user can belong to anyone who used this browser.
  store.delete(`${STORAGE_PREFIX}.${namespace}`);

  const key = storageKey(namespace, owner);
  try {
    const raw = store.get(key);
    if (!raw) {
      return {};
    }
    const parsed: unknown = JSON.parse(raw);
    if (!isOwnedBy(parsed, owner)) {
      store.delete(key);
      return {};
    }
    // eslint-disable-next-line @typescript-eslint/consistent-type-assertions
    return parsed.filters as Partial<T>;
  } catch {
    return {};
  }
}

export function storeFilterDefaults<T>(
  namespace: string,
  filters: T,
  owner: FilterDefaultsOwner = getFilterDefaultsOwner()
): void {
  const value: StoredFilterDefaults<T> = { ...owner, filters };
  store.set(storageKey(namespace, owner), JSON.stringify(value));
}

/** Removes every user's remembered recent-query filters from this browser. */
export function clearAllFilterDefaults(): void {
  const prefix = `${STORAGE_PREFIX}.`;
  for (const key of Object.keys(store.all(prefix))) {
    store.delete(`${prefix}${key}`);
  }
}
