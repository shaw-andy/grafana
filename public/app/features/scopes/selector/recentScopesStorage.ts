import { type Scope, type Store } from '@grafana/data';
import { config } from '@grafana/runtime';

export const RECENT_SCOPES_KEY = 'grafana.scopes.recent';
export const RECENT_SCOPES_CHANGED_EVENT = 'grafana.scopes.recent-changed';
export const RECENT_SCOPES_MAX = 4;

export interface StoredRecentScopeSet {
  scopeIds: string[];
  scopeNodeId?: string;
  version: string;
}

// Local storage is shared by everyone using the same browser profile, so recent scopes are
// stored per organization and user to keep them from showing up in another session.
export function getRecentScopesKey(): string | undefined {
  const user = config.bootData?.user;
  const userKey = user?.isSignedIn ? user.uid || (user.id ? String(user.id) : '') : 'anonymous';
  if (!userKey || !user?.orgId) {
    return undefined;
  }
  return `${RECENT_SCOPES_KEY}.${user.orgId}.${userKey}`;
}

export function readStoredRecentScopes(store: Store): StoredRecentScopeSet[] {
  const key = getRecentScopesKey();
  if (!key) {
    return [];
  }

  let parsed: unknown;
  try {
    const content = store.get(key);
    parsed = JSON.parse(content || '[]');
  } catch {
    return [];
  }

  if (!Array.isArray(parsed)) {
    return [];
  }

  const currentVersion = config.buildInfo.version;
  const result: StoredRecentScopeSet[] = [];

  for (const entry of parsed) {
    if (
      typeof entry !== 'object' ||
      entry === null ||
      !Array.isArray(entry.scopeIds) ||
      !entry.scopeIds.every((id: unknown) => typeof id === 'string') ||
      entry.scopeIds.length === 0
    ) {
      continue;
    }

    const cleaned: StoredRecentScopeSet = { scopeIds: entry.scopeIds, version: entry.version ?? '' };

    // Strip stale scopeNodeId if version doesn't match current build
    if (entry.scopeNodeId && entry.version === currentVersion) {
      cleaned.scopeNodeId = entry.scopeNodeId;
    }

    result.push(cleaned);
  }

  return result;
}

export function writeRecentScope(store: Store, scopes: Scope[], scopeNodeId?: string): void {
  const key = getRecentScopesKey();
  if (scopes.length === 0 || !key) {
    return;
  }

  const scopeIds = scopes.map((s) => s.metadata.name);
  const hasDefaultPath = (scopes[0]?.spec.defaultPath?.length ?? 0) > 0;
  const version = config.buildInfo.version;

  const entry: StoredRecentScopeSet = { scopeIds, version };
  // Only store scopeNodeId when the scope lacks a defaultPath (it's the fallback navigation method)
  if (!hasDefaultPath && scopeNodeId) {
    entry.scopeNodeId = scopeNodeId;
  }

  const fingerprint = [...scopeIds].sort().join(',');
  const current = readStoredRecentScopes(store).filter((e) => [...e.scopeIds].sort().join(',') !== fingerprint);
  const updated = [entry, ...current].slice(0, RECENT_SCOPES_MAX);

  try {
    store.set(key, JSON.stringify(updated));
  } catch (e) {
    if (e instanceof DOMException && e.name === 'QuotaExceededError' && updated.length > 1) {
      // Retry once with the oldest entry dropped to reclaim space
      try {
        store.set(key, JSON.stringify(updated.slice(0, -1)));
      } catch {
        return;
      }
    } else {
      // Storage unavailable (e.g. SecurityError in sandboxed iframes) — silently skip
      return;
    }
  }
  // Dispatch outside the try so a throwing event listener isn't silently swallowed
  window.dispatchEvent(new Event(RECENT_SCOPES_CHANGED_EVENT));
}

export function clearRecentScopes(store: Store): void {
  const key = getRecentScopesKey();
  try {
    // Also drop the unscoped entry written by earlier versions
    store.delete(RECENT_SCOPES_KEY);
    if (key) {
      store.delete(key);
    }
  } catch {
    return;
  }
  window.dispatchEvent(new Event(RECENT_SCOPES_CHANGED_EVENT));
}
