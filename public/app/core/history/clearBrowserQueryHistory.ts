import { deleteDB } from 'idb';

import { store } from '@grafana/data';

import { getQueryHistoryDBName, LEGACY_DB_NAME } from './RichHistoryIndexedDBStorage';
import { getRichHistoryKey, RICH_HISTORY_KEY } from './RichHistoryLocalStorage';

const LEGACY_DATASOURCE_HISTORY_PREFIX = 'grafana.explore.history.';

export function getQueryHistoryUserKey(user: { uid?: string; id?: number }): string {
  return user.uid || String(user.id ?? 0);
}

/**
 * Removes the signed-out user's query history from this browser, together with history stored
 * by earlier versions under keys shared by every user, so the next user cannot read any of it.
 */
export function clearBrowserQueryHistory(userKey: string) {
  store.delete(getRichHistoryKey(userKey));
  store.delete(RICH_HISTORY_KEY);

  try {
    // eslint-disable-next-line
    const ls = window.localStorage;
    const legacyKeys: string[] = [];
    for (let i = 0; i < ls.length; i++) {
      const key = ls.key(i);
      if (key?.startsWith(LEGACY_DATASOURCE_HISTORY_PREFIX)) {
        legacyKeys.push(key);
      }
    }
    legacyKeys.forEach((key) => store.delete(key));
  } catch (error) {
    console.error('Failed to clear legacy query history', error);
  }

  if (typeof indexedDB === 'undefined') {
    return Promise.resolve();
  }
  return Promise.all(
    [getQueryHistoryDBName(userKey), LEGACY_DB_NAME].map((name) =>
      deleteDB(name).catch((error) => console.error('Failed to delete query history database', error))
    )
  ).then(() => undefined);
}
