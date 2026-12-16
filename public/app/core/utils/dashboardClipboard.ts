import { store } from '@grafana/data';
import { LS_PANEL_COPY_KEY, LS_ROW_COPY_KEY, LS_TAB_COPY_KEY } from 'app/core/constants';

const DASHBOARD_CLIPBOARD_BASE_KEYS = [LS_PANEL_COPY_KEY, LS_ROW_COPY_KEY, LS_TAB_COPY_KEY];

export function buildDashboardClipboardKey(baseKey: string, userId: number): string {
  return `${baseKey}:${userId}`;
}

function isDashboardClipboardKey(key: string): boolean {
  return DASHBOARD_CLIPBOARD_BASE_KEYS.some((base) => key === base || key.startsWith(`${base}:`));
}

/**
 * Copied panels, rows and tabs contain query targets, so they must not survive into another
 * user's session on the same browser. Removes every copied item except the ones owned by `keepUserId`.
 */
export function clearDashboardClipboard(keepUserId?: number) {
  let storage: Storage;
  try {
    // eslint-disable-next-line @grafana/no-direct-local-storage-access
    storage = window.localStorage;
  } catch {
    return;
  }

  const keep = new Set(
    keepUserId === undefined
      ? []
      : DASHBOARD_CLIPBOARD_BASE_KEYS.map((base) => buildDashboardClipboardKey(base, keepUserId))
  );

  const toDelete: string[] = [];
  for (let i = 0; i < storage.length; i++) {
    const key = storage.key(i);
    if (key && !keep.has(key) && isDashboardClipboardKey(key)) {
      toDelete.push(key);
    }
  }

  toDelete.forEach((key) => store.delete(key));
}
