import { contextSrv } from 'app/core/services/context_srv';

import { buildDashboardClipboardKey } from './dashboardClipboard';

/**
 * Returns the local storage key for a copied dashboard item (panel, row or tab) owned by the signed-in user.
 */
export function getDashboardClipboardKey(baseKey: string): string {
  return buildDashboardClipboardKey(baseKey, contextSrv.user.id);
}
