import { AppEvents } from '@grafana/data';
import { t } from '@grafana/i18n';
import { appEvents } from 'app/core/app_events';

/**
 * Maximum number of items (the source plus its clones) a single repeat may create.
 * Variable options come from saved dashboards and data source queries, so without a cap
 * a repeat set to All can allocate one panel, row or tab per option and hang the viewer's browser.
 */
export const MAX_REPEAT_ITEMS = 100;

/**
 * Maximum number of panels that nested repeats (for example a repeated row containing a repeated panel)
 * may create together. Each level is also capped at MAX_REPEAT_ITEMS, so a single level of nesting
 * never reaches this limit; it only bounds deeper nesting, where the per-level caps would multiply.
 */
export const MAX_NESTED_REPEAT_ITEMS = MAX_REPEAT_ITEMS * MAX_REPEAT_ITEMS;

export function notifyRepeatLimitExceeded(variableName: string, valueCount: number, limit = MAX_REPEAT_ITEMS) {
  appEvents.emit(AppEvents.alertWarning, [
    t('dashboard.repeat-limit.title', 'Repeat limit reached'),
    t(
      'dashboard.repeat-limit.text',
      'Variable "{{variableName}}" has {{valueCount}} values, but this repeat is limited to {{limit}}. Only the first {{limit}} repeats are shown.',
      { variableName, valueCount, limit }
    ),
  ]);
}
