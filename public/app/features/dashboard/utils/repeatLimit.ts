import { t } from '@grafana/i18n';

/**
 * Each repeat value clones the repeated row, tab or panel together with everything inside it,
 * so a variable with a very large value list (for example All on a big query result) would
 * otherwise make every viewer's browser build that many copies. Repeats nested in repeated
 * rows or tabs share this limit: the copies made by the repeats around an object and by its
 * own repeat multiply, and their product stays within it.
 */
export const MAX_REPEAT_VALUES = 50;

export interface LimitedRepeatValues<T> {
  values: T[];
  omittedCount: number;
}

export function limitRepeatValues<T>(values: T[], limit = MAX_REPEAT_VALUES): LimitedRepeatValues<T> {
  return {
    values: values.slice(0, limit),
    omittedCount: Math.max(values.length - limit, 0),
  };
}

/** How many values a repeat may use when the repeats around it already make `enclosingCopies` copies */
export function getNestedRepeatLimit(enclosingCopies: number): number {
  return Math.max(1, Math.floor(MAX_REPEAT_VALUES / Math.max(enclosingCopies, 1)));
}

export function getRepeatLimitMessage(variableName: string, omittedCount: number): string | undefined {
  if (omittedCount <= 0) {
    return undefined;
  }

  return t(
    'dashboard.repeat-limit.message',
    'Repeating by {{variableName}} shows the first {{maxValues}} values. {{omittedCount}} more values were not rendered.',
    { variableName, maxValues: MAX_REPEAT_VALUES, omittedCount }
  );
}
