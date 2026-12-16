// Matches the row limit the backend applies to its generated logs and predictable series.
export const MAX_GENERATED_ROWS = 10_000;

export const MAX_STREAMING_BANDS = 100;

/**
 * Counts on a saved query come from dashboard JSON and drive loops that run in every viewer's browser,
 * so they can be any value (strings, huge numbers, NaN) and must be bounded before use.
 */
export function clampCount(value: unknown, fallback: number, max = MAX_GENERATED_ROWS): number {
  const count = Math.floor(Number(value));
  if (!Number.isFinite(count)) {
    return Math.min(fallback, max);
  }
  return Math.min(Math.max(count, 0), max);
}
