const PROMETHEUS_LABEL_NAME = /^[a-zA-Z_][a-zA-Z0-9_]*$/;

/**
 * Whether `name` can be written unquoted as a label name in PromQL, e.g. in a `by (...)` clause or a
 * selector matcher. Label keys from the page address must pass this before they are interpolated
 * into a query.
 */
export function isPrometheusLabelName(name: string): boolean {
  return PROMETHEUS_LABEL_NAME.test(name);
}
