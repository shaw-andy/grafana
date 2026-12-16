// Test seam: the real shared-dependency map pulls the whole Grafana UI into the
// browser bundle. The sandbox escape probes do not use those shared modules.
export const sharedDependenciesMap: Record<string, unknown> = {};
