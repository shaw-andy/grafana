import { type BaseQueryFn } from '@reduxjs/toolkit/query';
import { createApi } from '@reduxjs/toolkit/query/react';

import { getAPINamespace } from '../../../../utils/utils';
import { createBaseQuery, type RequestOptions } from '../../createBaseQuery';

export const API_GROUP = 'dashboard.grafana.app' as const;
export const API_VERSION = 'v0alpha1' as const;
export const BASE_URL = `/apis/${API_GROUP}/${API_VERSION}/namespaces/${getAPINamespace()}`;

// The public snapshot view is the only flow reachable by anonymous callers, who report
// `org-0` as their namespace. `org-0` is rejected by the apiserver (ParseNamespace requires
// orgID >= 1), so route just those read-by-key endpoints to `default`. The namespace is only
// a routing placeholder here — snapshot GET looks up by global key and ignores it — so any
// valid namespace works. Every other endpoint stays on the caller's real namespace.
const PUBLIC_SNAPSHOT_VIEW_ENDPOINTS = new Set(['getSnapshot', 'getSnapshotDashboard']);
const DEFAULT_NAMESPACE_BASE_URL = `/apis/${API_GROUP}/${API_VERSION}/namespaces/default`;
const defaultBaseQuery = createBaseQuery({ baseURL: BASE_URL });
const snapshotBaseQuery = createBaseQuery({ baseURL: DEFAULT_NAMESPACE_BASE_URL });

// Snapshot keys reach these endpoints from the page URL and from external snapshot servers.
const SNAPSHOT_BY_KEY_ENDPOINTS = new Set([
  'getSnapshot',
  'getSnapshotDashboard',
  'getSnapshotDeletekey',
  'deleteSnapshot',
  'deleteWithKey',
]);

// encodeURIComponent leaves `.` and `..` untouched, and the browser still resolves those as
// relative segments, so they are rejected before the request is built.
function hasDotSegment(url: string): boolean {
  return url
    .split('?')[0]
    .split('/')
    .some((segment) => {
      const dots = segment.replace(/%2e/gi, '.');
      return dots === '.' || dots === '..';
    });
}

const baseQuery: BaseQueryFn<RequestOptions> = (args, api, extraOptions) => {
  let requestOptions = args;
  if (SNAPSHOT_BY_KEY_ENDPOINTS.has(api.endpoint)) {
    if (hasDotSegment(args.url)) {
      return { error: new Error('Invalid snapshot key') };
    }
    requestOptions = { ...args, validatePath: true };
  }
  if (getAPINamespace() === 'org-0' && PUBLIC_SNAPSHOT_VIEW_ENDPOINTS.has(api.endpoint)) {
    return snapshotBaseQuery(requestOptions, api, extraOptions);
  }
  return defaultBaseQuery(requestOptions, api, extraOptions);
};

export const api = createApi({
  reducerPath: 'dashboardAPIv0alpha1',
  baseQuery,
  endpoints: () => ({}),
});
