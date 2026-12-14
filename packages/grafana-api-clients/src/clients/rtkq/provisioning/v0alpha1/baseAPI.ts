import { createApi } from '@reduxjs/toolkit/query/react';

import { getAPIBaseURL } from '../../../../utils/utils';
import { createBaseQuery, type RequestOptions } from '../../createBaseQuery';

export const API_GROUP = 'provisioning.grafana.app' as const;
export const API_VERSION = 'v0alpha1' as const;
export const BASE_URL = getAPIBaseURL(API_GROUP, API_VERSION);

const baseQuery = createBaseQuery({
  baseURL: BASE_URL,
});

export const api = createApi({
  reducerPath: 'provisioningAPIv0alpha1',
  // Repository names and file paths are interpolated into the URL unencoded and often come straight
  // from the page URL. backend_srv makes the request relative to the document base, so a `..` segment
  // would let a crafted link send a credentialed request to any same-origin endpoint.
  baseQuery: async (args: RequestOptions, queryApi, extraOptions) => {
    const result = await baseQuery({ ...args, validatePath: true }, queryApi, extraOptions);
    if (result.error instanceof Error && result.error.name === 'PathValidationError') {
      // Report it like a rejected request so callers handle it as one and the error stays serializable.
      return { error: { status: 400, statusText: 'Bad Request', data: { message: result.error.message } } };
    }
    return result;
  },
  endpoints: () => ({}),
});
