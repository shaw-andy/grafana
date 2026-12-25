import { generatedAPI } from '@grafana/api-clients/rtkq/iam/v0alpha1';

import { encodePathSegment } from '../../encodePathSegment';

export const iamAPIv0alpha1 = generatedAPI.enhanceEndpoints({
  endpoints: {
    getTeam: (endpointDefinition) => {
      const originalQuery = endpointDefinition.query;
      if (!originalQuery) {
        return;
      }
      // Team names can come from stored data such as folder owner references.
      endpointDefinition.query = (queryArg) => ({
        ...originalQuery({ ...queryArg, name: encodePathSegment(queryArg.name) }),
        validatePath: true,
      });
    },
  },
});

// eslint-disable-next-line no-barrel-files/no-barrel-files
export * from '@grafana/api-clients/rtkq/iam/v0alpha1';
