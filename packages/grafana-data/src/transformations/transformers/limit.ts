import { map } from 'rxjs/operators';

import { type DataTransformerInfo } from '../../types/transformations';

import { DataTransformerID } from './ids';

export interface LimitTransformerOptions {
  limitField?: number | string;
}

const DEFAULT_LIMIT_FIELD = 10;

export const limitTransformer: DataTransformerInfo<LimitTransformerOptions> = {
  id: DataTransformerID.limit,
  name: 'Limit',
  description: 'Limit the number of items to the top N',
  defaultOptions: {
    limitField: DEFAULT_LIMIT_FIELD,
  },

  operator: (options, ctx) => (source) =>
    source.pipe(
      map((data) => {
        let limit = DEFAULT_LIMIT_FIELD;
        if (options.limitField !== undefined) {
          if (typeof options.limitField === 'string') {
            limit = parseInt(options.limitField, 10);
          } else {
            limit = options.limitField;
          }
        }

        if (!Number.isFinite(limit)) {
          return data;
        }

        return data.map((frame) => {
          const keep = Math.min(Math.trunc(Math.abs(limit)), frame.length);
          if (keep >= frame.length) {
            return frame;
          }

          const fields = frame.fields.map((f) => {
            const end = f.values.length;
            return {
              ...f,
              // Clear cached field calculations since applying a limit changes the dataset
              // and previously computed stats (min, max, mean, etc.) are no longer valid
              state: {
                ...f.state,
                calcs: undefined,
              },
              values: limit >= 0 ? f.values.slice(0, keep) : f.values.slice(Math.max(end - keep, 0), end),
            };
          });

          return {
            ...frame,
            fields,
            // Downstream steps iterate and allocate by frame length, so it must match the kept values
            length: fields.length ? fields[0].values.length : keep,
          };
        });
      })
    ),
};
