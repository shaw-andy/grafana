import {
  type DataFrameJSON,
  type FieldConfig,
  type FieldSchema,
  type Labels,
  type QueryResultMeta,
  FieldType,
} from '@grafana/data';

export function newLetterRandomizer(): (v: string) => string {
  const lower = 'abcdefghijklmnopqrstuvwxyz';
  const charactersLength = lower.length;

  const history = new Map<string, string>();
  return (v: string) => {
    const old = history.get(v);
    if (old != null) {
      return old;
    }
    const r = [...v]
      .map((c) => {
        if (/\p{L}/u.test(c)) {
          return lower.charAt(Math.floor(Math.random() * charactersLength));
        }
        return c;
      })
      .join('');
    history.set(v, r);
    return r;
  };
}

export interface Randomize {
  names?: boolean;
  labels?: boolean;
  values?: boolean;
}

// Only structural metadata needed to render the frame is kept. Everything else (executed query,
// custom, notices, stats, paths, search words, ...) is free-form and may reveal the query.
const keepMetaKeys: Array<keyof QueryResultMeta> = [
  'type',
  'typeVersion',
  'dataTopic',
  'preferredVisualisationType',
  'preferredVisualisationPluginId',
  'pathSeparator',
  'timeCompare',
  'limit',
  'json',
  'instant',
  'isCachedResponse',
  'uniqueRowIdFields',
];

function redactMeta(meta: QueryResultMeta): QueryResultMeta {
  const out: Record<string, unknown> = {};
  for (const key of keepMetaKeys) {
    if (meta[key] !== undefined) {
      out[key] = meta[key];
    }
  }
  return out;
}

function redactFieldConfig(config: FieldConfig, rand: (v: string) => string, opts: Randomize): FieldConfig {
  const { links, actions, ...out } = config;
  for (const key of ['displayName', 'displayNameFromDS', 'description', 'path', 'noValue'] as const) {
    const v = out[key];
    if (typeof v === 'string' && v.length) {
      out[key] = rand(v);
    }
  }
  const enumConfig = out.type?.enum;
  if (opts.values && enumConfig) {
    out.type = {
      ...out.type,
      enum: {
        ...enumConfig,
        text: enumConfig.text?.map((v) => rand(String(v))),
        description: enumConfig.description?.map((v) => rand(String(v))),
      },
    };
  }
  return out;
}

export function randomizeData(data: DataFrameJSON[], opts: Randomize): DataFrameJSON[] {
  if (!(opts.labels || opts.names || opts.values)) {
    return data;
  }

  const keepNames = new Set(['time', 'value', 'exemplar', 'traceid', 'id', 'uid', 'uuid', '__name__', 'le', 'name']);
  const rand = newLetterRandomizer();
  return data.map((s) => {
    let { schema, data } = s;
    if (schema) {
      // meta and field config are shared with the live panel data, so copy instead of mutating them
      schema = {
        ...schema,
        ...(schema.meta && { meta: redactMeta(schema.meta) }),
        name: schema.name?.length ? rand(schema.name) : schema.name,
        fields: schema.fields.map(
          (f): FieldSchema => ({
            ...f,
            config: f.config ? redactFieldConfig(f.config, rand, opts) : f.config,
          })
        ),
      };
    }
    if (schema && data) {
      data = { ...data, values: [...data.values] };
      if (opts.labels) {
        for (const f of schema.fields) {
          if (f.labels) {
            const labels: Labels = {};
            for (const [key, value] of Object.entries(f.labels)) {
              labels[key] = rand(value);
            }
            f.labels = labels;
          }
        }
      }
      if (opts.names) {
        for (const f of schema.fields) {
          if (f.name?.length && !keepNames.has(f.name.toLowerCase())) {
            f.name = rand(f.name);
          }
        }
      }

      // Change values
      if (opts.values) {
        schema.fields.forEach((f, idx) => {
          if (f.type === FieldType.string && data) {
            const v = data.values[idx].map((v) => rand(String(v)));
            data.values[idx] = v;
          }
        });
      }
    }
    return { schema, data };
  });
}
