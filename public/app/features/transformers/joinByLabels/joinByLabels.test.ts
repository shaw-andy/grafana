import { lastValueFrom, of } from 'rxjs';

import { toDataFrame, FieldType, type DataFrame, type DataTransformContext, type FetchResponse } from '@grafana/data';
import { type TemplateSrv } from '@grafana/runtime';
import { GraphiteDatasource } from 'app/plugins/datasource/graphite/datasource';

import { getJoinByLabelsTransformer, joinByLabels } from './joinByLabels';

describe('Join by labels', () => {
  it('Simple join', () => {
    const input = [
      toDataFrame({
        fields: [
          { name: 'Time', type: FieldType.time, values: [1, 2] },
          {
            name: 'Value',
            type: FieldType.number,
            config: {
              displayNameFromDS: '111',
            },
            values: [10, 200],
            labels: { what: 'Temp', cluster: 'A', job: 'J1' },
          },
        ],
      }),
      toDataFrame({
        fields: [
          { name: 'Time', type: FieldType.time, values: [1, 2] },
          {
            name: 'Value',
            type: FieldType.number,
            config: {
              displayNameFromDS: '222',
            },
            values: [10, 200],
            labels: { what: 'Temp', cluster: 'B', job: 'J1' },
          },
        ],
      }),
      toDataFrame({
        fields: [
          { name: 'Time', type: FieldType.time, values: [22, 28] },
          {
            name: 'Value',
            type: FieldType.number,
            config: {
              displayNameFromDS: '333',
            },
            values: [22, 77],
            labels: { what: 'Speed', cluster: 'B', job: 'J1' },
          },
        ],
      }),
    ];

    const result = joinByLabels(
      {
        value: 'what',
      },
      input
    );
    expect(result.fields[result.fields.length - 1].config).toMatchInlineSnapshot(`{}`);
    expect(toRowsSnapshow(result)).toMatchInlineSnapshot(`
      {
        "columns": [
          "cluster",
          "job",
          "Temp",
          "Speed",
        ],
        "rows": [
          [
            "A",
            "J1",
            10,
            undefined,
          ],
          [
            "A",
            "J1",
            200,
            undefined,
          ],
          [
            "B",
            "J1",
            10,
            22,
          ],
          [
            "B",
            "J1",
            200,
            77,
          ],
        ],
      }
    `);
  });

  it('Error handling (no labels)', () => {
    const input = [
      toDataFrame({
        fields: [
          { name: 'Time', type: FieldType.time, values: [1, 2] },
          {
            name: 'Value',
            type: FieldType.number,
            values: [10, 200],
          },
        ],
      }),
    ];

    const result = joinByLabels(
      {
        value: 'what',
      },
      input
    );
    expect(result).toMatchInlineSnapshot(`
      {
        "fields": [
          {
            "config": {},
            "name": "Error",
            "type": "string",
            "values": [
              "No labels in result",
            ],
          },
        ],
        "length": 0,
        "meta": {
          "notices": [
            {
              "severity": "error",
              "text": "No labels in result",
            },
          ],
        },
      }
    `);
  });
});

const INHERITED_LABEL_VALUES = ['__proto__', 'constructor', 'toString', 'valueOf', 'isPrototypeOf'] as const;

const transformContext: DataTransformContext = {
  interpolate: (value) => value,
};

function frameFromGraphiteSeries(tags: Record<string, string>, points: Array<[number, number]>): DataFrame {
  const parsed = JSON.parse(
    JSON.stringify({
      target: 'metric',
      datapoints: points,
      tags,
    })
  );
  return toDataFrame(parsed);
}

function frameWithValueLabel(valueLabel: string, values: string[]): DataFrame {
  const parsed = JSON.parse(
    JSON.stringify({
      fields: [
        { name: 'Time', type: FieldType.time, config: {}, values: values.map((_, index) => index + 1) },
        {
          name: 'Value',
          type: FieldType.string,
          config: {},
          values,
          labels: { cluster: 'A', what: valueLabel },
        },
      ],
    })
  );
  return toDataFrame(parsed);
}

async function runJoinByLabels(frames: DataFrame[], value = 'what'): Promise<DataFrame> {
  const info = getJoinByLabelsTransformer();
  const [frame] = await lastValueFrom(of(frames).pipe(info.operator({ value }, transformContext)));
  return frame;
}

describe('Join by labels with inherited property names as label values', () => {
  it.each(INHERITED_LABEL_VALUES)(
    'concatenates every series when the value label is %s',
    async (valueLabel) => {
      const frame = await runJoinByLabels([
        frameWithValueLabel(valueLabel, ['kept']),
        frameWithValueLabel(valueLabel, ['also']),
      ]);

      const cluster = frame.fields.find((field) => field.name === 'cluster');
      const value = frame.fields.find((field) => field.name === valueLabel);
      expect(Array.from(cluster?.values ?? [])).toEqual(['A', 'A']);
      expect(value?.type).toBe(FieldType.string);
      expect(Array.from(value?.values ?? [])).toEqual(['kept', 'also']);
    }
  );

  it.each(INHERITED_LABEL_VALUES)(
    'keeps the other series when one value label is %s',
    async (valueLabel) => {
      const frame = await runJoinByLabels([
        frameFromGraphiteSeries({ cluster: 'A', what: valueLabel }, [[10, 1]]),
        frameFromGraphiteSeries({ cluster: 'A', what: 'Speed' }, [[7, 1]]),
      ]);

      expect(Array.from(frame.fields.find((field) => field.name === 'cluster')?.values ?? [])).toEqual(['A']);
      expect(Array.from(frame.fields.find((field) => field.name === valueLabel)?.values ?? [])).toEqual([10]);
      expect(frame.fields.find((field) => field.name === valueLabel)?.type).toBe(FieldType.number);
      expect(Array.from(frame.fields.find((field) => field.name === 'Speed')?.values ?? [])).toEqual([7]);
    }
  );

  it('joins series after Graphite copies tag values onto fields', async () => {
    const datasource = new GraphiteDatasource(
      {
        id: 1,
        uid: 'graphite',
        type: 'graphite',
        name: 'graphite',
        jsonData: {},
      },
      { replace: (value: string) => value } as unknown as TemplateSrv
    );
    const response = datasource.convertResponseToDataFrames(
      {
        data: {
          series: [
            {
              target: 'cpu refIDA',
              tags: { what: '__proto__', cluster: 'web' },
              datapoints: [[10, 1000]],
            },
            {
              target: 'cpu refIDA',
              tags: { what: '__proto__', cluster: 'web' },
              datapoints: [[20, 2000]],
            },
            {
              target: 'cpu refIDA',
              tags: { what: 'toString', cluster: 'db' },
              datapoints: [[8, 1000]],
            },
          ],
        },
      } as FetchResponse,
      { refIDA: 'A' }
    );

    const frame = await runJoinByLabels(response.data);
    const column = (name: string) => Array.from(frame.fields.find((field) => field.name === name)?.values ?? []);

    expect(column('cluster')).toEqual(['web', 'web', 'db']);
    expect(column('__proto__')).toEqual([10, 20, undefined]);
    expect(column('toString')).toEqual([undefined, undefined, 8]);
    expect(frame.fields.find((field) => field.name === '__proto__')?.type).toBe(FieldType.number);
  });
});

function toRowsSnapshow(frame: DataFrame) {
  const columns = frame.fields.map((f) => f.name);
  const rows = frame.fields[0].values.map((v, idx) => {
    return frame.fields.map((f) => f.values[idx]);
  });
  return {
    columns,
    rows,
  };
}
