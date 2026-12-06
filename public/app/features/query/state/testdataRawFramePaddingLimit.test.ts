import { type DataFrame, type DataQueryRequest, type DataSourceInstanceSettings, FieldType } from '@grafana/data';
import { type TemplateSrv } from '@grafana/runtime';
import { firstValueFrom } from 'rxjs';

import {
  TestDataQueryType,
  type TestDataDataQuery,
} from 'app/plugins/datasource/grafana-testdata-datasource/dataquery';
import { TestDataDataSource } from 'app/plugins/datasource/grafana-testdata-datasource/datasource';

const REAL_COLUMN = [1, 2];
const ATTACKER_LENGTH = 100_000;

function rawFrameDocument(): string {
  return JSON.stringify([
    {
      schema: {
        fields: [
          { name: 'a', type: FieldType.number },
          { name: 'b', type: FieldType.number },
        ],
      },
      data: {
        values: [REAL_COLUMN.slice(), { length: ATTACKER_LENGTH }],
      },
    },
  ]);
}

describe('TestData raw frame scenario', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('does not pad columns when the saved raw frame text contains an object length', async () => {
    const parsedColumns: unknown[][] = [];
    const originalParse = JSON.parse;
    jest.spyOn(JSON, 'parse').mockImplementation((text: string) => {
      const value = originalParse(text) as unknown;
      if (Array.isArray(value)) {
        for (const item of value) {
          const values = (item as { data?: { values?: unknown[] } })?.data?.values;
          if (!Array.isArray(values)) {
            continue;
          }
          for (const column of values) {
            if (Array.isArray(column)) {
              parsedColumns.push(column);
            }
          }
        }
      }
      return value;
    });

    const templateSrv = { replace: (value: string) => value } as TemplateSrv;
    const ds = new TestDataDataSource(
      { uid: 'testdata', type: 'grafana-testdata-datasource', name: 'TestData' } as DataSourceInstanceSettings,
      templateSrv
    );
    const request = {
      targets: [
        {
          refId: 'A',
          scenarioId: TestDataQueryType.RawFrame,
          rawFrameContent: rawFrameDocument(),
        },
      ],
    } as DataQueryRequest<TestDataDataQuery>;

    const response = await firstValueFrom(ds.query(request));

    expect(parsedColumns.length).toBeGreaterThan(0);
    for (const column of parsedColumns) {
      expect(column).toHaveLength(REAL_COLUMN.length);
      expect(column[0]).toBe(1);
      expect(column[1]).toBe(2);
      expect(Object.prototype.hasOwnProperty.call(column, REAL_COLUMN.length)).toBe(false);
    }

    if (response.error) {
      expect(response.data).toEqual([]);
      return;
    }
    const frame = response.data[0] as DataFrame;
    expect(frame.length).toBe(REAL_COLUMN.length);
    for (const field of frame.fields) {
      expect(Array.isArray(field.values)).toBe(true);
      expect(field.values.length).toBeLessThanOrEqual(REAL_COLUMN.length);
    }
    const populated = frame.fields.find((field) => field.values[0] === 1 && field.values[1] === 2);
    expect(populated).toBeDefined();
  });
});
