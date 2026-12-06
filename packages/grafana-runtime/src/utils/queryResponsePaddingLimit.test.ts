import { FieldType, type DataFrameJSON } from '@grafana/data';

import { type BackendDataSourceResponse, toDataQueryResponse } from './queryResponse';

const REAL_COLUMN = [1, 2];
const ATTACKER_LENGTH = 100_000;

function responseWithFrame(): { body: { data: BackendDataSourceResponse }; realColumn: unknown[] } {
  const dto = JSON.parse(
    JSON.stringify({
      schema: {
        refId: 'A',
        fields: [
          { name: 'a', type: FieldType.number },
          { name: 'b', type: FieldType.number },
        ],
      },
      data: {
        values: [REAL_COLUMN.slice(), { length: ATTACKER_LENGTH }],
      },
    })
  ) as DataFrameJSON;
  return {
    realColumn: dto.data!.values[0] as unknown[],
    body: {
      data: {
        results: {
          A: { frames: [dto] },
        },
      },
    },
  };
}

describe('backend query responses with a non-array field length', () => {
  it('does not pad columns when a frame values entry is a plain object', () => {
    const { body, realColumn } = responseWithFrame();
    let error: unknown;
    let data: Array<{ length?: number; fields?: Array<{ values: unknown[] }> }> = [];
    try {
      data = toDataQueryResponse(body).data;
    } catch (err) {
      error = err;
    }

    expect(realColumn).toHaveLength(REAL_COLUMN.length);
    expect(realColumn[0]).toBe(1);
    expect(realColumn[1]).toBe(2);
    expect(Object.prototype.hasOwnProperty.call(realColumn, REAL_COLUMN.length)).toBe(false);

    if (data.length > 0) {
      expect(data[0].length).toBe(REAL_COLUMN.length);
      const fields = data[0].fields ?? [];
      for (const field of fields) {
        expect(Array.isArray(field.values)).toBe(true);
        expect(field.values.length).toBeLessThanOrEqual(REAL_COLUMN.length);
      }
      expect(fields.some((field) => field.values[0] === 1 && field.values[1] === 2)).toBe(true);
    } else {
      expect(error).toBeInstanceOf(Error);
    }
  });
});
