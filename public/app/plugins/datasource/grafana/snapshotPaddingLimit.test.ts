import { FieldType, type DataFrameJSON, type DataQueryRequest, type DataSourceInstanceSettings } from '@grafana/data';
import { firstValueFrom } from 'rxjs';

import { GrafanaDatasource } from './datasource';
import { type GrafanaQuery, GrafanaQueryType } from './types';

const REAL_COLUMN = [1, 2];
const ATTACKER_LENGTH = 100_000;

function snapshotTarget(): { target: GrafanaQuery; realColumn: unknown[] } {
  const frame = JSON.parse(
    JSON.stringify({
      schema: {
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
    realColumn: frame.data!.values[0] as unknown[],
    target: {
      refId: 'A',
      queryType: GrafanaQueryType.Snapshot,
      snapshot: [frame],
    },
  };
}

describe('Grafana datasource snapshot query', () => {
  it('does not allocate a dense column from an object length stored in the snapshot', async () => {
    const { target, realColumn } = snapshotTarget();
    const ds = new GrafanaDatasource({
      uid: 'grafana',
      type: 'grafana',
      name: 'grafana',
    } as DataSourceInstanceSettings);
    const request = { targets: [target] } as DataQueryRequest<GrafanaQuery>;

    let error: unknown;
    let frames: Array<{ length?: number; fields?: Array<{ values: unknown }> }> = [];
    try {
      const response = await firstValueFrom(ds.query(request));
      frames = response.data;
    } catch (err) {
      error = err;
    }

    expect(realColumn).toHaveLength(REAL_COLUMN.length);
    expect(realColumn[0]).toBe(1);
    expect(realColumn[1]).toBe(2);
    expect(Object.prototype.hasOwnProperty.call(realColumn, REAL_COLUMN.length)).toBe(false);

    if (frames.length > 0) {
      expect(frames[0].length).toBe(REAL_COLUMN.length);
      for (const field of frames[0].fields ?? []) {
        expect(Array.isArray(field.values)).toBe(true);
        if (Array.isArray(field.values)) {
          expect(field.values.length).toBeLessThanOrEqual(REAL_COLUMN.length);
        }
      }
      const populated = (frames[0].fields ?? []).find(
        (field) => Array.isArray(field.values) && field.values[0] === 1 && field.values[1] === 2
      );
      expect(populated).toBeDefined();
    } else {
      expect(error).toBeInstanceOf(Error);
    }
  });
});
