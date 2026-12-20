import { lastValueFrom, of } from 'rxjs';

import { FieldType, standardTransformers, toDataFrame } from '@grafana/data';
import { StackingMode } from '@grafana/schema';

import { getStackingGroups, preparePlotData2 } from './utils';

const VALUES = [10, 20, 30];
const WALK_COUNT = 5000;

describe('stacked plot data after a negative limit', () => {
  it('does not allocate one stacked point per absolute count', async () => {
    const input = toDataFrame({
      name: 'A',
      refId: 'A',
      fields: [
        { name: 'time', type: FieldType.time, values: [1000, 2000, 3000] },
        {
          name: 'value',
          type: FieldType.number,
          values: [...VALUES],
          config: { custom: { stacking: { mode: StackingMode.Normal, group: 'A' } } },
        },
      ],
    });

    const [frame] = await lastValueFrom(
      of([input]).pipe(
        standardTransformers.limitTransformer.operator({ limitField: -WALK_COUNT }, { interpolate: (value) => value })
      )
    );

    const groups = getStackingGroups(frame);
    expect(groups.length).toBeGreaterThan(0);

    const aligned = preparePlotData2(frame, groups);
    const kept = Array.from(frame.fields.find((field) => field.name === 'value')!.values);

    expect(kept).toEqual(VALUES);
    for (const series of aligned) {
      expect(series.length).toBe(kept.length);
    }
  });
});
