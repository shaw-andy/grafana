import { render, screen } from '@testing-library/react';
import { lastValueFrom, of } from 'rxjs';

import { FieldType, standardTransformers, toDataFrame } from '@grafana/data';

import { Table } from './Table';

const VALUES = [10, 20, 30];
const WALK_COUNT = 5000;

describe('legacy table after a negative limit', () => {
  it('does not size the row model to the absolute count', async () => {
    const input = toDataFrame({
      name: 'A',
      refId: 'A',
      fields: [
        { name: 'time', type: FieldType.time, values: [1000, 2000, 3000] },
        { name: 'value', type: FieldType.number, values: [...VALUES] },
      ],
    });

    const [frame] = await lastValueFrom(
      of([input]).pipe(
        standardTransformers.limitTransformer.operator({ limitField: -WALK_COUNT }, { interpolate: (value) => value })
      )
    );

    const kept = Array.from(frame.fields.find((field) => field.name === 'value')!.values);
    expect(kept).toEqual(VALUES);

    render(<Table data={frame} width={800} height={400} />);

    // Header row plus one row per value actually kept. Virtualization still reports the full row model.
    expect(screen.getByRole('table')).toHaveAttribute('aria-rowcount', String(1 + kept.length));
  });
});
