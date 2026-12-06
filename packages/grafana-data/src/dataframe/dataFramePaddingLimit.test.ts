import { type DataFrame, FieldType } from '../types/dataFrame';

import { dataFrameFromJSON, type DataFrameJSON } from './DataFrameJSON';
import { toDataFrame } from './processDataFrame';

/**
 * Saved dashboard JSON is parsed with JSON.parse. A values entry may then be a plain
 * object whose length was chosen by the author. The decoder must not copy that length
 * onto a real column or fill the gap.
 */
const REAL_COLUMN = [1, 2];
const ATTACKER_LENGTH = 100_000;
const UNCAPPED_LENGTH = 100_000_000;

interface SavedFrame {
  dto: DataFrameJSON;
  realColumn: unknown[];
}

function savedFrame(order: 'array-first' | 'object-first', length: number | string): SavedFrame {
  const declared: { length: number | string } = { length };
  const values = order === 'array-first' ? [REAL_COLUMN.slice(), declared] : [declared, REAL_COLUMN.slice()];
  const dto = JSON.parse(
    JSON.stringify({
      schema: {
        fields: [
          { name: 'a', type: FieldType.number },
          { name: 'b', type: FieldType.number },
        ],
      },
      data: { values },
    })
  ) as DataFrameJSON;
  const realColumn = (order === 'array-first' ? dto.data!.values[0] : dto.data!.values[1]) as unknown[];
  return { dto, realColumn };
}

function assertColumnNotGrown(realColumn: unknown[], realLength = REAL_COLUMN.length) {
  expect(Array.isArray(realColumn)).toBe(true);
  expect(realColumn).toHaveLength(realLength);
  expect(realColumn[0]).toBe(REAL_COLUMN[0]);
  expect(realColumn[1]).toBe(REAL_COLUMN[1]);
  expect(Object.prototype.hasOwnProperty.call(realColumn, realLength)).toBe(false);
}

function assertBoundedFrame(frame: DataFrame | undefined, error: unknown, realLength = REAL_COLUMN.length) {
  if (frame) {
    expect(frame.length).toBe(realLength);
    expect(frame.fields.length).toBeGreaterThan(0);
    for (const field of frame.fields) {
      expect(Array.isArray(field.values)).toBe(true);
      expect(field.values.length).toBeLessThanOrEqual(realLength);
    }
    const populated = frame.fields.find((field) => field.values[0] === REAL_COLUMN[0]);
    expect(populated?.values[0]).toBe(REAL_COLUMN[0]);
    expect(populated?.values[1]).toBe(REAL_COLUMN[1]);
    return;
  }
  expect(error).toBeInstanceOf(Error);
}

describe('data frame JSON length from a saved dashboard', () => {
  it.each(['array-first', 'object-first'] as const)(
    'does not pad a real column up to a plain object length (%s)',
    (order) => {
      const { dto, realColumn } = savedFrame(order, ATTACKER_LENGTH);
      let frame: DataFrame | undefined;
      let error: unknown;
      try {
        frame = dataFrameFromJSON(dto);
      } catch (err) {
        error = err;
      }
      assertColumnNotGrown(realColumn);
      assertBoundedFrame(frame, error);
    }
  );

  it('does not pad when the object length is a numeric string', () => {
    const { dto, realColumn } = savedFrame('array-first', String(ATTACKER_LENGTH));
    let frame: DataFrame | undefined;
    let error: unknown;
    try {
      frame = dataFrameFromJSON(dto);
    } catch (err) {
      error = err;
    }
    assertColumnNotGrown(realColumn);
    assertBoundedFrame(frame, error);
  });

  it('does not grow an empty column to an object length before refusing', () => {
    const dto = JSON.parse(
      JSON.stringify({
        schema: {
          fields: [
            { name: 'a', type: FieldType.number },
            { name: 'b', type: FieldType.number },
          ],
        },
        data: { values: [[], { length: ATTACKER_LENGTH }] },
      })
    ) as DataFrameJSON;
    const empty = dto.data!.values[0] as unknown[];
    let frame: DataFrame | undefined;
    let error: unknown;
    try {
      frame = dataFrameFromJSON(dto);
    } catch (err) {
      error = err;
    }
    expect(empty).toHaveLength(0);
    expect(Object.prototype.hasOwnProperty.call(empty, 0)).toBe(false);
    if (frame) {
      expect(frame.length).toBe(0);
      for (const field of frame.fields) {
        expect(Array.isArray(field.values)).toBe(true);
        expect(field.values).toHaveLength(0);
      }
    } else {
      expect(error).toBeInstanceOf(Error);
    }
  });

  it('does not adopt an object length of one hundred million', () => {
    const { dto, realColumn } = savedFrame('array-first', UNCAPPED_LENGTH);
    // Setting length is cheap; fill() is what densifies. Stop the dense walk so this
    // case reports the length the decoder chose instead of hanging the runner.
    const fill = realColumn.fill;
    realColumn.fill = function fillProbe(this: unknown[]) {
      return this;
    };
    let frame: DataFrame | undefined;
    let error: unknown;
    try {
      frame = dataFrameFromJSON(dto);
    } catch (err) {
      error = err;
    } finally {
      realColumn.fill = fill;
    }
    assertColumnNotGrown(realColumn);
    assertBoundedFrame(frame, error);
  });

  it('still aligns two real arrays when the longer one is only a few rows', () => {
    const frame = dataFrameFromJSON({
      schema: {
        fields: [
          { name: 'a', type: FieldType.number },
          { name: 'b', type: FieldType.number },
        ],
      },
      data: { values: [[1], [10, 20, 30]] },
    });
    expect(frame.length).toBe(3);
    expect(frame.fields[0].values).toEqual([1, undefined, undefined]);
    expect(frame.fields[1].values).toEqual([10, 20, 30]);
  });

  it('toDataFrame does not pad schema+data frames from a plain object length', () => {
    const { dto, realColumn } = savedFrame('object-first', ATTACKER_LENGTH);
    let frame: DataFrame | undefined;
    let error: unknown;
    try {
      frame = toDataFrame(dto);
    } catch (err) {
      error = err;
    }
    assertColumnNotGrown(realColumn);
    assertBoundedFrame(frame, error);
  });
});
