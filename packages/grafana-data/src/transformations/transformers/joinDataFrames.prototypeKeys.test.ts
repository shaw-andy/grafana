import { firstValueFrom } from 'rxjs';

import { toDataFrame } from '../../dataframe/processDataFrame';
import { type DataFrame, FieldType } from '../../types/dataFrame';
import { type DataTransformerConfig } from '../../types/transformations';
import { mockTransformationsRegistry } from '../../utils/tests/mockTransformationsRegistry';
import { transformDataFrame } from '../transformDataFrame';

import { DataTransformerID } from './ids';
import { type JoinByFieldOptions, joinByFieldTransformer } from './joinByField';
import { joinDataFrames } from './joinDataFrames';
import { JoinMode } from './joinShared';

// Names that already exist on every object. A join index stored on a plain object
// treats these as rows that were already inserted, then calls array methods on the
// inherited value. The rows below are the SQL result of the same frames; the join
// has to return them for every one of these names.
const PROTOTYPE_KEYS = [
  'constructor',
  'toString',
  'valueOf',
  'hasOwnProperty',
  'isPrototypeOf',
  'propertyIsEnumerable',
  'toLocaleString',
  '__proto__',
  '__defineGetter__',
  '__defineSetter__',
  '__lookupGetter__',
  '__lookupSetter__',
];

const originalPrototypeKeys = new Set(Object.getOwnPropertyNames(Object.prototype));

function column(frame: DataFrame, name: string): unknown[] {
  const field = frame.fields.find((item) => item.name === name);
  if (!field) {
    throw new Error(`missing field ${name}`);
  }
  return Array.from(field.values);
}

function table(refId: string, hosts: string[], lines: string[]): DataFrame {
  return toDataFrame({
    refId,
    name: refId,
    fields: [
      { name: 'host', type: FieldType.string, config: {}, values: hosts },
      {
        name: refId === 'A' ? 'lineA' : refId === 'B' ? 'lineB' : 'lineC',
        type: FieldType.string,
        config: {},
        values: lines,
      },
    ],
  });
}

function joinedBy(frames: DataFrame[], mode: JoinMode): DataFrame {
  const out = joinDataFrames({
    frames,
    joinBy: (field) => field.name === 'host',
    mode,
  });
  if (!out) {
    throw new Error('joinDataFrames returned no frame');
  }
  return out;
}

describe('join index keys that collide with object prototypes', () => {
  beforeAll(() => {
    mockTransformationsRegistry([joinByFieldTransformer]);
  });

  afterEach(() => {
    const extra = Object.getOwnPropertyNames(Object.prototype).filter((key) => !originalPrototypeKeys.has(key));
    for (const key of extra) {
      delete (Object.prototype as Record<string, unknown>)[key];
    }
    expect(extra).toEqual([]);
    expect({}.constructor).toBe(Object);
  });

  describe.each([JoinMode.inner, JoinMode.outerTabular])('%s join', (mode) => {
    it.each(PROTOTYPE_KEYS)('joins duplicate %s values as ordinary cells', (key) => {
      const out = joinedBy(
        [
          table('A', [key, 'plain'], ['from-left', 'plain-left']),
          table('B', [key, key, 'only-right'], ['r1', 'r2', 'right-only']),
        ],
        mode
      );

      if (mode === JoinMode.inner) {
        expect(out.length).toBe(2);
        expect(column(out, 'host')).toEqual([key, key]);
        expect(column(out, 'lineA')).toEqual(['from-left', 'from-left']);
        expect(column(out, 'lineB')).toEqual(['r1', 'r2']);
        return;
      }

      expect(out.length).toBe(4);
      expect(column(out, 'host')).toEqual([key, key, 'plain', 'only-right']);
      expect(column(out, 'lineA')).toEqual(['from-left', 'from-left', 'plain-left', null]);
      expect(column(out, 'lineB')).toEqual(['r1', 'r2', null, 'right-only']);
    });

    it.each(PROTOTYPE_KEYS)('does not match %s against an inherited property', (key) => {
      const out = joinedBy([table('A', [key], ['only-left']), table('B', ['plain'], ['only-right'])], mode);

      if (mode === JoinMode.inner) {
        expect(out.length).toBe(0);
        expect(column(out, 'host')).toEqual([]);
        expect(column(out, 'lineA')).toEqual([]);
        expect(column(out, 'lineB')).toEqual([]);
        return;
      }

      expect(out.length).toBe(2);
      expect(column(out, 'host')).toEqual([key, 'plain']);
      expect(column(out, 'lineA')).toEqual(['only-left', null]);
      expect(column(out, 'lineB')).toEqual([null, 'only-right']);
    });
  });

  it.each(['constructor', '__proto__'])('inner-joins %s across three frames', (key) => {
    const out = joinedBy(
      [
        table('A', [key, 'plain'], ['L-key', 'L-plain']),
        table('B', [key], ['R-key']),
        table('C', [key, 'plain'], ['E-key', 'E-plain']),
      ],
      JoinMode.inner
    );

    expect(out.length).toBe(1);
    expect(column(out, 'host')).toEqual([key]);
    expect(column(out, 'lineA')).toEqual(['L-key']);
    expect(column(out, 'lineB')).toEqual(['R-key']);
    expect(column(out, 'lineC')).toEqual(['E-key']);
  });

  describe.each([DataTransformerID.joinByField, DataTransformerID.seriesToColumns])('%s transformer', (id) => {
    it.each([
      [JoinMode.inner, 'constructor'],
      [JoinMode.outerTabular, '__proto__'],
      [JoinMode.inner, 'toString'],
      [JoinMode.outerTabular, 'hasOwnProperty'],
    ] as Array<[JoinMode, string]>)(
      '%s keeps %s rows when run through the transformation pipeline',
      async (mode, key) => {
        const cfg: DataTransformerConfig<JoinByFieldOptions> = {
          id,
          options: { byField: 'host', mode },
        };
        const [frame] = await firstValueFrom(
          transformDataFrame(
            [cfg],
            [
              table('A', [key, 'plain'], ['from-left', 'plain-left']),
              table('B', [key, key, 'only-right'], ['r1', 'r2', 'right-only']),
            ]
          )
        );

        if (mode === JoinMode.inner) {
          expect(frame.length).toBe(2);
          expect(column(frame, 'host')).toEqual([key, key]);
          expect(column(frame, 'lineA')).toEqual(['from-left', 'from-left']);
          expect(column(frame, 'lineB')).toEqual(['r1', 'r2']);
          return;
        }

        expect(frame.length).toBe(4);
        expect(column(frame, 'host')).toEqual([key, key, 'plain', 'only-right']);
        expect(column(frame, 'lineA')).toEqual(['from-left', 'from-left', 'plain-left', null]);
        expect(column(frame, 'lineB')).toEqual(['r1', 'r2', null, 'right-only']);
      }
    );
  });
});
