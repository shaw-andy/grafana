import { lastValueFrom } from 'rxjs';

import { FieldType, type DataFrame, type Field } from '../types/dataFrame';
import { MappingType } from '../types/valueMapping';
import { getValueMappingResult } from '../utils/valueMappings';
import { mockTransformationsRegistry } from '../utils/tests/mockTransformationsRegistry';

import { FieldMatcherID, FrameMatcherID, ValueMatcherID } from './matchers/ids';
import { getFieldMatcher, getFrameMatchers } from './matchers';
import { transformDataFrame } from './transformDataFrame';
import { filterFramesTransformer, type FilterOptions } from './transformers/filter';
import { filterByValueTransformer, FilterByValueMatch, FilterByValueType } from './transformers/filterByValue';
import { filterFieldsByNameTransformer } from './transformers/filterByName';
import { DataTransformerID } from './transformers/ids';
import { noopTransformer } from './transformers/noop';
import { renameByRegexTransformer } from './transformers/renameByRegex';

/**
 * Length of a failing subject. At this size, `(a+)+$` against a run of `a`
 * followed by `!` takes seconds in the V8 this repo runs on, and each extra
 * character about doubles that. A bounded matcher returns immediately.
 */
export const SUBJECT_A_COUNT = 30;

export function evilSubject(): string {
  return `${'a'.repeat(SUBJECT_A_COUNT)}!`;
}

const NESTED_PLAIN = '(a+)+$';
const NESTED_SLASH = '/(a+)+$/';

export interface RegexCaseDetail {
  threw: boolean;
  displayName?: string;
  frameCount?: number;
  fieldCount?: number;
  matched?: boolean;
  rowCount?: number;
  mappedText?: string | null;
}

mockTransformationsRegistry([
  renameByRegexTransformer,
  noopTransformer,
  filterFieldsByNameTransformer,
  filterFramesTransformer,
  filterByValueTransformer,
]);

function subjectFrame(fieldName: string, value: string, frameName = 'series'): DataFrame {
  const field: Field = {
    name: fieldName,
    type: FieldType.string,
    config: {},
    values: [value],
  };
  return { name: frameName, length: 1, fields: [field] };
}

async function runRename(pattern: string, fieldName: string, scene: boolean): Promise<RegexCaseDetail> {
  const frames = await withBrowser(scene, () =>
    lastValueFrom(
      transformDataFrame(
        [
          {
            id: DataTransformerID.renameByRegex,
            options: { regex: pattern, renamePattern: '$1' },
          },
        ],
        [subjectFrame(fieldName, '1')],
        { interpolate: (value) => value }
      )
    )
  );
  const field = frames[0]?.fields[0];
  return {
    threw: false,
    displayName: field?.state?.displayName ?? field?.config?.displayName ?? field?.name,
    frameCount: frames.length,
  };
}

async function runFrameFilter(pattern: string, frameName: string): Promise<RegexCaseDetail> {
  const frames = await withBrowser(false, () =>
    lastValueFrom(
      transformDataFrame(
        [
          {
            id: DataTransformerID.noop,
            options: {},
            filter: { id: FrameMatcherID.byName, options: pattern },
          },
        ],
        [subjectFrame('value', '1', frameName)],
        { interpolate: (value) => value }
      )
    )
  );
  return { threw: false, frameCount: frames.length };
}

async function runFieldRegexp(pattern: string, id: FieldMatcherID.byRegexp | FieldMatcherID.byRegexpOrNames) {
  const frame = subjectFrame(evilSubject(), '1');
  const field = frame.fields[0];
  const options = id === FieldMatcherID.byRegexp ? pattern : { pattern, names: [] };
  const matcher = getFieldMatcher({ id, options });
  return { threw: false, matched: matcher(field, frame, [frame]) };
}

async function runFilterFieldsByName(pattern: string): Promise<RegexCaseDetail> {
  const frames = await withBrowser(false, () =>
    lastValueFrom(
      transformDataFrame(
        [
          {
            id: DataTransformerID.filterFieldsByName,
            options: { include: { pattern } },
          },
        ],
        [subjectFrame(evilSubject(), '1')],
        { interpolate: (value) => value }
      )
    )
  );
  return { threw: false, frameCount: frames.length, fieldCount: frames[0]?.fields.length ?? 0 };
}

async function runFilterFrames(pattern: string, frameName: string): Promise<RegexCaseDetail> {
  const options: FilterOptions = { include: { id: FrameMatcherID.byName, options: pattern } };
  const frames = await withBrowser(false, () =>
    lastValueFrom(
      transformDataFrame([{ id: DataTransformerID.filterFrames, options }], [subjectFrame('value', '1', frameName)], {
        interpolate: (value) => value,
      })
    )
  );
  return { threw: false, frameCount: frames.length };
}

async function runRefId(pattern: string): Promise<RegexCaseDetail> {
  const matcher = getFrameMatchers({ id: FrameMatcherID.byRefId, options: pattern });
  const matched = matcher({ name: 'series', refId: evilSubject(), length: 0, fields: [] });
  return { threw: false, matched };
}

async function runFilterByValue(pattern: string, value: string): Promise<RegexCaseDetail> {
  const frames = await withBrowser(false, () =>
    lastValueFrom(
      transformDataFrame(
        [
          {
            id: DataTransformerID.filterByValue,
            options: {
              type: FilterByValueType.include,
              match: FilterByValueMatch.any,
              filters: [
                {
                  fieldName: 'value',
                  config: { id: ValueMatcherID.regex, options: { value: pattern } },
                },
              ],
            },
          },
        ],
        [subjectFrame('value', value)],
        { interpolate: (value) => value }
      )
    )
  );
  return { threw: false, frameCount: frames.length, rowCount: frames[0]?.length ?? 0 };
}

function runValueMapping(pattern: string, value: string): RegexCaseDetail {
  const mapped = getValueMappingResult(
    [{ type: MappingType.RegexToText, options: { pattern, result: { text: '$1' } } }],
    value
  );
  return { threw: false, mappedText: mapped?.text ?? null };
}

async function withBrowser<T>(scene: boolean, fn: () => Promise<T>): Promise<T> {
  const globalObject = globalThis as { window?: { __grafanaSceneContext?: unknown } };
  const previous = globalObject.window;
  globalObject.window = scene ? { __grafanaSceneContext: {} } : {};
  try {
    return await fn();
  } finally {
    globalObject.window = previous;
  }
}

async function settle(run: () => Promise<RegexCaseDetail> | RegexCaseDetail): Promise<RegexCaseDetail> {
  try {
    return await run();
  } catch (error) {
    return { threw: true, displayName: error instanceof Error ? error.message : String(error) };
  }
}

export async function runUnboundedRegexCase(id: string): Promise<RegexCaseDetail> {
  switch (id) {
    case 'rename-plain-still-renames':
      return settle(() => runRename('server-(.*)', 'server-db', false));
    case 'rename-slash-still-renames':
      return settle(() => runRename('/server-(.*)/', 'server-db', false));
    case 'rename-nested-plain':
      return settle(() => runRename(NESTED_PLAIN, evilSubject(), false));
    case 'rename-nested-slash':
      return settle(() => runRename(NESTED_SLASH, evilSubject(), false));
    case 'rename-nested-plain-scene-context':
      return settle(() => runRename(NESTED_PLAIN, evilSubject(), true));
    case 'frame-name-filter-plain-still-matches':
      return settle(() => runFrameFilter('series', 'series'));
    case 'frame-name-filter-nested-plain':
      return settle(() => runFrameFilter(NESTED_PLAIN, evilSubject()));
    case 'frame-name-filter-nested-slash':
      return settle(() => runFrameFilter(NESTED_SLASH, evilSubject()));
    case 'field-regexp-nested-plain':
      return settle(() => runFieldRegexp(NESTED_PLAIN, FieldMatcherID.byRegexp));
    case 'field-regexp-nested-slash':
      return settle(() => runFieldRegexp(NESTED_SLASH, FieldMatcherID.byRegexp));
    case 'field-regexp-or-names-nested-plain':
      return settle(() => runFieldRegexp(NESTED_PLAIN, FieldMatcherID.byRegexpOrNames));
    case 'filter-fields-by-name-nested-plain':
      return settle(() => runFilterFieldsByName(NESTED_PLAIN));
    case 'filter-fields-by-name-nested-slash':
      return settle(() => runFilterFieldsByName(NESTED_SLASH));
    case 'filter-frames-nested-plain':
      return settle(() => runFilterFrames(NESTED_PLAIN, evilSubject()));
    case 'refid-nested-slash':
      return settle(() => runRefId(NESTED_SLASH));
    case 'filter-by-value-plain-still-keeps':
      return settle(() => runFilterByValue('^keep$', 'keep'));
    case 'filter-by-value-nested':
      return settle(() => runFilterByValue(NESTED_PLAIN, evilSubject()));
    case 'value-mapping-plain-still-replaces':
      return settle(() => runValueMapping('hello-(.*)', 'hello-world'));
    case 'value-mapping-nested-plain':
      return settle(() => runValueMapping(NESTED_PLAIN, evilSubject()));
    case 'value-mapping-nested-slash':
      return settle(() => runValueMapping(NESTED_SLASH, evilSubject()));
    default:
      throw new Error(`unknown regex case ${id}`);
  }
}
