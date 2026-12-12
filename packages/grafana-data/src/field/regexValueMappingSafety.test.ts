import { createDataFrame } from '../dataframe/processDataFrame';
import { createTheme } from '../themes/createTheme';
import { FieldMatcherID } from '../transformations/matchers/ids';
import { FieldType } from '../types/dataFrame';
import { MappingType, type ValueMapping } from '../types/valueMapping';
import { mockStandardProperties } from '../utils/tests/mockStandardProperties';
import { getValueMappingResult } from '../utils/valueMappings';

import { FieldConfigOptionsRegistry } from './FieldConfigOptionsRegistry';
import { getDisplayProcessor } from './displayProcessor';
import { applyFieldOverrides } from './fieldOverrides';

/**
 * Safety contract for regex value mappings saved on a panel and applied while a
 * viewer draws field values. A mapping that fails this contract can hang or throw
 * inside the display processor for every viewer of the dashboard.
 *
 * Patterns longer than 256 characters must be ignored. An invalid pattern must be
 * skipped. A nested quantifier that does not match must finish within 200ms.
 */
const maxRegexValueMappingPatternLength = 256;
const matchBudgetMs = 200;
// Long enough that an unguarded JS match of these nested quantifiers takes seconds.
const wrappedBacktrackLength = 28;
const slashBacktrackLength = 26;

const theme = createTheme();
const registry = new FieldConfigOptionsRegistry(() => mockStandardProperties());

function regexMapping(pattern: string, text = 'MAPPED'): ValueMapping {
  return {
    type: MappingType.RegexToText,
    options: { pattern, result: { text } },
  };
}

function valueMapping(from: string, text: string): ValueMapping {
  return {
    type: MappingType.ValueToText,
    options: { [from]: { text } },
  };
}

function displayText(mappings: ValueMapping[], value: string): string {
  const processor = getDisplayProcessor({
    field: { name: 'message', type: FieldType.string, config: { mappings } },
    theme,
  });
  return processor(value).text;
}

function panelDisplay(mappings: ValueMapping[], value: string, source: 'defaults' | 'override'): string {
  const frames = applyFieldOverrides({
    data: [
      createDataFrame({
        fields: [{ name: 'message', type: FieldType.string, values: [value] }],
      }),
    ],
    fieldConfig:
      source === 'defaults'
        ? { defaults: { mappings }, overrides: [] }
        : {
            defaults: {},
            overrides: [
              {
                matcher: { id: FieldMatcherID.byName, options: 'message' },
                properties: [{ id: 'mappings', value: mappings }],
              },
            ],
          },
    replaceVariables: (text) => text,
    theme,
    fieldConfigRegistry: registry,
  });

  return frames[0].fields[0].display!(value).text;
}

describe('regex value mappings are bounded when values are drawn', () => {
  describe('getValueMappingResult', () => {
    it('skips an invalid pattern and still applies a later value mapping', () => {
      const value = 'hello';
      expect(getValueMappingResult([regexMapping('('), valueMapping(value, 'from-value-map')], value)).toEqual({
        text: 'from-value-map',
      });
    });

    it('skips a slash-wrapped pattern that is not a valid expression', () => {
      expect(getValueMappingResult([regexMapping('/(/')], 'hello')).toBeNull();
    });

    it('does not apply a pattern longer than 256 characters', () => {
      const value = 'x'.repeat(maxRegexValueMappingPatternLength + 1);
      expect(getValueMappingResult([regexMapping(value)], value)).toBeNull();
    });

    it('still applies a pattern of exactly 256 characters', () => {
      const value = 'b'.repeat(maxRegexValueMappingPatternLength);
      expect(getValueMappingResult([regexMapping(value, 'MAPPED')], value)?.text).toBe('MAPPED');
    });

    it('returns no match within 200ms for a slash-wrapped nested quantifier', () => {
      const value = 'a'.repeat(slashBacktrackLength) + '!';
      const started = performance.now();
      const result = getValueMappingResult([regexMapping('/(a+)+$/')], value);
      expect(performance.now() - started).toBeLessThan(matchBudgetMs);
      expect(result).toBeNull();
    }, 30000);
  });

  describe('getDisplayProcessor', () => {
    it('shows the original text when the saved pattern is an opening parenthesis', () => {
      expect(displayText([regexMapping('(')], 'hello')).toBe('hello');
    });

    it('shows the original text when the pattern is longer than 256 characters', () => {
      const value = 'x'.repeat(maxRegexValueMappingPatternLength + 1);
      expect(displayText([regexMapping(value)], value)).toBe(value);
    });

    it('still replaces text for a short valid pattern', () => {
      expect(displayText([regexMapping('([^.]*).example.com', '$1')], 'www.example.com')).toBe('www');
    });

    it('shows the original text within 200ms when a nested quantifier does not match', () => {
      const value = 'a'.repeat(wrappedBacktrackLength) + '!';
      const started = performance.now();
      const shown = displayText([regexMapping('(a+)+')], value);
      expect(performance.now() - started).toBeLessThan(matchBudgetMs);
      expect(shown).toBe(value);
    }, 30000);
  });

  describe('applyFieldOverrides', () => {
    it('draws panel default mappings without throwing on an invalid pattern', () => {
      expect(panelDisplay([regexMapping('('), valueMapping('hello', 'from-value-map')], 'hello', 'defaults')).toBe(
        'from-value-map'
      );
    });

    it('draws a field-override mapping without throwing on an invalid pattern', () => {
      expect(panelDisplay([regexMapping('(')], 'hello', 'override')).toBe('hello');
    });

    it('draws a nested frame with the original text when its regex mapping is invalid', () => {
      const nested = createDataFrame({
        name: 'nested',
        fields: [
          {
            name: 'info',
            type: FieldType.string,
            config: { mappings: [regexMapping('(')] },
            values: ['hello'],
          },
        ],
      });
      const outer = createDataFrame({
        fields: [{ name: 'rows', type: FieldType.nestedFrames, values: [[nested]] }],
      });
      const frames = applyFieldOverrides({
        data: [outer],
        fieldConfig: { defaults: {}, overrides: [] },
        replaceVariables: (text) => text,
        theme,
        fieldConfigRegistry: registry,
      });

      const nestedField = frames[0].fields[0].values[0][0].fields[0];
      expect(nestedField.display!('hello').text).toBe('hello');
    });

    it('shows the original text within 200ms for a nested quantifier on panel defaults', () => {
      const value = 'a'.repeat(wrappedBacktrackLength) + '!';
      const started = performance.now();
      const shown = panelDisplay([regexMapping('(a+)+')], value, 'defaults');
      expect(performance.now() - started).toBeLessThan(matchBudgetMs);
      expect(shown).toBe(value);
    }, 30000);

    it('still applies a valid regex mapping from panel defaults', () => {
      expect(panelDisplay([regexMapping('([^.]*).example.com', '$1')], 'www.example.com', 'defaults')).toBe('www');
    });
  });
});
